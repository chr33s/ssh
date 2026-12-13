import { equalBytes, Reader, Writer, zeroBytes } from "./bytes.ts";
import type { Conn } from "./conn.ts";
import { SshError } from "./errors.ts";
import { cipherPair, clientKexStart, exchangeHash, kexHash, kexUsesX25519 } from "./kex.ts";
import type { EphemeralKexKey } from "./kex.ts";
import { fingerprint, verifyHostSignature } from "./keys.ts";
import type { HostKeyInfo } from "./keys.ts";
import { buildKexInit, disconnectError, MSG, parseKexInit } from "./messages.ts";
import { assertWired, negotiate, rekeyProposals, wrongKexGuess } from "./negotiate.ts";
import type { Negotiated, Proposals } from "./negotiate.ts";

export const MAX_HELD_PACKETS = 256;
export const MAX_HELD_BYTES = 2 * 1024 * 1024;

type HostKeyCallback = (info: HostKeyInfo) => boolean | Promise<boolean>;

export async function clientInitialKex(opts: {
  conn: Conn;
  proposals: Proposals;
  clientIdent: string;
  serverIdent: string;
  clientKex: Uint8Array;
  ephPromise?: Promise<EphemeralKexKey>;
  hostKey: HostKeyCallback;
  signal?: AbortSignal;
}): Promise<{
  hash: Uint8Array<ArrayBuffer>;
  hostBlob: Uint8Array<ArrayBuffer>;
  strictKex: boolean;
  negotiated: Negotiated;
}> {
  let skippedBeforeKex = 0;
  let serverKex: Uint8Array;
  while (true) {
    const pkt = await opts.conn.recv(opts.signal);
    const type = pkt[0];
    if (type === MSG.DISCONNECT) {
      throw disconnectError(pkt);
    }
    if (type === MSG.IGNORE || type === MSG.DEBUG || type === MSG.UNIMPLEMENTED) {
      skippedBeforeKex += 1;
      continue;
    }
    serverKex = pkt;
    break;
  }
  const parsedServerKex = parseKexInit(serverKex);
  const neg = negotiate(opts.proposals, parsedServerKex);
  if (neg.strictKex && skippedBeforeKex > 0) {
    throw new SshError("ssh: unexpected packet before KEXINIT under strict kex");
  }
  assertWired(neg);
  if (parsedServerKex.firstKexPacketFollows && wrongKexGuess(parsedServerKex, neg)) {
    await recvInitialKex(opts.conn, neg.strictKex, opts.signal);
  }
  const { hash, hostBlob } = await finishClientKex({
    conn: opts.conn,
    clientIdent: opts.clientIdent,
    serverIdent: opts.serverIdent,
    clientKex: opts.clientKex,
    serverKex,
    neg,
    sessionId: null,
    strictInitial: neg.strictKex,
    pinnedHostBlob: null,
    verifyHostKeyOnRekey: true,
    hostKey: opts.hostKey,
    ephPromise: kexUsesX25519(neg.kex) ? opts.ephPromise : undefined,
    signal: opts.signal,
    unlocked: false,
  });
  return { hash, hostBlob, strictKex: neg.strictKex, negotiated: neg };
}

/** Caller must hold `conn.withSendLock`. */
export async function clientRekey(opts: {
  conn: Conn;
  proposals: Proposals;
  clientIdent: string;
  serverIdent: string;
  sessionId: Uint8Array;
  strictKex: boolean;
  hostBlob?: Uint8Array;
  verifyHostKeyOnRekey?: boolean;
  maxHeldBytes?: number;
  hostKey: HostKeyCallback;
  theirKex?: Uint8Array;
  signal?: AbortSignal;
  unlocked?: boolean;
}): Promise<Negotiated> {
  const maxHeldBytes = opts.maxHeldBytes ?? MAX_HELD_BYTES;
  const held: Array<Uint8Array> = [];
  let heldBytes = 0;
  const hold = (payload: Uint8Array) => {
    if (held.length >= MAX_HELD_PACKETS) {
      throw new SshError("ssh: too many queued packets during rekey");
    }
    if (heldBytes + payload.byteLength > maxHeldBytes) {
      throw new SshError("ssh: too many queued bytes during rekey");
    }
    held.push(payload);
    heldBytes += payload.byteLength;
  };
  const proposals = rekeyProposals(opts.proposals);
  const clientKex = buildKexInit(crypto.getRandomValues(new Uint8Array(16)), proposals);
  const unlocked = opts.unlocked ?? true;
  if (unlocked) {
    await opts.conn.sendUnlocked(clientKex, opts.signal);
  } else {
    await opts.conn.send(clientKex, opts.signal);
  }
  let serverKex = opts.theirKex ?? null;
  while (!serverKex) {
    const payload = await opts.conn.recv(opts.signal);
    const type = payload[0];
    if (type === MSG.KEXINIT) {
      serverKex = payload;
    } else if (type === MSG.DISCONNECT) {
      throw disconnectError(payload, "during rekey");
    } else if (
      type === MSG.IGNORE ||
      type === MSG.DEBUG ||
      type === MSG.EXT_INFO ||
      type === MSG.UNIMPLEMENTED
    ) {
      continue;
    } else {
      hold(payload);
    }
  }
  const parsedServerKex = parseKexInit(serverKex);
  const neg = negotiate(proposals, parsedServerKex);
  assertWired(neg, { strictKex: opts.strictKex });
  if (parsedServerKex.firstKexPacketFollows && wrongKexGuess(parsedServerKex, neg)) {
    await skipGuessedKex(opts.conn, opts.signal);
  }
  await finishClientKex({
    conn: opts.conn,
    clientIdent: opts.clientIdent,
    serverIdent: opts.serverIdent,
    clientKex,
    serverKex,
    neg,
    sessionId: opts.sessionId,
    strictInitial: null,
    pinnedHostBlob: opts.hostBlob ?? null,
    verifyHostKeyOnRekey: opts.verifyHostKeyOnRekey ?? false,
    hostKey: opts.hostKey,
    signal: opts.signal,
    unlocked,
  });
  opts.conn.requeueAll(held);
  return neg;
}

async function finishClientKex(opts: {
  conn: Conn;
  clientIdent: string;
  serverIdent: string;
  clientKex: Uint8Array;
  serverKex: Uint8Array;
  neg: Negotiated;
  sessionId: Uint8Array | null;
  /** Non-null during initial KEX (true if strict kex was negotiated). */
  strictInitial: boolean | null;
  pinnedHostBlob: Uint8Array | null;
  verifyHostKeyOnRekey: boolean;
  hostKey: HostKeyCallback;
  ephPromise?: Promise<EphemeralKexKey>;
  signal?: AbortSignal;
  unlocked: boolean;
}): Promise<{ hash: Uint8Array<ArrayBuffer>; hostBlob: Uint8Array<ArrayBuffer> }> {
  const send = (pkt: Uint8Array) =>
    opts.unlocked ? opts.conn.sendUnlocked(pkt, opts.signal) : opts.conn.send(pkt, opts.signal);
  const kx = await clientKexStart(opts.neg.kex, opts.ephPromise);
  await send(new Writer(5 + kx.publicRaw.length).u8(MSG.KEXDH_INIT).str(kx.publicRaw).bytes());

  const replyPkt =
    opts.strictInitial !== null
      ? await recvInitialKex(opts.conn, opts.strictInitial, opts.signal)
      : await nextRekeyMsg(opts.conn, MSG.KEXDH_REPLY, opts.signal);
  const reply = new Reader(replyPkt);
  if (reply.u8() !== MSG.KEXDH_REPLY) {
    throw new SshError("ssh: expected KEXDH_REPLY");
  }
  const hostBlob = reply.str();
  const serverPublic = reply.strView();
  const signature = reply.strView();

  const shared = await kx.finish(serverPublic);
  const hashAlgo = kexHash(opts.neg.kex);
  let hash: Uint8Array<ArrayBuffer>;
  try {
    hash = await exchangeHash({
      clientIdent: opts.clientIdent,
      serverIdent: opts.serverIdent,
      clientKexInit: opts.clientKex,
      serverKexInit: opts.serverKex,
      hostKey: hostBlob,
      clientPublic: kx.publicRaw,
      serverPublic,
      sharedMpint: shared,
      hash: hashAlgo,
    });
    if (!(await verifyHostSignature(opts.neg.hostKey, hostBlob, signature, hash))) {
      throw new SshError("ssh: host signature failed");
    }
    if (opts.pinnedHostBlob && !equalBytes(hostBlob, opts.pinnedHostBlob)) {
      throw new SshError("ssh: host key changed during rekey");
    }
    if (!opts.pinnedHostBlob || opts.verifyHostKeyOnRekey) {
      const fp = await fingerprint(hostBlob);
      if (!(await opts.hostKey({ algo: opts.neg.hostKey, blob: hostBlob, fingerprint: fp }))) {
        throw new SshError(`ssh: host key rejected (${fp})`);
      }
    }
    await send(Uint8Array.of(MSG.NEWKEYS));
    const nk =
      opts.strictInitial !== null
        ? await recvInitialKex(opts.conn, opts.strictInitial, opts.signal)
        : await nextRekeyMsg(opts.conn, MSG.NEWKEYS, opts.signal);
    if (nk[0] !== MSG.NEWKEYS) {
      throw new SshError("ssh: expected NEWKEYS");
    }
    if (opts.strictInitial === true) {
      opts.conn.resetSeq();
    }
    const sessionId = opts.sessionId ?? hash;
    opts.conn.install(
      await cipherPair(
        "client",
        shared,
        hash,
        sessionId,
        opts.neg.cipherC2S,
        opts.neg.macC2S,
        opts.neg.cipherS2C,
        opts.neg.macS2C,
        hashAlgo,
      ),
    );
    return { hash, hostBlob };
  } finally {
    zeroBytes(shared);
  }
}

async function recvInitialKex(
  conn: Conn,
  strict: boolean,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  while (true) {
    const payload = await conn.recv(signal);
    const type = payload[0];
    if (type === MSG.DISCONNECT) {
      throw disconnectError(payload);
    }
    if (type === MSG.IGNORE || type === MSG.DEBUG || type === MSG.UNIMPLEMENTED) {
      if (strict) {
        throw new SshError(`ssh: unexpected packet ${type} during strict kex`);
      }
      continue;
    }
    if (strict && (type === MSG.EXT_INFO || type === MSG.USERAUTH_BANNER)) {
      throw new SshError(`ssh: unexpected packet ${type} during strict kex`);
    }
    return payload;
  }
}

async function skipGuessedKex(conn: Conn, signal?: AbortSignal): Promise<void> {
  while (true) {
    const payload = await conn.recv(signal);
    const msg = payload[0];
    if (
      msg === MSG.IGNORE ||
      msg === MSG.DEBUG ||
      msg === MSG.EXT_INFO ||
      msg === MSG.UNIMPLEMENTED
    ) {
      continue;
    }
    if (msg === MSG.DISCONNECT) {
      throw disconnectError(payload, "during rekey");
    }
    return;
  }
}

async function nextRekeyMsg(conn: Conn, type: number, signal?: AbortSignal): Promise<Uint8Array> {
  while (true) {
    const payload = await conn.recv(signal);
    const msg = payload[0];
    if (msg === type) {
      return payload;
    }
    if (
      msg === MSG.IGNORE ||
      msg === MSG.DEBUG ||
      msg === MSG.EXT_INFO ||
      msg === MSG.UNIMPLEMENTED
    ) {
      continue;
    }
    if (msg === MSG.DISCONNECT) {
      throw disconnectError(payload, "during rekey");
    }
    throw new SshError(`ssh: unexpected message ${msg} during rekey`);
  }
}
