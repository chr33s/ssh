import { Reader, Writer, zeroBytes } from "./bytes.ts";
import type { Conn } from "./conn.ts";
import { SshError } from "./errors.ts";
import { cipherPair, exchangeHash, kexHash, serverKexRespond } from "./kex.ts";
import { ed25519PublicBlob, identityAlgorithms, signWithIdentity } from "./keys.ts";
import type { Identity } from "./keys.ts";
import { buildKexInit, disconnectError, MSG, parseKexInit } from "./messages.ts";
import {
  assertWired,
  availableProposals,
  negotiate,
  rekeyProposals,
  wrongKexGuess,
} from "./negotiate.ts";
import type { Negotiated, Proposals } from "./negotiate.ts";
/**
 * Default budget for packets parked while a server-initiated rekey waits for the client's
 * KEXINIT. A client may legitimately have a full window in flight on every channel, so this
 * is far above one window; it only bounds memory against a peer that never answers.
 */
export const SERVER_MAX_HELD_BYTES = 16 * 1024 * 1024;
/** Per-packet bookkeeping charged against the budget, so tiny packets are not free. */
const HELD_PACKET_OVERHEAD = 64;

/** First exchange hash stays the session id. Rekey must not reset sequence numbers. */
export type KexState = {
  proposals: Proposals;
  clientIdent: string;
  serverIdent: string;
  sessionId: Uint8Array;
  host: Identity;
  hostKeys?: ReadonlyArray<Identity>;
  strictKex: boolean;
  negotiated?: Negotiated;
};

/**
 * Initial server key exchange. Holds the send lock throughout so nothing else is written
 * between our KEXINIT and NEWKEYS (RFC 4253 §7.1).
 */
export function serverInitialKex(opts: {
  conn: Conn;
  proposals: Proposals;
  clientIdent: string;
  serverIdent: string;
  host: Identity;
  hostKeys?: ReadonlyArray<Identity>;
}): Promise<KexState> {
  return opts.conn.withSendLock(async () =>
    initialKexLocked({ ...opts, proposals: await availableProposals(opts.proposals) }),
  );
}

async function initialKexLocked(opts: {
  conn: Conn;
  proposals: Proposals;
  clientIdent: string;
  serverIdent: string;
  host: Identity;
  hostKeys?: ReadonlyArray<Identity>;
}): Promise<KexState> {
  // RFC 4253 §7.1: each side sends KEXINIT without waiting for the peer's.
  const serverKex = buildKexInit(crypto.getRandomValues(new Uint8Array(16)), opts.proposals);
  await opts.conn.sendUnlocked(serverKex);
  let skippedBeforeKex = 0;
  let clientKex: Uint8Array;
  while (true) {
    const pkt = await opts.conn.recv();
    const type = pkt[0];
    if (type === MSG.IGNORE || type === MSG.DEBUG || type === MSG.UNIMPLEMENTED) {
      skippedBeforeKex += 1;
      continue;
    }
    if (type === MSG.DISCONNECT) {
      throw disconnectError(pkt);
    }
    clientKex = pkt;
    break;
  }
  const parsedClientKex = parseKexInit(clientKex);
  const neg = negotiate(parsedClientKex, opts.proposals);
  if (neg.strictKex && skippedBeforeKex > 0) {
    throw new SshError("ssh: unexpected packet before KEXINIT under strict kex");
  }
  assertWired(neg);
  if (parsedClientKex.firstKexPacketFollows && wrongKexGuess(parsedClientKex, neg)) {
    await recvInitialKex(opts.conn, neg.strictKex);
  }
  const chosenHost = pickHostKey(neg.hostKey, opts.hostKeys ?? [opts.host]);
  const hash = await finishServerKex({
    conn: opts.conn,
    clientIdent: opts.clientIdent,
    serverIdent: opts.serverIdent,
    clientKex,
    serverKex,
    host: chosenHost,
    neg,
    sessionId: null,
    strictInitial: neg.strictKex,
    sendNewKeysFirst: true,
  });
  return {
    proposals: opts.proposals,
    clientIdent: opts.clientIdent,
    serverIdent: opts.serverIdent,
    sessionId: hash,
    host: opts.host,
    hostKeys: opts.hostKeys,
    strictKex: neg.strictKex,
    negotiated: neg,
  };
}

/**
 * Answer a client KEXINIT. Holds the send lock from our KEXINIT to NEWKEYS so concurrent
 * channel writes queue behind the exchange instead of interleaving (RFC 4253 §7.1).
 * The caller must not already hold `conn.withSendLock`.
 */
export function serverRekey(
  conn: Conn,
  state: KexState,
  clientKex: Uint8Array,
): Promise<Negotiated> {
  return conn.withSendLock(() => rekeyLocked(conn, state, clientKex));
}

/**
 * Start a key re-exchange from the server side (OpenSSH `RekeyLimit`, ssh2 `rekey()`).
 * Holds the send lock from our KEXINIT to NEWKEYS. Non-kex packets the client sent before it
 * saw our KEXINIT are parked and handed back to `conn.recv()` afterwards.
 * The caller must not already hold `conn.withSendLock`, and must own the receive side.
 */
export function serverInitiatedRekey(
  conn: Conn,
  state: KexState,
  maxHeldBytes = SERVER_MAX_HELD_BYTES,
): Promise<Negotiated> {
  return conn.withSendLock(async () => {
    const serverKex = buildKexInit(
      crypto.getRandomValues(new Uint8Array(16)),
      rekeyProposals(state.proposals),
    );
    await conn.sendUnlocked(serverKex);
    const held: Array<Uint8Array> = [];
    let heldBytes = 0;
    let clientKex: Uint8Array | null = null;
    while (!clientKex) {
      const payload = await conn.recv();
      const type = payload[0];
      if (type === MSG.KEXINIT) {
        clientKex = payload;
      } else if (type === MSG.DISCONNECT) {
        throw disconnectError(payload, "during rekey");
      } else if (
        type !== MSG.IGNORE &&
        type !== MSG.DEBUG &&
        type !== MSG.EXT_INFO &&
        type !== MSG.UNIMPLEMENTED
      ) {
        heldBytes += payload.byteLength + HELD_PACKET_OVERHEAD;
        if (heldBytes > maxHeldBytes) {
          throw new SshError("ssh: too many queued packets during rekey");
        }
        held.push(payload);
      }
    }
    const neg = await rekeyLocked(conn, state, clientKex, serverKex);
    conn.requeueAll(held);
    return neg;
  });
}

async function rekeyLocked(
  conn: Conn,
  state: KexState,
  clientKex: Uint8Array,
  alreadySentServerKex?: Uint8Array,
): Promise<Negotiated> {
  const proposals = rekeyProposals(state.proposals);
  const serverKex =
    alreadySentServerKex ?? buildKexInit(crypto.getRandomValues(new Uint8Array(16)), proposals);
  if (!alreadySentServerKex) {
    await conn.sendUnlocked(serverKex);
  }
  const parsedClientKex = parseKexInit(clientKex);
  const neg = negotiate(parsedClientKex, proposals);
  assertWired(neg, { strictKex: state.strictKex });
  if (parsedClientKex.firstKexPacketFollows && wrongKexGuess(parsedClientKex, neg)) {
    await skipGuessedKex(conn);
  }
  const chosenHost = pickHostKey(neg.hostKey, state.hostKeys ?? [state.host]);
  await finishServerKex({
    conn,
    clientIdent: state.clientIdent,
    serverIdent: state.serverIdent,
    clientKex,
    serverKex,
    host: chosenHost,
    neg,
    sessionId: state.sessionId,
    strictInitial: null,
    sendNewKeysFirst: false,
  });
  state.negotiated = neg;
  return neg;
}

function pickHostKey(algo: string, keys: ReadonlyArray<Identity>): Identity {
  for (const key of keys) {
    if (identityAlgorithms(key).includes(algo)) {
      return key;
    }
  }
  return keys[0];
}

async function finishServerKex(opts: {
  conn: Conn;
  clientIdent: string;
  serverIdent: string;
  clientKex: Uint8Array;
  serverKex: Uint8Array;
  host: Identity;
  neg: Negotiated;
  sessionId: Uint8Array | null;
  strictInitial: boolean | null;
  sendNewKeysFirst: boolean;
}): Promise<Uint8Array<ArrayBuffer>> {
  const initPkt =
    opts.strictInitial !== null
      ? await recvInitialKex(opts.conn, opts.strictInitial)
      : await nextRekeyMsg(opts.conn, MSG.KEXDH_INIT);
  const init = new Reader(initPkt);
  if (init.u8() !== MSG.KEXDH_INIT) {
    throw new SshError("ssh: expected KEXDH_INIT");
  }
  const clientPublic = init.strView();
  const { publicRaw: serverPublic, sharedK: shared } = await serverKexRespond(
    opts.neg.kex,
    clientPublic,
  );
  const hashAlgo = kexHash(opts.neg.kex);
  try {
    const hostBlob = opts.host.publicBlob ?? ed25519PublicBlob(opts.host.publicRaw);
    const hash = await exchangeHash({
      clientIdent: opts.clientIdent,
      serverIdent: opts.serverIdent,
      clientKexInit: opts.clientKex,
      serverKexInit: opts.serverKex,
      hostKey: hostBlob,
      clientPublic,
      serverPublic,
      sharedMpint: shared,
      hash: hashAlgo,
    });
    const signature = await signWithIdentity(opts.host, opts.neg.hostKey, hash);
    await opts.conn.sendUnlocked(
      new Writer(16 + hostBlob.length + serverPublic.length + signature.length)
        .u8(MSG.KEXDH_REPLY)
        .str(hostBlob)
        .str(serverPublic)
        .str(signature)
        .bytes(),
    );
    if (opts.sendNewKeysFirst) {
      await opts.conn.sendUnlocked(Uint8Array.of(MSG.NEWKEYS));
    }
    const nk =
      opts.strictInitial !== null
        ? await recvInitialKex(opts.conn, opts.strictInitial)
        : await nextRekeyMsg(opts.conn, MSG.NEWKEYS);
    if (nk[0] !== MSG.NEWKEYS) {
      throw new SshError("ssh: expected NEWKEYS");
    }
    if (!opts.sendNewKeysFirst) {
      await opts.conn.sendUnlocked(Uint8Array.of(MSG.NEWKEYS));
    }
    if (opts.strictInitial === true) {
      opts.conn.resetSeq();
    }
    const sessionId = opts.sessionId ?? hash;
    opts.conn.install(
      await cipherPair(
        "server",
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
    return hash;
  } finally {
    zeroBytes(shared);
  }
}

async function recvInitialKex(conn: Conn, strict: boolean): Promise<Uint8Array> {
  while (true) {
    const payload = await conn.recv();
    const type = payload[0];
    if (
      type === MSG.IGNORE ||
      type === MSG.DEBUG ||
      type === MSG.EXT_INFO ||
      type === MSG.UNIMPLEMENTED
    ) {
      if (strict) {
        throw new SshError(`ssh: unexpected packet ${type} during strict kex`);
      }
      continue;
    }
    return payload;
  }
}

async function skipGuessedKex(conn: Conn): Promise<void> {
  while (true) {
    const payload = await conn.recv();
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

async function nextRekeyMsg(conn: Conn, type: number): Promise<Uint8Array> {
  while (true) {
    const payload = await conn.recv();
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
