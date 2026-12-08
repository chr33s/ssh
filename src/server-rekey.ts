import { Reader, Writer, zeroBytes } from "./bytes.ts";
import type { Conn } from "./conn.ts";
import { SshError } from "./errors.ts";
import {
  cipherPair,
  exchangeHash,
  generateX25519,
  sharedSecretMpint,
  x25519Shared,
} from "./kex.ts";
import { ed25519PublicBlob, signEd25519 } from "./keys.ts";
import type { Identity } from "./keys.ts";
import { buildKexInit, disconnectError, MSG, parseKexInit } from "./messages.ts";
import { assertWired, negotiate, rekeyProposals, wrongKexGuess } from "./negotiate.ts";
import type { Negotiated, Proposals } from "./negotiate.ts";

/** First exchange hash stays the session id. Rekey must not reset sequence numbers. */
export type KexState = {
  proposals: Proposals;
  clientIdent: string;
  serverIdent: string;
  sessionId: Uint8Array;
  host: Identity;
  strictKex: boolean;
};

export async function serverInitialKex(opts: {
  conn: Conn;
  proposals: Proposals;
  clientIdent: string;
  serverIdent: string;
  host: Identity;
}): Promise<KexState> {
  let skippedBeforeKex = 0;
  let clientKex: Uint8Array;
  while (true) {
    const pkt = await opts.conn.recv();
    const type = pkt[0];
    if (type === MSG.IGNORE || type === MSG.DEBUG || type === MSG.UNIMPLEMENTED) {
      skippedBeforeKex += 1;
      continue;
    }
    clientKex = pkt;
    break;
  }
  const serverKex = buildKexInit(crypto.getRandomValues(new Uint8Array(16)), opts.proposals);
  await opts.conn.send(serverKex);
  const parsedClientKex = parseKexInit(clientKex);
  const neg = negotiate(parsedClientKex, opts.proposals);
  if (neg.strictKex && skippedBeforeKex > 0) {
    throw new SshError("ssh: unexpected packet before KEXINIT under strict kex");
  }
  assertWired(neg);
  if (parsedClientKex.firstKexPacketFollows && wrongKexGuess(parsedClientKex, neg)) {
    await recvInitialKex(opts.conn, neg.strictKex);
  }
  const hash = await finishServerKex({
    conn: opts.conn,
    clientIdent: opts.clientIdent,
    serverIdent: opts.serverIdent,
    clientKex,
    serverKex,
    host: opts.host,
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
    strictKex: neg.strictKex,
  };
}

export async function serverRekey(
  conn: Conn,
  state: KexState,
  clientKex: Uint8Array,
): Promise<void> {
  const proposals = rekeyProposals(state.proposals);
  const serverKex = buildKexInit(crypto.getRandomValues(new Uint8Array(16)), proposals);
  await conn.send(serverKex);
  const parsedClientKex = parseKexInit(clientKex);
  const neg = negotiate(parsedClientKex, proposals);
  assertWired(neg, { strictKex: state.strictKex });
  if (parsedClientKex.firstKexPacketFollows && wrongKexGuess(parsedClientKex, neg)) {
    await skipGuessedKex(conn);
  }
  await finishServerKex({
    conn,
    clientIdent: state.clientIdent,
    serverIdent: state.serverIdent,
    clientKex,
    serverKex,
    host: state.host,
    neg,
    sessionId: state.sessionId,
    strictInitial: null,
    sendNewKeysFirst: false,
  });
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
  const eph = await generateX25519();
  const sharedRaw = await x25519Shared(eph.privateKey, clientPublic);
  const shared = sharedSecretMpint(sharedRaw);
  try {
    const hostBlob = opts.host.publicBlob ?? ed25519PublicBlob(opts.host.publicRaw);
    const hash = await exchangeHash({
      clientIdent: opts.clientIdent,
      serverIdent: opts.serverIdent,
      clientKexInit: opts.clientKex,
      serverKexInit: opts.serverKex,
      hostKey: hostBlob,
      clientPublic,
      serverPublic: eph.publicRaw,
      sharedMpint: shared,
    });
    const signature = await signEd25519(opts.host.privateKey, hash);
    await opts.conn.send(
      new Writer(16 + hostBlob.length + eph.publicRaw.length + signature.length)
        .u8(MSG.KEXDH_REPLY)
        .str(hostBlob)
        .str(eph.publicRaw)
        .str(signature)
        .bytes(),
    );
    if (opts.sendNewKeysFirst) {
      await opts.conn.send(Uint8Array.of(MSG.NEWKEYS));
    }
    const nk =
      opts.strictInitial !== null
        ? await recvInitialKex(opts.conn, opts.strictInitial)
        : await nextRekeyMsg(opts.conn, MSG.NEWKEYS);
    if (nk[0] !== MSG.NEWKEYS) {
      throw new SshError("ssh: expected NEWKEYS");
    }
    if (!opts.sendNewKeysFirst) {
      await opts.conn.send(Uint8Array.of(MSG.NEWKEYS));
    }
    if (opts.strictInitial === true) {
      opts.conn.resetSeq();
    }
    const sessionId = opts.sessionId ?? hash;
    opts.conn.install(
      await cipherPair("server", shared, hash, sessionId, opts.neg.cipherC2S, opts.neg.macC2S),
    );
    return hash;
  } finally {
    zeroBytes(sharedRaw, shared);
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
