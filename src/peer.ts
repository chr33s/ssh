import {
  constantTimeEqualText,
  createSerialQueue,
  equalBytes,
  Reader,
  utf8,
  utf8Decode,
  Writer,
} from "./bytes.ts";
import {
  addWindow,
  CHANNEL_MAX_PACKET,
  channelClose,
  channelDataHeader,
  channelEof,
  channelReply,
} from "./channels.ts";
import { Conn } from "./conn.ts";
import { SshError } from "./errors.ts";
import { verifyHostSignature } from "./keys.ts";
import type { Identity } from "./keys.ts";
import { authFailure, MSG, serviceAccept } from "./messages.ts";
import { PEER_DEFAULTS } from "./negotiate.ts";
import type { Proposals } from "./negotiate.ts";
import { serverInitialKex, serverRekey } from "./server-rekey.ts";
import type { KexState } from "./server-rekey.ts";
import { runSftpServer } from "./sftp-server.ts";
import type { SshSocket } from "./socket.ts";
import type { TraceFn } from "./trace.ts";

export const PEER_IDENT = "SSH-2.0-ssh2-cf-peer";

export type PeerExec = {
  stdout?: string;
  stderr?: string;
  code?: number;
};

export type ServeOptions = {
  username: string;
  password?: string;
  host: Identity;
  proposals?: Proposals;
  trace?: TraceFn;
  exec?: (command: string) => PeerExec | Promise<PeerExec>;
  /** Split exec output into packets of this size so a stream consumer can pace it. */
  chunkSize?: number;
  /** In-memory files for the sftp subsystem. Updated in place. */
  files?: Record<string, Uint8Array>;
  /** direct-tcpip target. Without this, the channel echoes. */
  dial?: (host: string, port: number) => SshSocket | Promise<SshSocket>;
  /** Invoked when a shell client sends `window-change`. */
  onResize?: (size: { columns: number; rows: number }) => void;
  /** `ssh-ed25519` or `ssh-rsa` public key blobs. Public key auth fails closed when this is omitted. */
  authorizedKeys?: ReadonlyArray<Uint8Array>;
  /** Public key signature algorithms accepted. Default `ssh-ed25519`, `rsa-sha2-512`, `rsa-sha2-256`. */
  publicKeyAlgorithms?: ReadonlyArray<string>;
};

export type ServeResult = { ok: true; command: string } | { ok: false };

/**
 * Loopback peer for tests and the studio. It is not an SSH server:
 * Workers cannot listen, and this speaks one connection then stops.
 */
export async function serveOnce(socket: SshSocket, opts: ServeOptions): Promise<ServeResult> {
  const conn = new Conn(socket, "server", opts.trace);
  try {
    await conn.writeIdent(PEER_IDENT);
    const clientIdent = await conn.readIdent();
    const proposals = opts.proposals ?? PEER_DEFAULTS;
    const state = await serverInitialKex({
      conn,
      proposals,
      clientIdent,
      serverIdent: PEER_IDENT,
      host: opts.host,
    });

    const svc = await recv(conn);
    if (svc[0] !== MSG.SERVICE_REQUEST) {
      throw new SshError("ssh: expected SERVICE_REQUEST");
    }
    await conn.send(serviceAccept());
    const authed = await authenticate(conn, opts, state.sessionId);
    if (!authed) {
      await conn.close();
      return { ok: false };
    }
    await conn.send(Uint8Array.of(MSG.USERAUTH_SUCCESS));
    return await session(conn, opts, state);
  } catch (error) {
    await conn.close();
    if (error instanceof SshError && /connection closed|aborted/.test(error.message)) {
      return { ok: false };
    }
    throw error;
  }
}

async function recv(conn: Conn): Promise<Uint8Array> {
  while (true) {
    const payload = await conn.recv();
    const type = payload[0];
    if (type === MSG.IGNORE || type === MSG.DEBUG || type === MSG.EXT_INFO) {
      continue;
    }
    return payload;
  }
}

async function authenticate(
  conn: Conn,
  opts: ServeOptions,
  sessionId: Uint8Array,
): Promise<boolean> {
  for (let attempt = 0; attempt < 6; attempt++) {
    const payload = await recv(conn);
    const r = new Reader(payload);
    if (r.u8() !== MSG.USERAUTH_REQUEST) {
      return false;
    }
    const user = r.text();
    const service = r.text();
    const method = r.text();
    if (user !== opts.username || service !== "ssh-connection") {
      await conn.send(authFailure());
      continue;
    }
    if (method === "password") {
      r.bool();
      if (opts.password !== undefined && constantTimeEqualText(r.text(), opts.password)) {
        return true;
      }
      await conn.send(authFailure());
      continue;
    }
    if (method === "publickey") {
      const signed = r.bool();
      const algo = r.text();
      const blob = r.str();
      if (!(opts.publicKeyAlgorithms ?? PUBLIC_KEY_ALGORITHMS).includes(algo)) {
        await conn.send(authFailure());
        continue;
      }
      if (!signed) {
        if (!allowsKey(opts.authorizedKeys, blob)) {
          await conn.send(authFailure());
          continue;
        }
        await conn.send(new Writer(64 + blob.length).u8(60).str(algo).str(blob).bytes());
        continue;
      }
      const sig = r.str();
      const toSign = new Writer(128 + user.length + blob.length)
        .str(sessionId)
        .u8(MSG.USERAUTH_REQUEST)
        .str(user)
        .str("ssh-connection")
        .str("publickey")
        .bool(true)
        .str(algo)
        .str(blob)
        .bytes();
      if (
        allowsKey(opts.authorizedKeys, blob) &&
        (await verifyHostSignature(algo, blob, sig, toSign).catch(() => false))
      ) {
        return true;
      }
      await conn.send(authFailure());
      continue;
    }
    await conn.send(authFailure());
  }
  return false;
}

const PUBLIC_KEY_ALGORITHMS: ReadonlyArray<string> = [
  "ssh-ed25519",
  "rsa-sha2-512",
  "rsa-sha2-256",
];

function allowsKey(keys: ReadonlyArray<Uint8Array> | undefined, blob: Uint8Array): boolean {
  if (!keys) {
    return false;
  }
  let ok = false;
  for (const key of keys) {
    if (equalBytes(key, blob)) {
      ok = true;
    }
  }
  return ok;
}

async function session(conn: Conn, opts: ServeOptions, state: KexState): Promise<ServeResult> {
  const open = new Reader(await recv(conn));
  if (open.u8() !== MSG.CHANNEL_OPEN) {
    throw new SshError("ssh: expected CHANNEL_OPEN");
  }
  const kind = open.text();
  const theirId = open.u32();
  const theirWindow = open.u32();
  const theirPacket = open.u32();
  if (kind === "direct-tcpip") {
    const host = open.text();
    const port = open.u32();
    open.text();
    open.u32();
    await confirm(conn, theirId);
    await bridgeTcp(
      conn,
      state,
      theirId,
      theirWindow,
      theirPacket,
      opts.dial ? await opts.dial(host, port) : null,
    );
    await conn.close();
    return { ok: true, command: `direct-tcpip ${host}:${port}` };
  }
  if (kind !== "session") {
    throw new SshError(`ssh: channel ${kind} is not wired on the peer`);
  }
  await confirm(conn, theirId);
  const req = new Reader(await recv(conn));
  if (req.u8() !== MSG.CHANNEL_REQUEST) {
    throw new SshError("ssh: expected CHANNEL_REQUEST");
  }
  req.u32();
  const name = req.text();
  const wantReply = req.bool();
  if (name === "subsystem") {
    const subsystem = req.text();
    if (subsystem !== "sftp") {
      throw new SshError(`ssh: subsystem ${subsystem} is not wired on the peer`);
    }
    if (wantReply) {
      await conn.send(channelReply(theirId, true));
    }
    const files = new Map(Object.entries(opts.files ?? {}));
    await runSftpServer(conn, theirId, theirWindow, theirPacket, files, state);
    if (opts.files) {
      for (const key of Object.keys(opts.files)) {
        delete opts.files[key];
      }
      for (const [key, value] of files) {
        opts.files[key] = value;
      }
    }
    await conn.close();
    return { ok: true, command: "sftp" };
  }
  if (name === "pty-req") {
    req.text();
    req.u32();
    req.u32();
    req.u32();
    req.u32();
    req.strView();
    if (wantReply) {
      await conn.send(channelReply(theirId, true));
    }
    const next = new Reader(await recv(conn));
    if (next.u8() !== MSG.CHANNEL_REQUEST) {
      throw new SshError("ssh: expected shell request");
    }
    next.u32();
    if (next.text() !== "shell") {
      throw new SshError("ssh: pty-req must be followed by shell");
    }
    if (next.bool()) {
      await conn.send(channelReply(theirId, true));
    }
    await runShell(conn, state, theirId, opts.onResize);
    await conn.close();
    return { ok: true, command: "shell" };
  }
  if (name !== "exec") {
    throw new SshError(`ssh: request ${name} is not wired on the peer`);
  }
  const command = req.text();
  if (wantReply) {
    await conn.send(channelReply(theirId, true));
  }

  const answered = (await opts.exec?.(command)) ?? { stdout: "", code: 0 };
  const chunk = opts.chunkSize && opts.chunkSize > 0 ? opts.chunkSize : Number.POSITIVE_INFINITY;
  const win = {
    left: theirWindow,
    cap: Math.min(theirPacket > 0 ? theirPacket : CHANNEL_MAX_PACKET, CHANNEL_MAX_PACKET),
  };
  await sendPieces(conn, state, theirId, false, utf8(answered.stdout ?? ""), chunk, win);
  await sendPieces(conn, state, theirId, true, utf8(answered.stderr ?? ""), chunk, win);
  await conn.send(
    new Writer(28)
      .u8(MSG.CHANNEL_REQUEST)
      .u32(theirId)
      .str("exit-status")
      .bool(false)
      .u32(answered.code ?? 0)
      .bytes(),
  );
  await conn.send(channelEof(theirId));
  await conn.send(channelClose(theirId));
  await drain(conn, state);
  await conn.close();
  return { ok: true, command };
}

function confirm(conn: Conn, theirId: number): Promise<void> {
  return conn.send(
    new Writer(17)
      .u8(MSG.CHANNEL_OPEN_CONFIRMATION)
      .u32(theirId)
      .u32(0)
      .u32(1024 * 1024)
      .u32(CHANNEL_MAX_PACKET)
      .bytes(),
  );
}

async function drain(conn: Conn, state: KexState): Promise<void> {
  while (true) {
    let payload: Uint8Array;
    try {
      payload = await recv(conn);
    } catch {
      return;
    }
    if (payload[0] === MSG.KEXINIT) {
      await serverRekey(conn, state, payload);
      continue;
    }
    if (payload[0] === MSG.CHANNEL_CLOSE || payload[0] === MSG.DISCONNECT) {
      return;
    }
  }
}

async function runShell(
  conn: Conn,
  state: KexState,
  theirId: number,
  onResize?: (size: { columns: number; rows: number }) => void,
): Promise<void> {
  const banner = utf8("ssh2-cf shell\n");
  await conn.sendParts([channelDataHeader(theirId, banner.length), banner], 9 + banner.length);
  let echoed = "";
  while (true) {
    const payload = await recv(conn);
    if (payload[0] === MSG.KEXINIT) {
      await serverRekey(conn, state, payload);
      continue;
    }
    const r = new Reader(payload);
    const type = r.u8();
    if (type === MSG.CHANNEL_DATA) {
      r.u32();
      const data = r.strView();
      echoed += utf8Decode(data);
      await conn.sendParts([channelDataHeader(theirId, data.length), data], 9 + data.length);
      continue;
    }
    if (type === MSG.CHANNEL_REQUEST) {
      r.u32();
      const reqName = r.text();
      const wantReply = r.bool();
      if (reqName === "window-change") {
        const columns = r.u32();
        const rows = r.u32();
        onResize?.({ columns, rows });
        if (wantReply) {
          await conn.send(channelReply(theirId, true));
        }
      } else if (wantReply) {
        await conn.send(channelReply(theirId, false));
      }
      continue;
    }
    if (type === MSG.CHANNEL_WINDOW_ADJUST) {
      continue;
    }
    if (type === MSG.CHANNEL_EOF || type === MSG.CHANNEL_CLOSE) {
      break;
    }
    if (type === MSG.DISCONNECT) {
      return;
    }
  }
  const code = echoed.includes("fail") ? 1 : 0;
  await conn.send(
    new Writer(28)
      .u8(MSG.CHANNEL_REQUEST)
      .u32(theirId)
      .str("exit-status")
      .bool(false)
      .u32(code)
      .bytes(),
  );
  await conn.send(channelEof(theirId));
  await conn.send(channelClose(theirId));
}

async function bridgeTcp(
  conn: Conn,
  state: KexState,
  theirId: number,
  theirWindow: number,
  theirPacket: number,
  socket: SshSocket | null,
): Promise<void> {
  let window = theirWindow;
  let closed = false;
  let waiter: (() => void) | null = null;
  const wake = () => {
    const fn = waiter;
    waiter = null;
    fn?.();
  };
  const waitWindow = () =>
    new Promise<void>((resolve) => {
      const prev = waiter;
      waiter = () => {
        prev?.();
        resolve();
      };
    });
  const cap = Math.min(theirPacket > 0 ? theirPacket : CHANNEL_MAX_PACKET, CHANNEL_MAX_PACKET);
  const occupy = createSerialQueue();
  const send = (payload: Uint8Array): Promise<void> => occupy(() => conn.send(payload));
  const sendData = async (data: Uint8Array): Promise<void> => {
    let off = 0;
    while (off < data.length) {
      while (window < 1 && !closed) {
        await waitWindow();
      }
      if (closed) {
        return;
      }
      const n = Math.min(data.length - off, window, cap);
      const piece = data.subarray(off, off + n);
      window -= n;
      await occupy(() => conn.sendParts([channelDataHeader(theirId, n), piece], 9 + n));
      off += n;
    }
  };
  if (!socket) {
    while (true) {
      const payload = await recv(conn);
      if (payload[0] === MSG.KEXINIT) {
        await occupy(() => serverRekey(conn, state, payload));
        continue;
      }
      const r = new Reader(payload);
      const type = r.u8();
      if (type === MSG.CHANNEL_WINDOW_ADJUST) {
        r.u32();
        window = addWindow(window, r.u32());
        wake();
        continue;
      }
      if (type === MSG.CHANNEL_DATA) {
        r.u32();
        await sendData(r.strView());
        continue;
      }
      if (type === MSG.CHANNEL_EOF || type === MSG.CHANNEL_CLOSE || type === MSG.DISCONNECT) {
        break;
      }
    }
    closed = true;
    wake();
    await send(channelEof(theirId));
    await send(channelClose(theirId));
    return;
  }
  const reader = socket.readable.getReader();
  const writer = socket.writable.getWriter();
  const fromSocket = (async () => {
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          await send(channelEof(theirId));
          return;
        }
        await sendData(value);
      }
    } catch {
      return;
    }
  })();
  const fromSsh = (async () => {
    try {
      while (true) {
        const payload = await recv(conn);
        if (payload[0] === MSG.KEXINIT) {
          await occupy(() => serverRekey(conn, state, payload));
          continue;
        }
        const r = new Reader(payload);
        const type = r.u8();
        if (type === MSG.CHANNEL_WINDOW_ADJUST) {
          r.u32();
          window = addWindow(window, r.u32());
          wake();
          continue;
        }
        if (type === MSG.CHANNEL_DATA) {
          r.u32();
          await writer.write(r.strView());
          continue;
        }
        if (type === MSG.CHANNEL_EOF || type === MSG.CHANNEL_CLOSE || type === MSG.DISCONNECT) {
          return;
        }
      }
    } catch {
      return;
    }
  })();
  await Promise.race([fromSocket, fromSsh]);
  closed = true;
  wake();
  await send(channelEof(theirId)).catch(() => undefined);
  await send(channelClose(theirId)).catch(() => undefined);
  try {
    await reader.cancel();
  } catch {
    /* already closed */
  }
  try {
    reader.releaseLock();
  } catch {
    /* already released */
  }
  try {
    await writer.close();
  } catch {
    /* already closed */
  }
  try {
    writer.releaseLock();
  } catch {
    /* already released */
  }
  await Promise.resolve(socket.close()).catch(() => undefined);
}

async function sendPieces(
  conn: Conn,
  state: KexState,
  theirId: number,
  extended: boolean,
  bytes: Uint8Array,
  chunk: number,
  win: { left: number; cap: number },
): Promise<void> {
  if (bytes.length === 0) {
    return;
  }
  let offset = 0;
  while (offset < bytes.length) {
    while (win.left < 1) {
      const payload = await recv(conn);
      if (payload[0] === MSG.KEXINIT) {
        await serverRekey(conn, state, payload);
        continue;
      }
      if (payload[0] === MSG.CHANNEL_WINDOW_ADJUST) {
        const r = new Reader(payload);
        r.u8();
        r.u32();
        win.left = addWindow(win.left, r.u32());
        continue;
      }
      if (payload[0] === MSG.CHANNEL_CLOSE || payload[0] === MSG.DISCONNECT) {
        return;
      }
    }
    const n = Math.min(bytes.length - offset, chunk, win.left, win.cap);
    const piece = bytes.subarray(offset, offset + n);
    win.left -= n;
    if (extended) {
      const hdr = new Writer(13).u8(MSG.CHANNEL_EXTENDED_DATA).u32(theirId).u32(1).u32(n).bytes();
      await conn.sendParts([hdr, piece], 13 + n);
    } else {
      await conn.sendParts([channelDataHeader(theirId, n), piece], 9 + n);
    }
    offset += n;
  }
}
