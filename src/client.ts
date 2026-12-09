import { combineSignal, concat, raceAbort, Reader, utf8Decode, Writer } from "./bytes.ts";
import {
  addWindow,
  CHANNEL_MAX_PACKET,
  CHANNEL_WINDOW,
  channelClose,
  channelDataHeader,
  channelEof,
  channelOpenDirectTcp,
  channelOpenSession,
  channelReply,
  channelRequestExec,
  channelRequestPty,
  channelRequestShell,
  channelRequestSubsystem,
  channelRequestWindowChange,
  SFTP_CHANNEL_WINDOW,
  windowAdjust,
} from "./channels.ts";
import { Conn } from "./conn.ts";
import type { CloseOptions } from "./conn.ts";
import { SshError } from "./errors.ts";
import { generateX25519 } from "./kex.ts";
import { identityAlgorithms, signWithIdentity } from "./keys.ts";
import type { HostKeyInfo, Identity } from "./keys.ts";
import {
  buildKexInit,
  disconnect,
  disconnectError,
  isChannelMessage,
  MSG,
  serviceRequest,
} from "./messages.ts";
import { CLIENT_DEFAULTS } from "./negotiate.ts";
import type { Proposals } from "./negotiate.ts";
import { clientInitialKex, clientRekey, MAX_HELD_BYTES } from "./rekey.ts";
import { SftpClient } from "./sftp.ts";
import type { SftpStats } from "./sftp.ts";
import type { SshSocket } from "./socket.ts";
import type { TraceFn } from "./trace.ts";

export const CLIENT_IDENT = "SSH-2.0-ssh2-cf_0.2";

const DEFAULT_MAX_CHANNELS = 16;
const DEFAULT_CHANNEL_CLOSE_TIMEOUT_MS = 1000;
const DEFAULT_DISCONNECT_TIMEOUT_MS = 250;

export type ConnectOptions = {
  username: string;
  password?: string;
  identity?: Identity;
  /** Return false to reject. There is no default trust-on-first-use. */
  hostKey: (info: HostKeyInfo) => boolean | Promise<boolean>;
  proposals?: Proposals;
  ident?: string;
  trace?: TraceFn;
  /** Bytes of payload after auth before the next key exchange. Default is 1 GiB. */
  rekeyAfter?: number;
  /** Maximum concurrent open channels on this connection. Default is 16. */
  maxChannels?: number;
  /** Re-invoke `hostKey` callback during rekey even when host key bytes are unchanged. Default false. */
  verifyHostKeyOnRekey?: boolean;
  /** Maximum bytes queued during rekey before failing. Default 2 MiB. */
  maxRekeyHeldBytes?: number;
  signal?: AbortSignal;
  timeoutMs?: number;
};

export type ChannelOptions = {
  signal?: AbortSignal;
  timeoutMs?: number;
  /** Initial local SSH receive window in bytes. */
  initialWindow?: number;
};

export type ExecOptions = ChannelOptions & {
  /** Reject and close the channel if combined stdout + stderr exceeds this many bytes. */
  maxOutputBytes?: number;
};

export type ExecResult = {
  stdout: Uint8Array<ArrayBuffer>;
  stderr: Uint8Array<ArrayBuffer>;
  code: number | null;
};

/**
 * Streaming channel. Backpressure is coupled directly to each stream's `pull()`:
 * the SSH receive window is refilled only as the consumer reads (or cancels) bytes,
 * while the transport reader continues processing control frames, keepalives, rekeys,
 * and `stdin` window adjustments without deadlocking.
 */
export type ExecStream = {
  stdout: ReadableStream<Uint8Array>;
  stderr: ReadableStream<Uint8Array>;
  stdin: WritableStream<Uint8Array>;
  code: Promise<number | null>;
  close(opts?: { timeoutMs?: number }): Promise<void>;
};

export type ShellStream = ExecStream & {
  resize(columns: number, rows: number, pixelWidth?: number, pixelHeight?: number): Promise<void>;
};

/** `SshSocket`-compatible forwarded TCP channel (usable with `Client.connect` for ProxyJump). */
export type DirectTcpStream = SshSocket;

export type { CloseOptions, SftpStats };

export type ShellOptions = ChannelOptions & {
  term?: string;
  columns?: number;
  rows?: number;
};

async function recvSkip(
  conn: Conn,
  allowBanner = false,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  while (true) {
    const payload = await conn.recv(signal);
    const type = payload[0];
    if (type === MSG.IGNORE || type === MSG.DEBUG || type === MSG.EXT_INFO) {
      continue;
    }
    if (allowBanner && type === MSG.USERAUTH_BANNER) {
      continue;
    }
    if (type === MSG.DISCONNECT) {
      throw disconnectError(payload);
    }
    return payload;
  }
}

export class Client {
  readonly closed: Promise<void>;
  private readonly resolveClosed: () => void;
  private readonly conn: Conn;
  private readonly channels = new Map<number, ChannelEntry>();
  private nextChannelId = 0;
  private readonly maxChannels: number;
  private readonly sessionId: Uint8Array<ArrayBuffer>;
  private readonly ident: string;
  private readonly serverIdent: string;
  private readonly proposals: Proposals;
  private readonly strictKex: boolean;
  private readonly hostBlob: Uint8Array<ArrayBuffer>;
  private readonly hostKey: ConnectOptions["hostKey"];
  private readonly verifyHostKeyOnRekey: boolean;
  private readonly maxRekeyHeldBytes: number;
  private readonly rekeyAfter: number;
  private inBytes = 0;
  private outBytes = 0;
  private rekeying = false;
  private closing = false;
  private closedError: Error | null = null;

  private constructor(init: {
    conn: Conn;
    sessionId: Uint8Array<ArrayBuffer>;
    ident: string;
    serverIdent: string;
    proposals: Proposals;
    strictKex: boolean;
    hostBlob: Uint8Array<ArrayBuffer>;
    hostKey: ConnectOptions["hostKey"];
    verifyHostKeyOnRekey: boolean;
    maxRekeyHeldBytes: number;
    rekeyAfter: number;
    maxChannels: number;
  }) {
    this.conn = init.conn;
    this.sessionId = init.sessionId;
    this.ident = init.ident;
    this.serverIdent = init.serverIdent;
    this.proposals = init.proposals;
    this.strictKex = init.strictKex;
    this.hostBlob = init.hostBlob;
    this.hostKey = init.hostKey;
    this.verifyHostKeyOnRekey = init.verifyHostKeyOnRekey;
    this.maxRekeyHeldBytes = init.maxRekeyHeldBytes;
    this.rekeyAfter = init.rekeyAfter;
    this.maxChannels = init.maxChannels;
    let resolveClosed!: () => void;
    this.closed = new Promise<void>((resolve) => {
      resolveClosed = resolve;
    });
    this.resolveClosed = resolveClosed;
    void this.runReader();
  }

  static async connect(socket: SshSocket, opts: ConnectOptions): Promise<Client> {
    if (opts.password === undefined && !opts.identity) {
      throw new SshError("ssh: password or identity required");
    }
    const maxChannels = opts.maxChannels ?? DEFAULT_MAX_CHANNELS;
    if (!Number.isInteger(maxChannels) || maxChannels < 1) {
      throw new SshError("ssh: maxChannels must be a positive integer");
    }
    const signal = combineSignal(opts.signal, opts.timeoutMs);
    const conn = new Conn(socket, "client", opts.trace);
    try {
      const ident = opts.ident ?? CLIENT_IDENT;
      const proposals = opts.proposals ?? CLIENT_DEFAULTS;
      const clientKex = buildKexInit(crypto.getRandomValues(new Uint8Array(16)), proposals);
      // Pipeline identification string and KEXINIT (RFC 4253 §7.1) to save one RTT,
      // and generate ephemeral X25519 keys concurrently with peer banner/KEXINIT.
      const ephPromise = generateX25519();
      void ephPromise.catch(() => undefined);
      await conn.writeIdent(ident, signal);
      await conn.send(clientKex, signal);
      const serverIdent = await conn.readIdent(signal);

      const { hash, hostBlob, strictKex } = await clientInitialKex({
        conn,
        proposals,
        clientIdent: ident,
        serverIdent,
        clientKex,
        ephPromise,
        hostKey: opts.hostKey,
        signal,
      });

      await conn.send(serviceRequest(), signal);
      const acceptedSvc = await recvSkip(conn, false, signal);
      if (acceptedSvc[0] !== MSG.SERVICE_ACCEPT) {
        throw new SshError("ssh: service rejected");
      }
      await authenticate(conn, opts, hash, signal);

      return new Client({
        conn,
        sessionId: hash,
        ident,
        serverIdent,
        proposals,
        strictKex,
        hostBlob,
        hostKey: opts.hostKey,
        verifyHostKeyOnRekey: opts.verifyHostKeyOnRekey ?? false,
        maxRekeyHeldBytes: opts.maxRekeyHeldBytes ?? MAX_HELD_BYTES,
        rekeyAfter: opts.rekeyAfter ?? 1024 * 1024 * 1024,
        maxChannels,
      });
    } catch (error) {
      await conn.close({ force: conn.isSendBusy || Boolean(signal?.aborted) });
      throw error;
    }
  }

  /**
   * Run one command and buffer it. Pass `maxOutputBytes` to guard 128 MiB Workers
   * isolates, or prefer {@link execStream} when output may be large.
   */
  async exec(command: string, opts?: ExecOptions): Promise<ExecResult> {
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const streamed = await this.execStream(command, {
      signal,
      initialWindow: opts?.initialWindow,
    });
    const stdout: Array<Uint8Array> = [];
    const stderr: Array<Uint8Array> = [];
    const budget = { used: 0, limit: opts?.maxOutputBytes };
    const onAbort = () => {
      void streamed.close({ timeoutMs: 100 });
    };
    try {
      const [code] = await raceAbort(
        Promise.all([
          streamed.code,
          collect(streamed.stdout, stdout, budget, onAbort),
          collect(streamed.stderr, stderr, budget, onAbort),
        ]),
        signal,
        onAbort,
      );
      const outBytes = concat(stdout);
      stdout.length = 0;
      const errBytes = concat(stderr);
      stderr.length = 0;
      return { stdout: outBytes, stderr: errBytes, code };
    } catch (error) {
      await streamed.close({ timeoutMs: 100 }).catch(() => undefined);
      throw error;
    }
  }

  /**
   * Run one command with pull-driven window backpressure.
   * Multiple channels may run concurrently up to `ConnectOptions.maxChannels`.
   */
  async execStream(command: string, opts?: ChannelOptions): Promise<ExecStream> {
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const entry = await this.openChannel(
      (localId, win) => channelOpenSession(localId, win),
      opts?.initialWindow ?? CHANNEL_WINDOW,
      signal,
    );
    try {
      const execReply = entry.enqueueReply("exec");
      const stream = this.attachExecStreams(entry, true);
      void execReply.catch((error: unknown) => {
        this.failChannel(entry, error);
      });
      await this.transmit(channelRequestExec(entry.remoteId, command), signal);
      return stream;
    } catch (error) {
      await this.abortOpenChannel(entry);
      throw error;
    }
  }

  /** Interactive shell (`pty-req`, then `shell`). Returns a stream with `.resize()`. */
  async shell(opts?: ShellOptions): Promise<ShellStream> {
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const entry = await this.openChannel(
      (localId, win) => channelOpenSession(localId, win),
      opts?.initialWindow ?? CHANNEL_WINDOW,
      signal,
    );
    try {
      const ptyReply = entry.enqueueReply("pty-req");
      await this.transmit(channelRequestPty(entry.remoteId, opts), signal);
      await raceAbort(ptyReply, signal);

      const shellReply = entry.enqueueReply("shell");
      await this.transmit(channelRequestShell(entry.remoteId), signal);
      await raceAbort(shellReply, signal);

      const stream = this.attachExecStreams(entry, true);
      return {
        ...stream,
        resize: async (columns, rows, pixelWidth = 0, pixelHeight = 0) => {
          checkChannelOpen(entry);
          await this.transmit(
            channelRequestWindowChange(entry.remoteId, columns, rows, pixelWidth, pixelHeight),
          );
        },
      };
    } catch (error) {
      await this.abortOpenChannel(entry);
      throw error;
    }
  }

  /**
   * Ask the peer to connect to `host:port` and return an `SshSocket`-compatible
   * full-duplex stream (directly passable to `Client.connect` for ProxyJump).
   */
  async directTcp(host: string, port: number, opts?: ChannelOptions): Promise<DirectTcpStream> {
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const entry = await this.openChannel(
      (localId, initialWindow) => channelOpenDirectTcp({ localId, host, port, initialWindow }),
      opts?.initialWindow ?? CHANNEL_WINDOW,
      signal,
    );
    const stream = this.attachExecStreams(entry, false);
    const closed = stream.code.then(
      () => undefined,
      (error: unknown) => {
        throw error;
      },
    );
    void closed.catch(() => undefined);
    return {
      readable: stream.stdout,
      writable: stream.stdin,
      closed,
      close: () => stream.close(),
    };
  }

  /** SFTP subsystem. Uses a 256 KiB channel window so 8 pipelined reads stay in flight. */
  async sftp(opts?: ChannelOptions): Promise<SftpClient> {
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const localWindow = opts?.initialWindow ?? SFTP_CHANNEL_WINDOW;
    const entry = await this.openChannel(
      (localId, win) => channelOpenSession(localId, win),
      localWindow,
      signal,
    );
    try {
      const subReply = entry.enqueueReply("sftp");
      await this.transmit(channelRequestSubsystem(entry.remoteId, "sftp"), signal);
      await raceAbort(subReply, signal);

      entry.mode = "raw";
      if (entry.earlyPackets.length > 0) {
        entry.rawQueue.push(...entry.earlyPackets);
        entry.earlyPackets.length = 0;
      }
      return await SftpClient.start(
        {
          localId: entry.localId,
          remoteId: entry.remoteId,
          remoteWindow: entry.remoteWindow,
          remotePacket: entry.remotePacket,
          localWindow,
          send: (payload, sig) => this.transmit(payload, sig),
          sendParts: (parts, len, sig) => this.transmitParts(parts, len, sig),
          recv: (sig) => entry.recvRaw(sig),
        },
        () => {
          this.channels.delete(entry.localId);
        },
        signal,
      );
    } catch (error) {
      await this.abortOpenChannel(entry);
      throw error;
    }
  }

  /** Close the SSH connection without blocking behind stalled writes or rekeys. */
  async close(opts?: CloseOptions): Promise<void> {
    if (this.closing) {
      await this.closed;
      return;
    }
    this.closing = true;
    const force = opts?.force ?? false;
    if (!force && !this.conn.isSendBusy && !this.conn.closed && !this.closedError) {
      const timeoutMs = Math.min(
        opts?.timeoutMs ?? DEFAULT_DISCONNECT_TIMEOUT_MS,
        DEFAULT_DISCONNECT_TIMEOUT_MS,
      );
      const disconnectSignal = combineSignal(undefined, timeoutMs);
      try {
        await this.conn.send(disconnect("closed"), disconnectSignal);
      } catch {
        /* already gone or stalled */
      }
    }
    this.failAll(new SshError("ssh: connection closed"));
    await this.conn.close({
      force: force || this.conn.isSendBusy,
      timeoutMs: opts?.timeoutMs,
    });
    this.resolveClosed();
  }

  private assertOpen(): void {
    if (this.closedError) {
      throw this.closedError;
    }
    if (this.closing || this.conn.closed) {
      throw new SshError("ssh: connection closed");
    }
  }

  private allocChannel(localWindow: number): ChannelEntry {
    this.assertOpen();
    if (this.channels.size >= this.maxChannels) {
      throw new SshError(
        this.maxChannels === 1
          ? "ssh: another channel is open"
          : `ssh: channel limit reached (${this.maxChannels})`,
      );
    }
    const localId = this.nextChannelId++ >>> 0;
    const entry = new ChannelEntry(localId, localWindow);
    this.channels.set(localId, entry);
    return entry;
  }

  private async openChannel(
    buildOpen: (localId: number, initialWindow: number) => Uint8Array,
    localWindow: number,
    signal?: AbortSignal,
  ): Promise<ChannelEntry> {
    const entry = this.allocChannel(localWindow);
    try {
      await this.transmit(buildOpen(entry.localId, localWindow), signal);
      await raceAbort(entry.openPromise, signal);
      return entry;
    } catch (error) {
      if (entry.confirmed) {
        await this.abortOpenChannel(entry);
      } else {
        this.channels.delete(entry.localId);
      }
      throw error;
    }
  }

  private async abortOpenChannel(entry: ChannelEntry): Promise<void> {
    entry.localClosed = true;
    this.channels.delete(entry.localId);
    if (entry.confirmed && !this.closing && !this.closedError && !this.conn.isSendBusy) {
      await this.transmit(channelClose(entry.remoteId)).catch(() => undefined);
    }
  }

  private transmit(payload: Uint8Array, signal?: AbortSignal): Promise<void> {
    return this.transmitParts([payload], payload.length, signal);
  }

  private transmitParts(
    parts: ReadonlyArray<Uint8Array>,
    payloadLen: number,
    signal?: AbortSignal,
  ): Promise<void> {
    this.assertOpen();
    return this.conn.withSendLock(async () => {
      this.assertOpen();
      this.outBytes += payloadLen;
      await this.conn.sendPartsUnlocked(parts, payloadLen, signal);
    });
  }

  private shouldRekey(): boolean {
    return (
      this.rekeyAfter > 0 &&
      !this.rekeying &&
      !this.closing &&
      this.inBytes + this.outBytes >= this.rekeyAfter
    );
  }

  private async runRekey(theirKex?: Uint8Array): Promise<void> {
    this.rekeying = true;
    try {
      await this.conn.withSendLock(async () => {
        await clientRekey({
          conn: this.conn,
          proposals: this.proposals,
          clientIdent: this.ident,
          serverIdent: this.serverIdent,
          sessionId: this.sessionId,
          strictKex: this.strictKex,
          hostBlob: this.hostBlob,
          verifyHostKeyOnRekey: this.verifyHostKeyOnRekey,
          maxHeldBytes: this.maxRekeyHeldBytes,
          hostKey: this.hostKey,
          theirKex,
          unlocked: true,
        });
        this.inBytes = 0;
        this.outBytes = 0;
      });
    } catch (error) {
      this.conn.poison(error);
      throw error;
    } finally {
      this.rekeying = false;
    }
  }

  private async runReader(): Promise<void> {
    try {
      while (!this.closing) {
        if (this.shouldRekey()) {
          await this.runRekey();
        }
        const payload = await recvSkip(this.conn);
        const type = payload[0];
        if (type === MSG.KEXINIT) {
          await this.runRekey(payload);
          continue;
        }
        if (type === MSG.GLOBAL_REQUEST) {
          const r = new Reader(payload);
          r.u8();
          r.text();
          if (r.bool()) {
            await this.conn.send(Uint8Array.of(MSG.REQUEST_FAILURE));
          }
          continue;
        }
        this.inBytes += payload.byteLength;
        if (isChannelMessage(type)) {
          await this.dispatchChannel(type, payload);
          continue;
        }
        if (type === MSG.UNIMPLEMENTED) {
          continue;
        }
        throw new SshError(`ssh: unexpected message ${type}`);
      }
    } catch (error) {
      if (!this.closing) {
        const err = error instanceof Error ? error : new SshError(String(error));
        this.closedError = err;
        this.conn.poison(err);
        this.failAll(err);
        await this.conn.close({ force: true }).catch(() => undefined);
      }
    } finally {
      this.resolveClosed();
    }
  }

  private async dispatchChannel(type: number, payload: Uint8Array): Promise<void> {
    const r = new Reader(payload);
    r.u8();
    const localId = r.u32();
    const entry = this.channels.get(localId);
    if (!entry) {
      return;
    }
    if (!entry.confirmed) {
      if (type === MSG.CHANNEL_OPEN_CONFIRMATION) {
        entry.remoteId = r.u32();
        entry.remoteWindow = r.u32();
        const rawPacket = r.u32();
        entry.remotePacket = Math.min(rawPacket || CHANNEL_MAX_PACKET, CHANNEL_MAX_PACKET);
        entry.confirmed = true;
        entry.resolveOpen();
        return;
      }
      if (type === MSG.CHANNEL_OPEN_FAILURE) {
        const code = r.u32();
        const desc = r.remaining() >= 4 ? r.text() : "";
        this.channels.delete(localId);
        entry.rejectOpen(
          new SshError(
            desc
              ? `ssh: channel open failed (${code}: ${desc})`
              : `ssh: channel open failed (${code})`,
          ),
        );
        return;
      }
      throw new SshError("ssh: expected channel confirmation");
    }

    if (entry.mode === "raw") {
      entry.pushRaw(payload);
      if (type === MSG.CHANNEL_CLOSE) {
        entry.remoteClosed = true;
        this.channels.delete(localId);
      }
      return;
    }

    if (type === MSG.CHANNEL_SUCCESS || type === MSG.CHANNEL_FAILURE) {
      entry.resolveReply(type === MSG.CHANNEL_SUCCESS);
      return;
    }
    if (type === MSG.CHANNEL_WINDOW_ADJUST) {
      entry.remoteWindow = addWindow(entry.remoteWindow, r.u32());
      entry.wakeWriter();
      return;
    }

    if (entry.mode === "opening") {
      if (
        type === MSG.CHANNEL_DATA ||
        type === MSG.CHANNEL_EXTENDED_DATA ||
        type === MSG.CHANNEL_REQUEST ||
        type === MSG.CHANNEL_EOF ||
        type === MSG.CHANNEL_CLOSE
      ) {
        if (entry.earlyBytes + payload.byteLength > entry.localWindow + 64 * 1024) {
          throw new SshError("ssh: channel buffer exceeded before ready");
        }
        entry.earlyPackets.push(payload);
        entry.earlyBytes += payload.byteLength;
        return;
      }
      throw new SshError(`ssh: unexpected channel message ${type}`);
    }

    await this.dispatchStreamPacket(entry, type, r);
  }

  private async dispatchStreamPacket(entry: ChannelEntry, type: number, r: Reader): Promise<void> {
    if (type === MSG.CHANNEL_DATA || type === MSG.CHANNEL_EXTENDED_DATA) {
      const isExtended = type === MSG.CHANNEL_EXTENDED_DATA;
      const dataType = isExtended ? r.u32() : 0;
      const data = r.strView();
      if (data.byteLength > entry.localLeft) {
        throw new SshError("ssh: channel window exceeded");
      }
      entry.localLeft -= data.byteLength;
      if (data.byteLength === 0) {
        return;
      }
      if (!isExtended) {
        entry.stdout?.push(data);
      } else if (dataType === 1 && entry.stderr) {
        entry.stderr.push(data);
      } else {
        // Extended data type not exposed (or directTcp): credit immediately.
        this.creditChannel(entry, data.byteLength);
      }
      return;
    }
    if (type === MSG.CHANNEL_REQUEST) {
      const name = r.text();
      const wantReply = r.bool();
      let handled = false;
      if (name === "exit-status") {
        entry.exitStatus = r.u32();
        handled = true;
      } else if (name === "exit-signal") {
        handled = true;
      }
      if (wantReply) {
        await this.transmit(channelReply(entry.remoteId, handled)).catch(() => undefined);
      }
      return;
    }
    if (type === MSG.CHANNEL_EOF) {
      entry.remoteEof = true;
      entry.stdout?.eof();
      entry.stderr?.eof();
      return;
    }
    if (type === MSG.CHANNEL_CLOSE) {
      entry.remoteClosed = true;
      entry.remoteEof = true;
      entry.wakeWriter();
      entry.stdout?.eof();
      entry.stderr?.eof();
      this.channels.delete(entry.localId);
      if (!entry.eofSent) {
        entry.eofSent = true;
        await this.transmit(channelEof(entry.remoteId)).catch(() => undefined);
      }
      if (!entry.localClosed) {
        entry.localClosed = true;
        await this.transmit(channelClose(entry.remoteId)).catch(() => undefined);
      }
      entry.finishCode();
      return;
    }
    throw new SshError(`ssh: unexpected channel message ${type}`);
  }

  private creditChannel(entry: ChannelEntry, bytes: number): void {
    if (bytes <= 0 || entry.localClosed || entry.remoteClosed || entry.remoteEof) {
      return;
    }
    entry.uncredited += bytes;
    if (entry.uncredited >= entry.localWindow >>> 1) {
      const add = entry.uncredited;
      entry.uncredited = 0;
      entry.localLeft = addWindow(entry.localLeft, add);
      void this.transmit(windowAdjust(entry.remoteId, add)).catch(() => undefined);
    }
  }

  private sendChannelEof(entry: ChannelEntry): Promise<void> {
    if (entry.eofSent || entry.localClosed || entry.remoteClosed) {
      return Promise.resolve();
    }
    entry.eofSent = true;
    return this.transmit(channelEof(entry.remoteId));
  }

  private requestChannelClose(entry: ChannelEntry): Promise<void> {
    const tasks: Array<Promise<void>> = [];
    if (!entry.eofSent && !entry.remoteClosed) {
      entry.eofSent = true;
      tasks.push(this.transmit(channelEof(entry.remoteId)).catch(() => undefined));
    }
    if (!entry.localClosed) {
      entry.localClosed = true;
      entry.wakeWriter();
      tasks.push(this.transmit(channelClose(entry.remoteId)).catch(() => undefined));
    }
    return Promise.all(tasks).then(() => undefined);
  }

  private attachExecStreams(entry: ChannelEntry, withStderr: boolean): ExecStream {
    const onAllCancelled = () => {
      const outCancelled = entry.stdout?.cancelled ?? true;
      const errCancelled = entry.stderr?.cancelled ?? true;
      if (outCancelled && errCancelled) {
        void this.requestChannelClose(entry);
      }
    };
    const stdout = new WindowStream(
      (bytes) => this.creditChannel(entry, bytes),
      (dropped) => {
        if (entry.stderr && !entry.stderr.cancelled) {
          this.creditChannel(entry, dropped);
        }
        onAllCancelled();
      },
    );
    const stderr = withStderr
      ? new WindowStream(
          (bytes) => this.creditChannel(entry, bytes),
          (dropped) => {
            if (!stdout.cancelled) {
              this.creditChannel(entry, dropped);
            }
            onAllCancelled();
          },
        )
      : null;

    entry.stdout = stdout;
    entry.stderr = stderr;
    entry.mode = "stream";

    if (entry.earlyPackets.length > 0) {
      const pending = entry.earlyPackets.splice(0);
      entry.earlyBytes = 0;
      for (const pkt of pending) {
        const r = new Reader(pkt);
        const type = r.u8();
        r.u32();
        void this.dispatchStreamPacket(entry, type, r).catch((error: unknown) => {
          this.failChannel(entry, error);
        });
      }
    }

    const stdin = new WritableStream<Uint8Array>({
      write: (chunk) => this.writeStdin(entry, chunk),
      close: () => this.sendChannelEof(entry),
      abort: () => this.sendChannelEof(entry).catch(() => undefined),
    });

    const close = async (opts?: { timeoutMs?: number }): Promise<void> => {
      stdout.eof();
      stderr?.eof();
      await this.requestChannelClose(entry);
      if (entry.settled) {
        return;
      }
      const timeoutMs = opts?.timeoutMs ?? DEFAULT_CHANNEL_CLOSE_TIMEOUT_MS;
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        await Promise.race([
          entry.codePromise.catch(() => undefined),
          new Promise<void>((resolve) => {
            timer = setTimeout(resolve, timeoutMs);
          }),
        ]);
      } finally {
        if (timer !== undefined) {
          clearTimeout(timer);
        }
      }
      if (!entry.settled) {
        this.channels.delete(entry.localId);
        entry.finishCode();
      }
    };

    return {
      stdout: stdout.stream,
      stderr: stderr ? stderr.stream : new ReadableStream<Uint8Array>({ start: (c) => c.close() }),
      stdin,
      code: entry.codePromise,
      close,
    };
  }

  private async writeStdin(entry: ChannelEntry, chunk: Uint8Array): Promise<void> {
    let offset = 0;
    while (offset < chunk.length) {
      checkChannelOpen(entry);
      while (entry.remoteWindow <= 0) {
        checkChannelOpen(entry);
        await entry.waitWindow();
      }
      const n = Math.min(chunk.length - offset, entry.remoteWindow, entry.remotePacket);
      entry.remoteWindow -= n;
      const slice = chunk.subarray(offset, offset + n);
      await this.transmitParts([channelDataHeader(entry.remoteId, n), slice], 9 + n);
      offset += n;
    }
  }

  private failChannel(entry: ChannelEntry, error: unknown): void {
    const err = error instanceof Error ? error : new SshError(String(error));
    this.channels.delete(entry.localId);
    entry.fail(err);
  }

  private failAll(error: Error): void {
    for (const entry of this.channels.values()) {
      entry.fail(error);
    }
    this.channels.clear();
  }
}

class ChannelEntry {
  readonly localId: number;
  readonly localWindow: number;
  readonly openPromise: Promise<void>;
  readonly resolveOpen: () => void;
  readonly rejectOpen: (error: Error) => void;
  readonly codePromise: Promise<number | null>;
  private readonly resolveCode: (code: number | null) => void;
  private readonly rejectCode: (error: Error) => void;

  remoteId = 0;
  remoteWindow = 0;
  remotePacket = CHANNEL_MAX_PACKET;
  localLeft: number;
  uncredited = 0;
  confirmed = false;
  mode: "opening" | "stream" | "raw" = "opening";
  eofSent = false;
  localClosed = false;
  remoteEof = false;
  remoteClosed = false;
  settled = false;
  exitStatus: number | null = null;
  error: Error | null = null;

  stdout: WindowStream | null = null;
  stderr: WindowStream | null = null;

  readonly earlyPackets: Array<Uint8Array> = [];
  earlyBytes = 0;
  readonly rawQueue: Array<Uint8Array> = [];
  private rawHead = 0;
  private rawWaiter: {
    resolve: (pkt: Uint8Array) => void;
    reject: (err: Error) => void;
  } | null = null;
  private windowWaiter: (() => void) | null = null;
  private readonly replyQueue: Array<{
    what: string;
    resolve: () => void;
    reject: (err: Error) => void;
  }> = [];

  constructor(localId: number, localWindow: number) {
    this.localId = localId;
    this.localWindow = localWindow;
    this.localLeft = localWindow;
    let resolveOpen!: () => void;
    let rejectOpen!: (err: Error) => void;
    this.openPromise = new Promise<void>((resolve, reject) => {
      resolveOpen = resolve;
      rejectOpen = reject;
    });
    void this.openPromise.catch(() => undefined);
    this.resolveOpen = resolveOpen;
    this.rejectOpen = rejectOpen;

    let resolveCode!: (code: number | null) => void;
    let rejectCode!: (err: Error) => void;
    this.codePromise = new Promise<number | null>((resolve, reject) => {
      resolveCode = resolve;
      rejectCode = reject;
    });
    void this.codePromise.catch(() => undefined);
    this.resolveCode = resolveCode;
    this.rejectCode = rejectCode;
  }

  enqueueReply(what: string): Promise<void> {
    if (this.error) {
      return Promise.reject(this.error);
    }
    return new Promise<void>((resolve, reject) => {
      this.replyQueue.push({ what, resolve, reject });
    });
  }

  resolveReply(ok: boolean): void {
    const next = this.replyQueue.shift();
    if (!next) {
      return;
    }
    if (ok) {
      next.resolve();
    } else {
      next.reject(new SshError(`ssh: ${next.what} rejected`));
    }
  }

  waitWindow(): Promise<void> {
    return new Promise<void>((resolve) => {
      const prev = this.windowWaiter;
      this.windowWaiter = () => {
        prev?.();
        resolve();
      };
    });
  }

  wakeWriter(): void {
    const fn = this.windowWaiter;
    this.windowWaiter = null;
    fn?.();
  }

  pushRaw(payload: Uint8Array): void {
    if (this.rawWaiter) {
      const waiter = this.rawWaiter;
      this.rawWaiter = null;
      waiter.resolve(payload);
      return;
    }
    this.rawQueue.push(payload);
  }

  recvRaw(signal?: AbortSignal): Promise<Uint8Array> {
    if (this.rawHead < this.rawQueue.length) {
      const pkt = this.rawQueue[this.rawHead++];
      if (this.rawHead >= this.rawQueue.length) {
        this.rawQueue.length = 0;
        this.rawHead = 0;
      } else if (this.rawHead >= 32 && this.rawHead * 2 >= this.rawQueue.length) {
        this.rawQueue.splice(0, this.rawHead);
        this.rawHead = 0;
      }
      return Promise.resolve(pkt);
    }
    if (this.error) {
      return Promise.reject(this.error);
    }
    if (this.remoteClosed) {
      return Promise.reject(new SshError("ssh: channel closed"));
    }
    const pending = new Promise<Uint8Array>((resolve, reject) => {
      this.rawWaiter = { resolve, reject };
    });
    return raceAbort(pending, signal, () => {
      this.rawWaiter = null;
    });
  }

  finishCode(): void {
    if (this.settled) {
      return;
    }
    this.settled = true;
    this.resolveCode(this.exitStatus);
  }

  fail(error: Error): void {
    if (!this.error) {
      this.error = error;
    }
    this.localClosed = true;
    this.remoteClosed = true;
    if (!this.confirmed) {
      this.rejectOpen(error);
    }
    while (this.replyQueue.length > 0) {
      this.replyQueue.shift()?.reject(error);
    }
    this.wakeWriter();
    if (this.rawWaiter) {
      const waiter = this.rawWaiter;
      this.rawWaiter = null;
      waiter.reject(error);
    }
    this.earlyPackets.length = 0;
    this.earlyBytes = 0;
    this.rawQueue.length = 0;
    this.rawHead = 0;
    this.stdout?.fail(error);
    this.stderr?.fail(error);
    if (!this.settled) {
      this.settled = true;
      this.rejectCode(error);
    }
  }
}

function checkChannelOpen(entry: ChannelEntry): void {
  if (entry.error) {
    throw entry.error;
  }
  if (entry.localClosed || entry.remoteClosed) {
    throw new SshError("ssh: channel closed");
  }
}

/**
 * Pull-driven stream with `highWaterMark: 0`.
 * Never blocks the transport reader loop; credits the SSH receive window only
 * when the consumer reads a chunk (or cancels the stream).
 */
class WindowStream {
  readonly stream: ReadableStream<Uint8Array>;
  private controller!: ReadableStreamDefaultController<Uint8Array>;
  private readonly chunks: Array<Uint8Array> = [];
  private head = 0;
  private queuedBytes = 0;
  private waiting = false;
  private eofFlag = false;
  private closedFlag = false;
  cancelled = false;
  private readonly onConsumed: (bytes: number) => void;
  private readonly onCancel: (droppedBytes: number) => void;

  constructor(onConsumed: (bytes: number) => void, onCancel: (droppedBytes: number) => void) {
    this.onConsumed = onConsumed;
    this.onCancel = onCancel;
    this.stream = new ReadableStream<Uint8Array>(
      {
        start: (controller) => {
          this.controller = controller;
        },
        pull: () => {
          if (this.head < this.chunks.length) {
            const chunk = this.chunks[this.head++];
            if (this.head >= this.chunks.length) {
              this.chunks.length = 0;
              this.head = 0;
            } else if (this.head >= 32 && this.head * 2 >= this.chunks.length) {
              this.chunks.splice(0, this.head);
              this.head = 0;
            }
            this.queuedBytes -= chunk.byteLength;
            this.controller.enqueue(chunk);
            this.onConsumed(chunk.byteLength);
            if (this.eofFlag && this.head >= this.chunks.length) {
              this.finishClose();
            }
            return;
          }
          if (this.eofFlag) {
            this.finishClose();
            return;
          }
          this.waiting = true;
        },
        cancel: () => {
          if (this.cancelled) {
            return;
          }
          this.cancelled = true;
          this.closedFlag = true;
          this.waiting = false;
          const dropped = this.queuedBytes;
          this.chunks.length = 0;
          this.head = 0;
          this.queuedBytes = 0;
          this.onCancel(dropped);
        },
      },
      { highWaterMark: 0 },
    );
  }

  push(chunk: Uint8Array): void {
    if (chunk.byteLength === 0) {
      return;
    }
    if (this.cancelled || this.closedFlag || this.eofFlag) {
      this.onConsumed(chunk.byteLength);
      return;
    }
    if (this.waiting) {
      this.waiting = false;
      this.controller.enqueue(chunk);
      this.onConsumed(chunk.byteLength);
      return;
    }
    this.chunks.push(chunk);
    this.queuedBytes += chunk.byteLength;
  }

  eof(): void {
    if (this.eofFlag || this.closedFlag) {
      return;
    }
    this.eofFlag = true;
    if (this.head >= this.chunks.length) {
      this.finishClose();
    }
  }

  fail(error: Error): void {
    if (this.closedFlag) {
      return;
    }
    this.closedFlag = true;
    this.eofFlag = true;
    this.waiting = false;
    this.chunks.length = 0;
    this.head = 0;
    this.queuedBytes = 0;
    try {
      this.controller.error(error);
    } catch {
      /* already closed */
    }
  }

  private finishClose(): void {
    if (this.closedFlag) {
      return;
    }
    this.closedFlag = true;
    this.waiting = false;
    try {
      this.controller.close();
    } catch {
      /* already closed */
    }
  }
}

async function collect(
  stream: ReadableStream<Uint8Array>,
  into: Array<Uint8Array>,
  budget: { used: number; limit?: number },
  onOverflow: () => void,
): Promise<void> {
  const reader = stream.getReader();
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        return;
      }
      if (value.length > 0) {
        budget.used += value.length;
        if (budget.limit !== undefined && budget.used > budget.limit) {
          onOverflow();
          await reader.cancel().catch(() => undefined);
          throw new SshError(`ssh: command output exceeded limit (${budget.limit} bytes)`);
        }
        into.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }
}

async function authenticate(
  conn: Conn,
  opts: ConnectOptions,
  sessionId: Uint8Array,
  signal?: AbortSignal,
): Promise<void> {
  let reply: Uint8Array | null = null;
  if (opts.identity) {
    const blob = opts.identity.publicBlob;
    const algos = identityAlgorithms(opts.identity);
    for (const [index, algo] of algos.entries()) {
      const toSign = new Writer(128 + opts.username.length + blob.length)
        .str(sessionId)
        .u8(MSG.USERAUTH_REQUEST)
        .str(opts.username)
        .str("ssh-connection")
        .str("publickey")
        .bool(true)
        .str(algo)
        .str(blob)
        .bytes();
      const sig = await signWithIdentity(opts.identity, algo, toSign);
      await conn.send(
        new Writer(128 + opts.username.length + blob.length + sig.length)
          .u8(MSG.USERAUTH_REQUEST)
          .str(opts.username)
          .str("ssh-connection")
          .str("publickey")
          .bool(true)
          .str(algo)
          .str(blob)
          .str(sig)
          .bytes(),
        signal,
      );
      reply = await recvSkip(conn, true, signal);
      if (reply[0] === MSG.USERAUTH_SUCCESS) {
        return;
      }
      // An RSA key is retried with rsa-sha2-256 when the server still offers publickey.
      if (reply[0] !== MSG.USERAUTH_FAILURE || index === algos.length - 1) {
        break;
      }
      const r = new Reader(reply);
      r.u8();
      if (!r.names().includes("publickey")) {
        break;
      }
    }
    if (reply?.[0] === MSG.USERAUTH_FAILURE && opts.password !== undefined) {
      const r = new Reader(reply);
      r.u8();
      const methods = r.names();
      if (methods.includes("password")) {
        reply = null;
      }
    }
  }
  if (!reply && opts.password !== undefined) {
    await conn.send(
      new Writer(64 + opts.username.length + opts.password.length * 3)
        .u8(MSG.USERAUTH_REQUEST)
        .str(opts.username)
        .str("ssh-connection")
        .str("password")
        .bool(false)
        .str(opts.password)
        .bytes(),
      signal,
    );
    reply = await recvSkip(conn, true, signal);
    if (reply[0] === MSG.USERAUTH_SUCCESS) {
      return;
    }
  }
  if (reply && reply[0] === MSG.USERAUTH_FAILURE) {
    const methods = new Reader(reply);
    methods.u8();
    throw new SshError(`ssh: authentication failed (${methods.text()})`);
  }
  throw new SshError("ssh: authentication failed");
}

export type TextResult = {
  stdout: string;
  stderr: string;
  code: number | null;
};

export function textResult(result: ExecResult): TextResult {
  return {
    stdout: utf8Decode(result.stdout),
    stderr: utf8Decode(result.stderr),
    code: result.code,
  };
}
