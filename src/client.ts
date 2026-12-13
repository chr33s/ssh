import { serveAgentChannel } from "./agent.ts";
import type { SshAgent } from "./agent.ts";
import { consumeTransportNoise, hasAuthConfig, recvAuthPacket, runAuthentication } from "./auth.ts";
import type { AuthOptions } from "./auth.ts";
import { combineSignal, concat, raceAbort, Reader, utf8Decode, Writer } from "./bytes.ts";
import {
  addWindow,
  CHANNEL_MAX_PACKET,
  CHANNEL_WINDOW,
  channelClose,
  channelDataHeader,
  channelEof,
  channelOpenConfirmation,
  channelOpenDirectStreamLocal,
  channelOpenDirectTcp,
  channelOpenFailure,
  channelOpenSession,
  channelReply,
  channelRequestAgentForward,
  channelRequestEnv,
  channelRequestExec,
  channelRequestPty,
  channelRequestShell,
  channelRequestSignal,
  channelRequestSubsystem,
  channelRequestWindowChange,
  channelRequestX11,
  guardX11,
  resolveX11Auth,
  SFTP_CHANNEL_WINDOW,
  windowAdjust,
} from "./channels.ts";
import type { PtyOptions, X11Auth, X11Options } from "./channels.ts";
import { Conn } from "./conn.ts";
import type { CloseOptions } from "./conn.ts";
import { SshError } from "./errors.ts";
import { generateX25519 } from "./kex.ts";
import { verifyHostSignature } from "./keys.ts";
import type { HostKeyInfo } from "./keys.ts";
import {
  buildKexInit,
  disconnect,
  globalRequest,
  isChannelMessage,
  MSG,
  parseHostKeys,
  serviceRequest,
} from "./messages.ts";
import { availableProposals, CLIENT_DEFAULTS } from "./negotiate.ts";
import type { Negotiated, Proposals } from "./negotiate.ts";
import { clientInitialKex, clientRekey, MAX_HELD_BYTES } from "./rekey.ts";
import { SftpClient } from "./sftp.ts";
import type { SftpStats } from "./sftp.ts";
import type { SshSocket } from "./socket.ts";
import type { TraceFn } from "./trace.ts";

export const CLIENT_IDENT = "SSH-2.0-ssh2-cf_0.4";

const DEFAULT_MAX_CHANNELS = 16;
const DEFAULT_CHANNEL_CLOSE_TIMEOUT_MS = 1000;
const DEFAULT_DISCONNECT_TIMEOUT_MS = 250;
const DEFAULT_KEEPALIVE_COUNT_MAX = 3;

export type ForwardedTcpInfo = {
  boundAddr: string;
  boundPort: number;
  originAddr: string;
  originPort: number;
};

export type ForwardedStreamLocalInfo = {
  socketPath: string;
};

export type X11ConnectionInfo = {
  originAddr: string;
  originPort: number;
};

export type ExitSignal = {
  signal: string;
  coreDumped: boolean;
  message: string;
  lang: string;
};

export type ForwardHandle = {
  port: number;
  close(): Promise<void>;
};

export type StreamLocalForwardHandle = {
  socketPath: string;
  close(): Promise<void>;
};

export type ConnectOptions = AuthOptions & {
  /** Return false to reject. There is no default trust-on-first-use. */
  hostKey: (info: HostKeyInfo) => boolean | Promise<boolean>;
  proposals?: Proposals;
  ident?: string;
  trace?: TraceFn;
  /** Bytes of payload after auth before the next key exchange. Default is 1 GiB. */
  rekeyAfter?: number;
  /** Elapsed milliseconds before the next key exchange (optional). */
  rekeyAfterMs?: number;
  /** Maximum concurrent open channels on this connection. Default is 16. */
  maxChannels?: number;
  /** Re-invoke `hostKey` callback during rekey even when host key bytes are unchanged. Default false. */
  verifyHostKeyOnRekey?: boolean;
  /** Maximum bytes queued during rekey before failing. Default 2 MiB. */
  maxRekeyHeldBytes?: number;
  /** Send `keepalive@openssh.com` global requests every N ms (0/undefined disables). */
  keepaliveIntervalMs?: number;
  /** Unanswered keepalives before disconnecting. Default 3. */
  keepaliveCountMax?: number;
  /** Called if the server sends pre-identification greeting lines. */
  onGreeting?: (greeting: string) => void;
  /** Called after initial KEX and after every rekey with negotiated algorithms. */
  onHandshake?: (negotiated: Negotiated) => void;
  /** Called when the server announces its host keys via `hostkeys-00@openssh.com`. */
  onHostKeys?: (keys: Array<Uint8Array<ArrayBuffer>>) => void;
  /** Called when the server opens an incoming X11 channel. */
  onX11?: (info: X11ConnectionInfo, stream: DirectTcpStream) => void;
  signal?: AbortSignal;
  timeoutMs?: number;
};

export type ChannelOptions = {
  signal?: AbortSignal;
  timeoutMs?: number;
  /** Initial local SSH receive window in bytes. */
  initialWindow?: number;
};

export type DirectTcpOptions = ChannelOptions & {
  originHost?: string;
  originPort?: number;
};

export type SessionRequestOptions = {
  /** Environment variables to send via `env` channel requests before exec/shell. */
  env?: Record<string, string>;
  /** Request `auth-agent-req@openssh.com` forwarding on this session. */
  agentForward?: boolean;
  /** Request `x11-req` forwarding on this session. */
  x11?: boolean | X11Options;
};

export type ExecStreamOptions = ChannelOptions &
  SessionRequestOptions & {
    /** Allocate a pseudo-TTY before executing the command. */
    pty?: boolean | PtyOptions;
  };

export type ExecOptions = ExecStreamOptions & {
  /** Reject and close the channel if combined stdout + stderr exceeds this many bytes. */
  maxOutputBytes?: number;
};

export type ExecResult = {
  stdout: Uint8Array<ArrayBuffer>;
  stderr: Uint8Array<ArrayBuffer>;
  code: number | null;
  exitSignal?: ExitSignal | null;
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
  exitSignal: Promise<ExitSignal | null>;
  signal(name: string): Promise<void>;
  close(opts?: { timeoutMs?: number }): Promise<void>;
};

export type ShellStream = ExecStream & {
  resize(columns: number, rows: number, pixelWidth?: number, pixelHeight?: number): Promise<void>;
};

/** `SshSocket`-compatible forwarded TCP/streamlocal channel (usable with `Client.connect` for ProxyJump). */
export type DirectTcpStream = SshSocket;

export type { CloseOptions, SftpStats };

export type ShellOptions = ChannelOptions &
  SessionRequestOptions &
  PtyOptions & {
    /** Set `false` to open a shell without allocating a PTY (default `true`). */
    pty?: boolean | PtyOptions;
  };

type GlobalReplyWaiter = {
  resolve: (reply: { ok: boolean; data: Uint8Array }) => void;
  reject: (error: Error) => void;
};

export class Client {
  readonly closed: Promise<void>;
  private readonly extensions: Map<string, string>;
  private readonly resolveClosed: () => void;
  private readonly conn: Conn;
  private readonly channels = new Map<number, ChannelEntry>();
  private readonly globalWaiters: Array<GlobalReplyWaiter> = [];
  private readonly tcpForwardHandlers = new Map<
    string,
    (info: ForwardedTcpInfo, stream: DirectTcpStream) => void
  >();
  private readonly streamLocalForwardHandlers = new Map<
    string,
    (info: ForwardedStreamLocalInfo, stream: DirectTcpStream) => void
  >();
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
  private readonly rekeyAfterMs: number;
  private readonly agent?: SshAgent;
  private readonly onHandshake?: (negotiated: Negotiated) => void;
  private readonly onHostKeys?: (keys: Array<Uint8Array<ArrayBuffer>>) => void;
  private readonly onX11?: (info: X11ConnectionInfo, stream: DirectTcpStream) => void;
  private keepaliveTimer: ReturnType<typeof setInterval> | null = null;
  private rekeyTimer: ReturnType<typeof setInterval> | null = null;
  /** Set once a session's `auth-agent-req` succeeded; gates inbound `auth-agent` channels. */
  /** Sessions whose `auth-agent-req` succeeded; inbound agent channels need a live one. */
  private readonly agentSessions = new Set<ChannelEntry>();
  /** Cookies from successful `x11-req`s, per session; inbound `x11` needs a live one. */
  private readonly x11Auths = new Map<ChannelEntry, X11Auth>();
  private keepaliveMissed = 0;
  private lastRekeyAt = Date.now();
  private inBytes = 0;
  private outBytes = 0;
  private rekeying = false;
  private pendingManualRekey: {
    resolve: () => void;
    reject: (error: Error) => void;
  } | null = null;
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
    rekeyAfterMs: number;
    maxChannels: number;
    serverExtensions: Map<string, string>;
    agent?: SshAgent;
    onHandshake?: (negotiated: Negotiated) => void;
    onHostKeys?: (keys: Array<Uint8Array<ArrayBuffer>>) => void;
    onX11?: (info: X11ConnectionInfo, stream: DirectTcpStream) => void;
    keepaliveIntervalMs?: number;
    keepaliveCountMax?: number;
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
    this.rekeyAfterMs = init.rekeyAfterMs;
    this.maxChannels = init.maxChannels;
    this.extensions = init.serverExtensions;
    this.agent = init.agent;
    this.onHandshake = init.onHandshake;
    this.onHostKeys = init.onHostKeys;
    this.onX11 = init.onX11;
    let resolveClosed!: () => void;
    this.closed = new Promise<void>((resolve) => {
      resolveClosed = resolve;
    });
    this.resolveClosed = resolveClosed;
    if (init.keepaliveIntervalMs && init.keepaliveIntervalMs > 0) {
      const maxMissed = init.keepaliveCountMax ?? DEFAULT_KEEPALIVE_COUNT_MAX;
      this.startKeepalive(init.keepaliveIntervalMs, maxMissed);
    }
    if (this.rekeyAfterMs > 0) {
      // The reader only checks `rekeyAfterMs` when it wakes; a quiet session needs a nudge.
      this.rekeyTimer = setInterval(
        () => {
          if (
            !this.closing &&
            !this.closedError &&
            Date.now() - this.lastRekeyAt >= this.rekeyAfterMs
          ) {
            this.conn.wake();
          }
        },
        Math.max(1, Math.floor(this.rekeyAfterMs / 4)),
      );
    }
    void this.runReader();
  }

  /** Extensions the server announced in EXT_INFO (RFC 8308), updated as more arrive. */
  get serverExtensions(): ReadonlyMap<string, string> {
    return this.extensions;
  }

  static async connect(socket: SshSocket, opts: ConnectOptions): Promise<Client> {
    if (!hasAuthConfig(opts)) {
      throw new SshError("ssh: password or identity required");
    }
    const maxChannels = opts.maxChannels ?? DEFAULT_MAX_CHANNELS;
    if (!Number.isInteger(maxChannels) || maxChannels < 1) {
      throw new SshError("ssh: maxChannels must be a positive integer");
    }
    const signal = combineSignal(opts.signal, opts.timeoutMs);
    const conn = new Conn(socket, "client", opts.trace);
    const serverExtensions = new Map<string, string>();
    try {
      const ident = opts.ident ?? CLIENT_IDENT;
      // Probe algorithm support and generate ephemeral X25519 keys while the identification
      // line goes out; then pipeline KEXINIT (RFC 4253 §7.1) to save one RTT.
      const proposalsPromise = availableProposals(opts.proposals ?? CLIENT_DEFAULTS);
      void proposalsPromise.catch(() => undefined);
      const ephPromise = generateX25519();
      void ephPromise.catch(() => undefined);
      await conn.writeIdent(ident, signal);
      const proposals = await proposalsPromise;
      const clientKex = buildKexInit(crypto.getRandomValues(new Uint8Array(16)), proposals);
      await conn.send(clientKex, signal);
      const serverIdent = await conn.readIdent(signal, opts.onGreeting);

      const { hash, hostBlob, strictKex, negotiated } = await clientInitialKex({
        conn,
        proposals,
        clientIdent: ident,
        serverIdent,
        clientKex,
        ephPromise,
        hostKey: opts.hostKey,
        signal,
      });
      opts.onHandshake?.(negotiated);

      await conn.send(serviceRequest(), signal);
      const acceptedSvc = await recvAuthPacket(conn, serverExtensions, opts.onBanner, signal);
      if (acceptedSvc[0] !== MSG.SERVICE_ACCEPT) {
        throw new SshError("ssh: service rejected");
      }
      await runAuthentication(conn, opts, hash, serverExtensions, signal);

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
        rekeyAfterMs: opts.rekeyAfterMs ?? 0,
        maxChannels,
        serverExtensions,
        agent: opts.agent,
        onHandshake: opts.onHandshake,
        onHostKeys: opts.onHostKeys,
        onX11: opts.onX11,
        keepaliveIntervalMs: opts.keepaliveIntervalMs,
        keepaliveCountMax: opts.keepaliveCountMax,
      });
    } catch (error) {
      await conn.close({ force: conn.isSendBusy || Boolean(signal?.aborted) });
      throw error;
    }
  }

  /** Trigger an explicit SSH key re-exchange. */
  async rekey(opts?: { signal?: AbortSignal; timeoutMs?: number }): Promise<void> {
    this.assertOpen();
    if (this.pendingManualRekey || this.rekeying) {
      throw new SshError("ssh: rekey already in progress");
    }
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    let resolve!: () => void;
    let reject!: (error: Error) => void;
    const done = new Promise<void>((res, rej) => {
      resolve = res;
      reject = rej;
    });
    void done.catch(() => undefined);
    const pending = { resolve, reject };
    this.pendingManualRekey = pending;
    // The reader runs the exchange (send lock held from KEXINIT to NEWKEYS, inbound non-kex
    // packets parked), so no channel traffic can slip in after our KEXINIT (RFC 4253 §7.1).
    this.conn.wake();
    try {
      await raceAbort(done, signal);
    } catch (error) {
      // Aborted before the reader picked it up: withdraw the request.
      if (this.pendingManualRekey === pending) {
        this.pendingManualRekey = null;
      }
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
      ...opts,
      signal,
      timeoutMs: undefined,
    });
    const stdout: Array<Uint8Array> = [];
    const stderr: Array<Uint8Array> = [];
    const budget = { used: 0, limit: opts?.maxOutputBytes };
    const onAbort = () => {
      void streamed.close({ timeoutMs: 100 });
    };
    try {
      const [code, exitSignal] = await raceAbort(
        Promise.all([
          streamed.code,
          streamed.exitSignal,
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
      return exitSignal
        ? { stdout: outBytes, stderr: errBytes, code, exitSignal }
        : { stdout: outBytes, stderr: errBytes, code };
    } catch (error) {
      await streamed.close({ timeoutMs: 100 }).catch(() => undefined);
      throw error;
    }
  }

  /**
   * Run one command with pull-driven window backpressure.
   * Multiple channels may run concurrently up to `ConnectOptions.maxChannels`.
   */
  async execStream(command: string, opts?: ExecStreamOptions): Promise<ExecStream> {
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const entry = await this.openChannel(
      (localId, win) => channelOpenSession(localId, win),
      opts?.initialWindow ?? CHANNEL_WINDOW,
      signal,
    );
    try {
      await this.sendSessionPreRequests(entry, opts, signal);
      if (opts?.pty) {
        const ptyOpts = opts.pty === true ? undefined : opts.pty;
        const ptyReply = entry.enqueueReply("pty-req");
        await this.transmit(channelRequestPty(entry.remoteId, ptyOpts), signal);
        await raceAbort(ptyReply, signal);
      }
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

  /** Interactive shell (`pty-req` unless `pty: false`, then `shell`). Returns a stream with `.resize()`. */
  async shell(opts?: ShellOptions): Promise<ShellStream> {
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const entry = await this.openChannel(
      (localId, win) => channelOpenSession(localId, win),
      opts?.initialWindow ?? CHANNEL_WINDOW,
      signal,
    );
    try {
      await this.sendSessionPreRequests(entry, opts, signal);
      if (opts?.pty !== false) {
        const ptyOpts: PtyOptions = typeof opts?.pty === "object" ? opts.pty : (opts ?? {});
        const ptyReply = entry.enqueueReply("pty-req");
        await this.transmit(channelRequestPty(entry.remoteId, ptyOpts), signal);
        await raceAbort(ptyReply, signal);
      }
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

  /** Start an arbitrary SSH subsystem (e.g. `"netconf"`, `"sftp"`) as a streaming channel. */
  async subsys(name: string, opts?: ChannelOptions): Promise<ExecStream> {
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const entry = await this.openChannel(
      (localId, win) => channelOpenSession(localId, win),
      opts?.initialWindow ?? CHANNEL_WINDOW,
      signal,
    );
    try {
      const subReply = entry.enqueueReply(name);
      await this.transmit(channelRequestSubsystem(entry.remoteId, name), signal);
      await raceAbort(subReply, signal);
      return this.attachExecStreams(entry, true);
    } catch (error) {
      await this.abortOpenChannel(entry);
      throw error;
    }
  }

  /**
   * Ask the peer to connect to `host:port` and return an `SshSocket`-compatible
   * full-duplex stream (directly passable to `Client.connect` for ProxyJump).
   */
  async directTcp(host: string, port: number, opts?: DirectTcpOptions): Promise<DirectTcpStream> {
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const entry = await this.openChannel(
      (localId, initialWindow) =>
        channelOpenDirectTcp({
          localId,
          host,
          port,
          originHost: opts?.originHost,
          originPort: opts?.originPort,
          initialWindow,
        }),
      opts?.initialWindow ?? CHANNEL_WINDOW,
      signal,
    );
    return this.wrapDirectStream(entry);
  }

  /**
   * OpenSSH extension (`direct-streamlocal@openssh.com`): connect to a Unix domain socket
   * living on the remote SSH server and expose it as an `SshSocket`.
   */
  async directStreamLocal(socketPath: string, opts?: ChannelOptions): Promise<DirectTcpStream> {
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const entry = await this.openChannel(
      (localId, initialWindow) =>
        channelOpenDirectStreamLocal({ localId, socketPath, initialWindow }),
      opts?.initialWindow ?? CHANNEL_WINDOW,
      signal,
    );
    return this.wrapDirectStream(entry);
  }

  /**
   * Remote/reverse TCP forwarding (`tcpip-forward`). Ask the server to bind `bindAddr:bindPort`
   * and invoke `onConnection` for each incoming `forwarded-tcpip` channel.
   */
  async forwardIn(
    bindAddr: string,
    bindPort: number,
    onConnection: (info: ForwardedTcpInfo, stream: DirectTcpStream) => void,
    opts?: { signal?: AbortSignal; timeoutMs?: number },
  ): Promise<ForwardHandle> {
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const requestKey = `${bindAddr}:${bindPort}`;
    if (this.tcpForwardHandlers.has(requestKey)) {
      throw new SshError(`ssh: tcpip-forward already active (${requestKey})`);
    }
    // Register before asking: the server may open a forwarded channel right behind its reply,
    // and the reader dispatches it before this method resumes. Port 0 is matched by address
    // (see handleInboundChannelOpen) until the allocated port is known.
    this.tcpForwardHandlers.set(requestKey, onConnection);
    let boundPort = bindPort;
    const forwardBody = (port: number) =>
      new Writer(16 + bindAddr.length).str(bindAddr).u32(port).bytes();
    let sent: { reply: Promise<{ ok: boolean; data: Uint8Array }> };
    try {
      sent = await this.startGlobalRequest("tcpip-forward", forwardBody(bindPort), signal);
    } catch (error) {
      this.tcpForwardHandlers.delete(requestKey);
      throw error;
    }
    try {
      let reply: { ok: boolean; data: Uint8Array };
      try {
        reply = await raceAbort(sent.reply, signal);
      } catch (error) {
        // Gave up waiting, but the request is out and the server may still bind the port.
        // Cancel that listener when its reply arrives, so it is not left bound with no handler.
        void sent.reply
          .then(async (late) => {
            if (!late.ok || this.closing || this.closedError) {
              return;
            }
            const port =
              bindPort === 0 && late.data.length >= 4 ? new Reader(late.data).u32() : bindPort;
            await this.sendGlobalRequest("cancel-tcpip-forward", forwardBody(port), false);
          })
          .catch(() => undefined);
        throw error;
      }
      if (!reply.ok) {
        throw new SshError(`ssh: tcpip-forward rejected (${requestKey})`);
      }
      if (bindPort === 0 && reply.data.length >= 4) {
        boundPort = new Reader(reply.data).u32();
      }
    } catch (error) {
      this.tcpForwardHandlers.delete(requestKey);
      throw error;
    }
    if (boundPort !== bindPort) {
      this.tcpForwardHandlers.delete(requestKey);
      this.tcpForwardHandlers.set(`${bindAddr}:${boundPort}`, onConnection);
    }
    return {
      port: boundPort,
      close: () => this.unforwardIn(bindAddr, boundPort).catch(() => undefined),
    };
  }

  /**
   * Cancel a remote forwarding started by {@link forwardIn} (`cancel-tcpip-forward`).
   * Pass the bound port (as returned in `ForwardHandle.port`). Rejects if the server refuses.
   */
  async unforwardIn(
    bindAddr: string,
    bindPort: number,
    opts?: { signal?: AbortSignal; timeoutMs?: number },
  ): Promise<void> {
    const key = `${bindAddr}:${bindPort}`;
    if (!this.tcpForwardHandlers.has(key)) {
      throw new SshError(`ssh: no tcpip-forward for ${key}`);
    }
    if (this.closing || this.closedError) {
      this.tcpForwardHandlers.delete(key);
      return;
    }
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const body = new Writer(16 + bindAddr.length).str(bindAddr).u32(bindPort).bytes();
    // Keep serving until the server confirms; a refused or aborted cancel leaves it intact.
    const reply = await this.sendGlobalRequest("cancel-tcpip-forward", body, true, signal);
    if (!reply.ok) {
      throw new SshError(`ssh: cancel-tcpip-forward rejected (${key})`);
    }
    this.tcpForwardHandlers.delete(key);
  }

  /**
   * OpenSSH extension (`streamlocal-forward@openssh.com`): bind a Unix domain socket on
   * the remote server and invoke `onConnection` for each incoming connection.
   */
  async forwardInStreamLocal(
    socketPath: string,
    onConnection: (info: ForwardedStreamLocalInfo, stream: DirectTcpStream) => void,
    opts?: { signal?: AbortSignal; timeoutMs?: number },
  ): Promise<StreamLocalForwardHandle> {
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    if (this.streamLocalForwardHandlers.has(socketPath)) {
      throw new SshError(`ssh: streamlocal-forward already active (${socketPath})`);
    }
    this.streamLocalForwardHandlers.set(socketPath, onConnection);
    try {
      const body = new Writer(8 + socketPath.length).str(socketPath).bytes();
      const reply = await this.sendGlobalRequest(
        "streamlocal-forward@openssh.com",
        body,
        true,
        signal,
      );
      if (!reply.ok) {
        throw new SshError(`ssh: streamlocal-forward rejected (${socketPath})`);
      }
    } catch (error) {
      this.streamLocalForwardHandlers.delete(socketPath);
      throw error;
    }
    return {
      socketPath,
      close: () => this.unforwardInStreamLocal(socketPath).catch(() => undefined),
    };
  }

  /** Cancel a binding started by {@link forwardInStreamLocal} (`cancel-streamlocal-forward@openssh.com`). */
  async unforwardInStreamLocal(
    socketPath: string,
    opts?: { signal?: AbortSignal; timeoutMs?: number },
  ): Promise<void> {
    if (!this.streamLocalForwardHandlers.has(socketPath)) {
      throw new SshError(`ssh: no streamlocal-forward for ${socketPath}`);
    }
    if (this.closing || this.closedError) {
      this.streamLocalForwardHandlers.delete(socketPath);
      return;
    }
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const body = new Writer(8 + socketPath.length).str(socketPath).bytes();
    const reply = await this.sendGlobalRequest(
      "cancel-streamlocal-forward@openssh.com",
      body,
      true,
      signal,
    );
    if (!reply.ok) {
      throw new SshError(`ssh: cancel-streamlocal-forward rejected (${socketPath})`);
    }
    this.streamLocalForwardHandlers.delete(socketPath);
  }

  /**
   * OpenSSH extension (`hostkeys-prove-00@openssh.com`): ask the server to prove possession of
   * host keys announced via `onHostKeys` before trusting them (OpenSSH `UpdateHostKeys`).
   * Resolves true only if the server signed every key over this session's id.
   */
  async proveHostKeys(
    keys: ReadonlyArray<Uint8Array>,
    opts?: { signal?: AbortSignal; timeoutMs?: number },
  ): Promise<boolean> {
    if (keys.length === 0) {
      return true;
    }
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const body = new Writer(64 * keys.length);
    for (const key of keys) {
      body.str(key);
    }
    const reply = await this.sendGlobalRequest(
      "hostkeys-prove-00@openssh.com",
      body.bytes(),
      true,
      signal,
    );
    if (!reply.ok) {
      return false;
    }
    const r = new Reader(reply.data);
    for (const key of keys) {
      if (r.remaining() < 4) {
        return false;
      }
      const sig = r.str();
      const keyType = new Reader(key).text();
      const sigAlgo = new Reader(sig).text();
      if (keyType === "ssh-rsa" ? !sigAlgo.startsWith("rsa-sha2-") : sigAlgo !== keyType) {
        return false;
      }
      const toSign = new Writer(64 + this.sessionId.length + key.length)
        .str("hostkeys-prove-00@openssh.com")
        .str(this.sessionId)
        .str(key)
        .bytes();
      if (!(await verifyHostSignature(sigAlgo, key, sig, toSign).catch(() => false))) {
        return false;
      }
    }
    return r.remaining() === 0;
  }

  /** OpenSSH extension (`no-more-sessions@openssh.com`): instruct server to reject new sessions. */
  async noMoreSessions(opts?: { signal?: AbortSignal; timeoutMs?: number }): Promise<void> {
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    await this.sendGlobalRequest("no-more-sessions@openssh.com", undefined, false, signal);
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
          isOpenSSH: this.serverIdent.includes("OpenSSH"),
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
    this.stopTimers();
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

  private startKeepalive(intervalMs: number, maxMissed: number): void {
    this.keepaliveTimer = setInterval(() => {
      if (this.closing || this.closedError) {
        return;
      }
      if (Date.now() - this.conn.lastActivity < intervalMs) {
        this.keepaliveMissed = 0;
        return;
      }
      if (this.keepaliveMissed >= maxMissed) {
        const err = new SshError("ssh: keepalive timeout");
        this.closedError = err;
        this.conn.poison(err);
        this.failAll(err);
        void this.close({ force: true });
        return;
      }
      this.keepaliveMissed += 1;
      if (this.rekeying) {
        // Sends wait for the exchange; silence still counts, so a dead peer mid-kex is caught.
        return;
      }
      void this.sendGlobalRequest("keepalive@openssh.com", undefined, true)
        .then(() => {
          this.keepaliveMissed = 0;
        })
        .catch(() => undefined);
    }, intervalMs);
  }

  /**
   * Run a user callback from the reader without letting it throw into the reader: a failing
   * handler closes only the stream it was given (if any), never the connection.
   */
  private callback(fn: () => void | PromiseLike<void>, stream?: DirectTcpStream): void {
    const fail = () => {
      if (stream) {
        void Promise.resolve()
          .then(() => stream.close())
          .catch(() => undefined);
      }
    };
    // `Promise.resolve().then(fn)` tolerates any return value (a callback typed `void` may
    // still return a number or a foreign thenable) and turns a sync throw into a rejection.
    void Promise.resolve().then(fn).then(undefined, fail);
  }

  private stopTimers(): void {
    if (this.rekeyTimer !== null) {
      clearInterval(this.rekeyTimer);
      this.rekeyTimer = null;
    }
    if (this.keepaliveTimer !== null) {
      clearInterval(this.keepaliveTimer);
      this.keepaliveTimer = null;
    }
  }

  /**
   * Forwarding grants end with the session that asked for them (like OpenSSH): drop grants
   * whose channel is gone and return the live ones.
   */
  private liveSessions(entries: Iterable<ChannelEntry>): Array<ChannelEntry> {
    const live: Array<ChannelEntry> = [];
    for (const entry of entries) {
      if (this.channels.get(entry.localId) === entry) {
        live.push(entry);
      } else {
        this.agentSessions.delete(entry);
        this.x11Auths.delete(entry);
      }
    }
    return live;
  }

  private async sendSessionPreRequests(
    entry: ChannelEntry,
    opts?: SessionRequestOptions,
    signal?: AbortSignal,
  ): Promise<void> {
    if (opts?.env) {
      for (const [k, v] of Object.entries(opts.env)) {
        await this.transmit(channelRequestEnv(entry.remoteId, k, v), signal);
      }
    }
    if (opts?.agentForward) {
      const reply = entry.enqueueReply("auth-agent-req");
      await this.transmit(channelRequestAgentForward(entry.remoteId), signal);
      await raceAbort(reply, signal);
      this.agentSessions.add(entry);
    }
    if (opts?.x11) {
      const x11Opts = opts.x11 === true ? undefined : opts.x11;
      const auth = resolveX11Auth(x11Opts);
      const reply = entry.enqueueReply("x11-req");
      await this.transmit(channelRequestX11(entry.remoteId, x11Opts, auth), signal);
      await raceAbort(reply, signal);
      this.x11Auths.set(entry, auth);
    }
  }

  private wrapDirectStream(entry: ChannelEntry): DirectTcpStream {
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

  private async sendGlobalRequest(
    name: string,
    body: Uint8Array | undefined,
    wantReply: boolean,
    signal?: AbortSignal,
  ): Promise<{ ok: boolean; data: Uint8Array }> {
    this.assertOpen();
    if (!wantReply) {
      await this.transmit(globalRequest(name, false, body), signal);
      return { ok: true, data: new Uint8Array(0) };
    }
    const { reply } = await this.startGlobalRequest(name, body, signal);
    return raceAbort(reply, signal);
  }

  /**
   * Send a want-reply global request. Resolves once it is on the wire with the (still pending)
   * reply, so a caller can tell "never sent" from "sent, answer outstanding".
   */
  private async startGlobalRequest(
    name: string,
    body: Uint8Array | undefined,
    signal?: AbortSignal,
  ): Promise<{ reply: Promise<{ ok: boolean; data: Uint8Array }> }> {
    this.assertOpen();
    let waiter!: GlobalReplyWaiter;
    const pending = new Promise<{ ok: boolean; data: Uint8Array }>((resolve, reject) => {
      waiter = { resolve, reject };
    });
    // The connection can fail mid-send, rejecting the waiter before anything awaits it.
    void pending.catch(() => undefined);
    await this.conn.withSendLock(async () => {
      this.assertOpen();
      this.globalWaiters.push(waiter);
      const pkt = globalRequest(name, true, body);
      this.outBytes += pkt.length;
      try {
        await this.conn.sendPartsUnlocked([pkt], pkt.length, signal);
      } catch (error) {
        const idx = this.globalWaiters.indexOf(waiter);
        if (idx >= 0) {
          this.globalWaiters.splice(idx, 1);
        }
        throw error;
      }
    });
    return { reply: pending };
  }

  private assertOpen(): void {
    if (this.closedError) {
      throw this.closedError;
    }
    if (this.closing || this.conn.closed) {
      throw new SshError("ssh: connection closed");
    }
  }

  /** Channels opened by the server (forwarded, agent, x11); they do not use local slots. */
  private get inboundChannels(): number {
    let n = 0;
    for (const entry of this.channels.values()) {
      if (entry.inbound) {
        n++;
      }
    }
    return n;
  }

  private allocChannel(localWindow: number, inbound = false): ChannelEntry {
    this.assertOpen();
    if (!inbound && this.channels.size - this.inboundChannels >= this.maxChannels) {
      throw new SshError(
        this.maxChannels === 1
          ? "ssh: another channel is open"
          : `ssh: channel limit reached (${this.maxChannels})`,
      );
    }
    const localId = this.nextChannelId++ >>> 0;
    const entry = new ChannelEntry(localId, localWindow);
    entry.inbound = inbound;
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
    if (this.rekeying || this.closing) {
      return false;
    }
    if (this.pendingManualRekey) {
      return true;
    }
    if (this.rekeyAfter > 0 && this.inBytes + this.outBytes >= this.rekeyAfter) {
      return true;
    }
    if (this.rekeyAfterMs > 0 && Date.now() - this.lastRekeyAt >= this.rekeyAfterMs) {
      return true;
    }
    return false;
  }

  private async runRekey(theirKex?: Uint8Array): Promise<void> {
    this.rekeying = true;
    const manual = this.pendingManualRekey;
    this.pendingManualRekey = null;
    try {
      const neg = await this.conn.withSendLock(async () => {
        const result = await clientRekey({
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
        this.lastRekeyAt = Date.now();
        return result;
      });
      const onHandshake = this.onHandshake;
      if (onHandshake) {
        this.callback(() => onHandshake(neg));
      }
      manual?.resolve();
    } catch (error) {
      const err = error instanceof Error ? error : new SshError(String(error));
      manual?.reject(err);
      this.conn.poison(err);
      throw err;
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
        // Interruptible: rekey() wakes this loop instead of waiting for the server to speak.
        const payload = await this.conn.recvOrWake();
        if (!payload || consumeTransportNoise(payload, this.extensions)) {
          continue;
        }
        this.keepaliveMissed = 0;
        const type = payload[0];
        if (type === MSG.KEXINIT) {
          await this.runRekey(payload);
          continue;
        }
        if (type === MSG.GLOBAL_REQUEST) {
          const r = new Reader(payload);
          r.u8();
          const name = r.text();
          const wantReply = r.bool();
          if (name === "hostkeys-00@openssh.com" && this.onHostKeys) {
            const onHostKeys = this.onHostKeys;
            const keys = parseHostKeys(r);
            this.callback(() => onHostKeys(keys));
          }
          if (wantReply) {
            await this.conn.send(Uint8Array.of(MSG.REQUEST_FAILURE));
          }
          continue;
        }
        if (type === MSG.REQUEST_SUCCESS || type === MSG.REQUEST_FAILURE) {
          const waiter = this.globalWaiters.shift();
          waiter?.resolve({
            ok: type === MSG.REQUEST_SUCCESS,
            data: payload.subarray(1),
          });
          continue;
        }
        if (type === MSG.CHANNEL_OPEN) {
          await this.handleInboundChannelOpen(payload);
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
        this.stopTimers();
        this.conn.poison(err);
        this.failAll(err);
        await this.conn.close({ force: true }).catch(() => undefined);
      }
    } finally {
      this.stopTimers();
      this.resolveClosed();
    }
  }

  private async handleInboundChannelOpen(payload: Uint8Array): Promise<void> {
    const r = new Reader(payload);
    r.u8();
    const kind = r.text();
    const remoteId = r.u32();
    const remoteWindow = r.u32();
    const rawPacket = r.u32();
    const remotePacket = Math.min(rawPacket || CHANNEL_MAX_PACKET, CHANNEL_MAX_PACKET);

    const acceptChannel = async (): Promise<DirectTcpStream | null> => {
      if (this.inboundChannels >= this.maxChannels) {
        await this.transmit(channelOpenFailure(remoteId, 4, "channel limit reached")).catch(
          () => undefined,
        );
        return null;
      }
      const entry = this.allocChannel(CHANNEL_WINDOW, true);
      entry.remoteId = remoteId;
      entry.remoteWindow = remoteWindow;
      entry.remotePacket = remotePacket;
      entry.confirmed = true;
      entry.resolveOpen();
      const stream = this.wrapDirectStream(entry);
      await this.transmit(
        channelOpenConfirmation(remoteId, entry.localId, CHANNEL_WINDOW, CHANNEL_MAX_PACKET),
      );
      return stream;
    };

    if (kind === "forwarded-tcpip") {
      const boundAddr = r.text();
      const boundPort = r.u32();
      const originAddr = r.text();
      const originPort = r.u32();
      const handler =
        this.tcpForwardHandlers.get(`${boundAddr}:${boundPort}`) ??
        this.tcpForwardHandlers.get(`:${boundPort}`) ??
        this.tcpForwardHandlers.get(`0.0.0.0:${boundPort}`) ??
        // A port-0 request whose allocated port is not yet known (reply still in flight).
        this.tcpForwardHandlers.get(`${boundAddr}:0`);
      if (!handler) {
        await this.transmit(channelOpenFailure(remoteId, 1, "no handler")).catch(() => undefined);
        return;
      }
      const stream = await acceptChannel();
      if (stream) {
        this.callback(
          () => handler({ boundAddr, boundPort, originAddr, originPort }, stream),
          stream,
        );
      }
      return;
    }

    if (kind === "forwarded-streamlocal@openssh.com") {
      const socketPath = r.text();
      const handler = this.streamLocalForwardHandlers.get(socketPath);
      if (!handler) {
        await this.transmit(channelOpenFailure(remoteId, 1, "no handler")).catch(() => undefined);
        return;
      }
      const stream = await acceptChannel();
      if (stream) {
        this.callback(() => handler({ socketPath }, stream), stream);
      }
      return;
    }

    if (kind === "auth-agent@openssh.com") {
      // Like OpenSSH ForwardAgent: never expose the agent unless a session requested it.
      if (!this.agent || this.liveSessions(this.agentSessions).length === 0) {
        await this.transmit(
          channelOpenFailure(remoteId, 1, "agent forwarding not requested"),
        ).catch(() => undefined);
        return;
      }
      const stream = await acceptChannel();
      if (stream) {
        void serveAgentChannel(this.agent, stream);
      }
      return;
    }

    if (kind === "x11") {
      const originAddr = r.text();
      const originPort = r.u32();
      const auths = this.liveSessions(this.x11Auths.keys()).flatMap((e) => {
        const auth = this.x11Auths.get(e);
        return auth ? [auth] : [];
      });
      if (!this.onX11 || auths.length === 0) {
        await this.transmit(channelOpenFailure(remoteId, 1, "x11 forwarding not requested")).catch(
          () => undefined,
        );
        return;
      }
      const stream = await acceptChannel();
      if (stream) {
        const onX11 = this.onX11;
        // Like OpenSSH: an X client must present the forwarded cookie, or it never reaches
        // the local X server.
        this.callback(async () => {
          const checked = await guardX11(stream, auths);
          if (!checked) {
            await stream.close();
            return;
          }
          onX11({ originAddr, originPort }, checked);
        }, stream);
      }
      return;
    }

    await this.transmit(channelOpenFailure(remoteId, 3, `unsupported channel ${kind}`)).catch(
      () => undefined,
    );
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
        const signal = r.text();
        const coreDumped = r.bool();
        const message = r.remaining() >= 4 ? r.text() : "";
        const lang = r.remaining() >= 4 ? r.text() : "";
        entry.exitSignalValue = { signal, coreDumped, message, lang };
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

    const signalFn = async (name: string): Promise<void> => {
      checkChannelOpen(entry);
      await this.transmit(channelRequestSignal(entry.remoteId, name));
    };

    return {
      stdout: stdout.stream,
      stderr: stderr ? stderr.stream : new ReadableStream<Uint8Array>({ start: (c) => c.close() }),
      stdin,
      code: entry.codePromise,
      exitSignal: entry.exitSignalPromise,
      signal: signalFn,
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
    for (const waiter of this.globalWaiters.splice(0)) {
      waiter.reject(error);
    }
    if (this.pendingManualRekey) {
      const pending = this.pendingManualRekey;
      this.pendingManualRekey = null;
      pending.reject(error);
    }
  }
}

class ChannelEntry {
  readonly localId: number;
  readonly localWindow: number;
  readonly openPromise: Promise<void>;
  readonly resolveOpen: () => void;
  readonly rejectOpen: (error: Error) => void;
  readonly codePromise: Promise<number | null>;
  readonly exitSignalPromise: Promise<ExitSignal | null>;
  private readonly resolveCode: (code: number | null) => void;
  private readonly rejectCode: (error: Error) => void;
  private readonly resolveExitSignal: (sig: ExitSignal | null) => void;
  private readonly rejectExitSignal: (error: Error) => void;

  remoteId = 0;
  remoteWindow = 0;
  inbound = false;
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
  exitSignalValue: ExitSignal | null = null;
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

    let resolveExitSignal!: (sig: ExitSignal | null) => void;
    let rejectExitSignal!: (err: Error) => void;
    this.exitSignalPromise = new Promise<ExitSignal | null>((resolve, reject) => {
      resolveExitSignal = resolve;
      rejectExitSignal = reject;
    });
    void this.exitSignalPromise.catch(() => undefined);
    this.resolveExitSignal = resolveExitSignal;
    this.rejectExitSignal = rejectExitSignal;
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
    this.resolveExitSignal(this.exitSignalValue);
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
      this.rejectExitSignal(error);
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

export type TextResult = {
  stdout: string;
  stderr: string;
  code: number | null;
  exitSignal?: ExitSignal | null;
};

export function textResult(result: ExecResult): TextResult {
  const out: TextResult = {
    stdout: utf8Decode(result.stdout),
    stderr: utf8Decode(result.stderr),
    code: result.code,
  };
  if (result.exitSignal !== undefined) {
    out.exitSignal = result.exitSignal;
  }
  return out;
}
