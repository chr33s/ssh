import { recvAuthPacket } from "./auth.ts";
import type { KeyboardInteractivePrompt } from "./auth.ts";
import { equalBytes, Reader, utf8, utf8Decode, Writer } from "./bytes.ts";
import {
  addWindow,
  CHANNEL_MAX_PACKET,
  channelClose,
  channelDataHeader,
  channelEof,
  channelOpenConfirmation,
  channelOpenFailure,
  channelOpenForwardedTcp,
  channelReply,
  windowAdjust,
} from "./channels.ts";
import { Conn } from "./conn.ts";
import { SshError } from "./errors.ts";
import { identityAlgorithms, signWithIdentity, verifyHostSignature } from "./keys.ts";
import type { Identity } from "./keys.ts";
import {
  buildExtInfo,
  disconnect,
  globalRequest,
  isChannelMessage,
  MSG,
  serviceAccept,
} from "./messages.ts";
import { PEER_DEFAULTS, proposalsWith } from "./negotiate.ts";
import type { Negotiated, Proposals } from "./negotiate.ts";
import { serverInitialKex, serverInitiatedRekey, serverRekey } from "./server-rekey.ts";
import type { KexState } from "./server-rekey.ts";
import type { SshSocket } from "./socket.ts";
import type { TraceFn } from "./trace.ts";

export const SERVER_IDENT = "SSH-2.0-ssh2-cf-srv_0.4";

/**
 * Per-channel receive window. Input is credited back only as handlers read it, so this is
 * also the most a channel can buffer. 256 KiB keeps SFTP uploads pipelined.
 */
const SERVER_WINDOW = 256 * 1024;

const SERVER_SIG_ALGS =
  "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,rsa-sha2-256";

export type ServerAuthResult =
  | { ok: true }
  | {
      ok: false;
      methodsLeft?: ReadonlyArray<string>;
      partialSuccess?: boolean;
      /**
       * Password method only: reply `SSH_MSG_USERAUTH_PASSWD_CHANGEREQ` with this prompt instead of
       * `USERAUTH_FAILURE`. The client's follow-up arrives as another `password` context with
       * `newPassword` set.
       */
      changePassword?: { prompt: string; lang?: string };
    };

/** Fields every `onAuth` call receives, whatever the method. */
export type ServerAuthBase = {
  /**
   * Methods that already returned `partialSuccess` on this connection, in order. Use this,
   * not state captured in `onAuth`'s closure (which is shared by every connection), to
   * decide the next factor of a multi-step login.
   */
  partialMethods: ReadonlyArray<string>;
};

export type ServerAuthContext = ServerAuthBase &
  (
    | {
        method: "none";
        username: string;
      }
    | {
        method: "password";
        username: string;
        password: string;
        /** Set when the client answers a `PASSWD_CHANGEREQ` with a new password. */
        newPassword?: string;
      }
    | {
        method: "publickey";
        username: string;
        algo: string;
        blob: Uint8Array;
        /** False when the client is probing with `hasSig = false` (`USERAUTH_PK_OK`). */
        hasSignature: boolean;
        /**
         * Verify the client's key matches `authorizedBlob` and (when signed) its signature is
         * valid. The server also checks the signature itself before honouring `{ ok: true }` or
         * `partialSuccess`, so a forged signature can never authenticate.
         */
        verify(authorizedBlob?: Uint8Array): Promise<boolean>;
      }
    | {
        method: "keyboard-interactive";
        username: string;
        submethods: string;
        /** Send one round of prompts to the client and await its answers. */
        prompt(
          prompts: ReadonlyArray<KeyboardInteractivePrompt>,
          name?: string,
          instructions?: string,
        ): Promise<Array<string>>;
      }
    | {
        method: "hostbased";
        username: string;
        algo: string;
        blob: Uint8Array;
        localHostname: string;
        localUsername: string;
        verify(authorizedBlob?: Uint8Array): Promise<boolean>;
      }
  );

export type ServerPtyInfo = {
  term: string;
  columns: number;
  rows: number;
  pixelWidth: number;
  pixelHeight: number;
  modes: Uint8Array;
};

export type ServerChannel = {
  readonly stdin: ReadableStream<Uint8Array>;
  writeStdout(data: Uint8Array | string): Promise<void>;
  writeStderr(data: Uint8Array | string): Promise<void>;
  exit(code: number): Promise<void>;
  exitSignal(signal: string, coreDumped?: boolean, message?: string): Promise<void>;
  eof(): Promise<void>;
  close(): Promise<void>;
  /** The client's identification string, when the channel belongs to an `SshServer` connection. */
  readonly clientIdent?: string;
};

export type ServerX11Request = {
  single: boolean;
  protocol: string;
  cookie: string;
  screen: number;
};

export type ServerSession = {
  readonly env: ReadonlyMap<string, string>;
  pty: ServerPtyInfo | null;
  /**
   * At most one of `onExec`/`onShell`/`onSubsystem` runs per channel. When an async handler
   * settles without calling `exit()`, the channel is ended for it (exit status 0, or 255 if
   * it rejected). A synchronous handler that returns `void` keeps ownership of the channel.
   */
  onExec?: (command: string, channel: ServerChannel) => void | Promise<void>;
  onShell?: (channel: ServerChannel) => void | Promise<void>;
  onSubsystem?: (name: string, channel: ServerChannel) => void | Promise<void>;
  onResize?: (size: {
    columns: number;
    rows: number;
    pixelWidth: number;
    pixelHeight: number;
  }) => void;
  onSignal?: (signal: string) => void;
  /** `x11-req`: return true to accept; then use `conn.openX11()` for each X client. */
  onX11Request?: (req: ServerX11Request) => boolean | Promise<boolean>;
  /** `auth-agent-req@openssh.com`: return true to accept; then use `conn.openAgent()`. */
  onAgentForward?: () => boolean | Promise<boolean>;
};

export type ServerDirectTcpInfo = {
  host: string;
  port: number;
  originHost: string;
  originPort: number;
};

export type ServerGlobalRequestResult = boolean | { ok: boolean; data?: Uint8Array };

export type ServerConnection = {
  readonly clientIdent: string;
  readonly username: string;
  readonly negotiated: Negotiated;
  openForwardedTcp(
    boundAddr: string,
    boundPort: number,
    originAddr: string,
    originPort: number,
  ): Promise<ServerChannel>;
  /** Open `forwarded-streamlocal@openssh.com` for a client `streamlocal-forward@openssh.com` binding. */
  openForwardedStreamLocal(socketPath: string): Promise<ServerChannel>;
  /** Open an `x11` channel toward the client (after an accepted `x11-req`). */
  openX11(originAddr: string, originPort: number): Promise<ServerChannel>;
  /** Open an `auth-agent@openssh.com` channel toward the client's forwarded agent. */
  openAgent(): Promise<ServerChannel>;
  /**
   * Start a key re-exchange now (ssh2 `rekey()`). Resolves once new keys are in use; a
   * re-exchange the client starts meanwhile also satisfies it.
   */
  rekey(): Promise<void>;
  close(): Promise<void>;
};

export type SshServerOptions = {
  /** One or more host identities (Ed25519, ECDSA, RSA). */
  hostKeys: ReadonlyArray<Identity>;
  ident?: string;
  /** Optional pre-identification greeting lines sent before `SSH-2.0-...`. */
  greeting?: string;
  /** Optional `SSH_MSG_USERAUTH_BANNER` sent before authentication. */
  banner?: string;
  proposals?: Proposals;
  maxChannels?: number;
  trace?: TraceFn;
  onAuth: (ctx: ServerAuthContext) => ServerAuthResult | Promise<ServerAuthResult>;
  /**
   * Methods listed in `USERAUTH_FAILURE` when `onAuth` returns no `methodsLeft`.
   * Default `["publickey", "password"]`; list what you actually accept (e.g.
   * `["keyboard-interactive"]`) so clients try the right methods.
   */
  authMethods?: ReadonlyArray<string>;
  /**
   * Set up a new session channel (assign `onExec`/`onShell`/...). May be async: the channel is
   * confirmed once it resolves, and refused if it throws or rejects.
   */
  onSession?: (session: ServerSession, conn: ServerConnection) => void | Promise<void>;
  onDirectTcp?: (
    info: ServerDirectTcpInfo,
    channel: ServerChannel,
    conn: ServerConnection,
  ) => void | Promise<void>;
  onDirectStreamLocal?: (
    info: { socketPath: string },
    channel: ServerChannel,
    conn: ServerConnection,
  ) => void | Promise<void>;
  /**
   * Announce all host keys via `hostkeys-00@openssh.com` after authentication and answer
   * `hostkeys-prove-00@openssh.com`. Default true (OpenSSH `UpdateHostKeys`).
   */
  announceHostKeys?: boolean;
  /**
   * Send `keepalive@openssh.com` (want-reply) after this many ms without inbound traffic,
   * like OpenSSH `ClientAliveInterval`. Keeps idle sessions from being reaped by middleboxes
   * and detects dead peers. Default 0 (off).
   */
  keepaliveIntervalMs?: number;
  /** Unanswered keepalives before disconnecting, like `ClientAliveCountMax`. Default 3. */
  keepaliveCountMax?: number;
  /** Bytes of payload in both directions before the server starts a re-exchange. Default 1 GiB. */
  rekeyAfter?: number;
  /** Milliseconds before the server starts a re-exchange (like OpenSSH `RekeyLimit … time`). Default 0 (off). */
  rekeyAfterMs?: number;
  /**
   * Bytes of client packets parked while a server-started re-exchange waits for the client's
   * KEXINIT (data the client sent before it saw ours). Default 16 MiB.
   */
  maxRekeyHeldBytes?: number;
  /** Largest number of `env` variables kept per session channel. Default 256. */
  maxEnvVars?: number;
  /** Largest total size (names plus values, UTF-8 bytes) of `env` per session channel. Default 64 KiB. */
  maxEnvBytes?: number;
  /**
   * Called with errors the server otherwise swallows: a throwing `onAuth` (answered as a failed
   * attempt) and whatever ended a connection abnormally. Ordinary disconnects are not reported.
   */
  onError?: (error: unknown, info: { phase: "auth" | "connection" }) => void;
  /**
   * Milliseconds from connect to successful authentication before the connection is dropped,
   * like OpenSSH `LoginGraceTime`. Default 120 000; 0 disables.
   */
  loginTimeoutMs?: number;
  onGlobalRequest?: (
    name: string,
    data: Uint8Array,
    conn: ServerConnection,
  ) => ServerGlobalRequestResult | Promise<ServerGlobalRequestResult>;
};

type ServerChannelEntry = {
  localId: number;
  remoteId: number;
  remoteWindow: number;
  remotePacket: number;
  localWindow: number;
  localLeft: number;
  confirmed: boolean;
  eofSent: boolean;
  localClosed: boolean;
  remoteClosed: boolean;
  session?: ServerSession;
  env: Map<string, string>;
  /** UTF-8 bytes of names plus values held in `env`. */
  envBytes: number;
  stdin: ReadableStream<Uint8Array>;
  /** Received but not yet read by the handler. Window credit returns only as it is read. */
  pending: Array<Uint8Array>;
  /** Bytes handed to the handler since the last WINDOW_ADJUST. */
  delivered: number;
  inputEnded: boolean;
  /** The handler cancelled stdin: discard input but keep the peer's window open. */
  discardInput: boolean;
  pullWaiter: (() => void) | null;
  creditDiscarded?: (n: number) => void;
  windowWaiter: (() => void) | null;
  openWaiter?: { resolve: () => void; reject: (err: Error) => void };
  /** exec/shell/subsystem already accepted: RFC 4254 §6.5 allows only one per channel. */
  handlerStarted?: boolean;
  /** Pending channel-request replies, sent in request order. */
  replyChain?: Promise<void>;
};

/**
 * Transport-agnostic SSH-2 server built on WebCrypto and Web Streams.
 * Works directly inside Cloudflare Workers' inbound TCP `connect(socket, env, ctx)` handler,
 * Durable Objects, WebSockets, or in-memory socket pairs.
 */
export class SshServer {
  private readonly opts: SshServerOptions;
  private readonly proposals: Proposals;

  constructor(opts: SshServerOptions) {
    if (opts.hostKeys.length === 0) {
      throw new SshError("ssh: server requires at least one hostKey");
    }
    this.opts = opts;
    const hostKeyAlgos: Array<string> = [];
    for (const key of opts.hostKeys) {
      for (const algo of identityAlgorithms(key)) {
        if (!hostKeyAlgos.includes(algo)) {
          hostKeyAlgos.push(algo);
        }
      }
    }
    this.proposals = opts.proposals ?? proposalsWith({ hostKey: hostKeyAlgos }, PEER_DEFAULTS);
  }

  /** Handle one incoming `SshSocket` (e.g. from Workers `connect(socket, env, ctx)`). */
  async handle(socket: SshSocket): Promise<void> {
    const conn = new Conn(socket, "server", this.opts.trace);
    const ident = this.opts.ident ?? SERVER_IDENT;
    const loginTimeoutMs = this.opts.loginTimeoutMs ?? 120_000;
    const loginTimer =
      loginTimeoutMs > 0
        ? setTimeout(() => {
            void conn.abort(new SshError("ssh: login timeout"), disconnect("login timeout", 2));
          }, loginTimeoutMs)
        : undefined;
    try {
      if (this.opts.greeting) {
        const lines = this.opts.greeting.replace(/\r?\n$/, "").split(/\r?\n/);
        for (const line of lines) {
          await conn.writeIdent(line);
        }
      }
      await conn.writeIdent(ident);
      const clientIdent = await conn.readIdent();
      const state = await serverInitialKex({
        conn,
        proposals: this.proposals,
        clientIdent,
        serverIdent: ident,
        host: this.opts.hostKeys[0],
        hostKeys: this.opts.hostKeys,
      });

      if (state.negotiated?.extInfoClient) {
        await conn.send(buildExtInfo(new Map([["server-sig-algs", SERVER_SIG_ALGS]])));
      }

      const svc = await this.recvControl(conn, state);
      if (svc[0] !== MSG.SERVICE_REQUEST) {
        throw new SshError("ssh: expected SERVICE_REQUEST");
      }
      const svcReader = new Reader(svc);
      svcReader.u8();
      const svcName = svcReader.text();
      if (svcName !== "ssh-userauth") {
        throw new SshError(`ssh: unsupported service ${svcName}`);
      }
      await conn.send(serviceAccept("ssh-userauth"));

      if (this.opts.banner) {
        await conn.send(
          new Writer(16 + this.opts.banner.length * 3)
            .u8(MSG.USERAUTH_BANNER)
            .str(this.opts.banner)
            .str("en")
            .bytes(),
        );
      }

      const username = await this.authenticate(conn, state);
      if (username === null) {
        await conn.send(disconnect("authentication failed", 14)).catch(() => undefined);
        await conn.close();
        return;
      }
      clearTimeout(loginTimer);
      await conn.send(Uint8Array.of(MSG.USERAUTH_SUCCESS));
      if (this.opts.announceHostKeys !== false) {
        const body = new Writer(64);
        for (const key of this.opts.hostKeys) {
          body.str(key.publicBlob);
        }
        await conn.send(globalRequest("hostkeys-00@openssh.com", false, body.bytes()));
      }

      await this.runConnection(conn, state, clientIdent, username);
    } catch (error) {
      if (!(
        error instanceof SshError &&
        /connection closed|aborted|disconnected|login timeout|keepalive timeout/.test(error.message)
      )) {
        this.report(error, "connection");
        await conn.send(disconnect("protocol error", 2)).catch(() => undefined);
      }
    } finally {
      clearTimeout(loginTimer);
      await conn.close();
    }
  }

  /** Hand a swallowed error to `onError`; a throwing hook must not take the connection down. */
  private report(error: unknown, phase: "auth" | "connection"): void {
    try {
      this.opts.onError?.(error, { phase });
    } catch {
      /* reporting is best effort */
    }
  }

  /**
   * Next auth-phase packet, skipping IGNORE/DEBUG/EXT_INFO and running any client-started
   * rekey (a slow keyboard-interactive answer can outlast a RekeyLimit); throws on DISCONNECT.
   */
  private async recvControl(conn: Conn, state: KexState): Promise<Uint8Array> {
    while (true) {
      const payload = await recvAuthPacket(conn, new Map());
      if (payload[0] !== MSG.KEXINIT) {
        return payload;
      }
      await serverRekey(conn, state, payload);
    }
  }

  private async authenticate(conn: Conn, state: KexState): Promise<string | null> {
    const { sessionId } = state;
    const partialMethods: Array<string> = [];
    // RFC 4252 §5: once a factor succeeded, the username is fixed (OpenSSH disconnects).
    let pinnedUser: string | null = null;
    const ask = async (ctx: ServerAuthContext): Promise<ServerAuthResult> => {
      try {
        return await this.opts.onAuth(ctx);
      } catch (error) {
        this.report(error, "auth");
        return { ok: false };
      }
    };
    for (let attempt = 0; attempt < 20; attempt++) {
      const payload = await this.recvControl(conn, state);
      if (payload[0] !== MSG.USERAUTH_REQUEST) {
        return null;
      }
      const r = new Reader(payload);
      r.u8();
      const username = r.text();
      const service = r.text();
      const method = r.text();
      if (pinnedUser !== null && username !== pinnedUser) {
        return null;
      }
      if (service !== "ssh-connection") {
        await this.sendAuthFailure(conn);
        continue;
      }
      const base = { username, partialMethods: [...partialMethods] };
      /** Apply an `onAuth` verdict whose credentials were already proven. */
      const settle = async (res: ServerAuthResult): Promise<string | null> => {
        if (res.ok) {
          return username;
        }
        if (res.partialSuccess) {
          partialMethods.push(method);
          pinnedUser = username;
        }
        await this.sendAuthFailure(conn, res.methodsLeft, res.partialSuccess);
        return null;
      };

      if (method === "none") {
        const done = await settle(await ask({ ...base, method: "none" }));
        if (done !== null) {
          return done;
        }
        continue;
      }

      if (method === "password") {
        const changing = r.bool();
        const password = r.text();
        const newPassword = changing ? r.text() : undefined;
        const res = await ask(
          newPassword === undefined
            ? { ...base, method: "password", password }
            : { ...base, method: "password", password, newPassword },
        );
        if (!res.ok && res.changePassword) {
          const { prompt, lang = "en" } = res.changePassword;
          await conn.send(
            new Writer(16 + prompt.length * 3 + lang.length)
              .u8(MSG.USERAUTH_PASSWD_CHANGEREQ)
              .str(prompt)
              .str(lang)
              .bytes(),
          );
          continue;
        }
        const done = await settle(res);
        if (done !== null) {
          return done;
        }
        continue;
      }

      if (method === "publickey" || method === "hostbased") {
        const hostbased = method === "hostbased";
        const hasSignature = hostbased || r.bool();
        const algo = r.text();
        const blob = r.str();
        const localHostname = hostbased ? r.text() : "";
        const localUsername = hostbased ? r.text() : "";
        const sig = hasSignature ? r.str() : undefined;
        let signatureValid: Promise<boolean> | null = null;
        const checkSignature = (): Promise<boolean> => {
          if (!sig) {
            return Promise.resolve(false);
          }
          const signed = new Writer(160 + username.length + blob.length)
            .str(sessionId)
            .u8(MSG.USERAUTH_REQUEST)
            .str(username)
            .str("ssh-connection")
            .str(method);
          if (hostbased) {
            signed.str(algo).str(blob).str(localHostname).str(localUsername);
          } else {
            signed.bool(true).str(algo).str(blob);
          }
          signatureValid ??= verifyHostSignature(algo, blob, sig, signed.bytes()).catch(
            () => false,
          );
          return signatureValid;
        };
        const verify = async (authorizedBlob?: Uint8Array): Promise<boolean> => {
          if (authorizedBlob && !equalBytes(authorizedBlob, blob)) {
            return false;
          }
          return hasSignature ? checkSignature() : true;
        };
        const res = await ask(
          hostbased
            ? { ...base, method: "hostbased", algo, blob, localHostname, localUsername, verify }
            : { ...base, method: "publickey", algo, blob, hasSignature, verify },
        );
        if (!hasSignature) {
          if (res.ok) {
            await conn.send(
              new Writer(16 + algo.length + blob.length)
                .u8(MSG.USERAUTH_PK_OK)
                .str(algo)
                .str(blob)
                .bytes(),
            );
          } else {
            await this.sendAuthFailure(conn, res.ok ? undefined : res.methodsLeft, false);
          }
          continue;
        }
        // Never trust the app to have called verify(): a signed request needs a valid signature.
        if ((res.ok || res.partialSuccess) && !(await checkSignature())) {
          await this.sendAuthFailure(conn, res.ok ? undefined : res.methodsLeft);
          continue;
        }
        const done = await settle(res);
        if (done !== null) {
          return done;
        }
        continue;
      }

      if (method === "keyboard-interactive") {
        r.text(); // language
        const submethods = r.text();
        let cancelled = false;
        const prompt = async (
          prompts: ReadonlyArray<KeyboardInteractivePrompt>,
          name = "",
          instructions = "",
        ): Promise<Array<string>> => {
          if (cancelled) {
            throw new SshError("ssh: keyboard-interactive cancelled by client");
          }
          const w = new Writer(64)
            .u8(MSG.USERAUTH_INFO_REQUEST)
            .str(name)
            .str(instructions)
            .str("")
            .u32(prompts.length);
          for (const p of prompts) {
            w.str(p.prompt).bool(p.echo);
          }
          await conn.send(w.bytes());
          const reply = await this.recvControl(conn, state);
          if (reply[0] === MSG.USERAUTH_REQUEST) {
            // RFC 4256 §3.4: a new request abandons keyboard-interactive. Handle it next.
            conn.requeue(reply);
            cancelled = true;
            throw new SshError("ssh: keyboard-interactive cancelled by client");
          }
          if (reply[0] !== MSG.USERAUTH_INFO_RESPONSE) {
            throw new SshError("ssh: expected USERAUTH_INFO_RESPONSE");
          }
          const rr = new Reader(reply);
          rr.u8();
          const count = rr.u32();
          if (count > rr.remaining() / 4) {
            throw new SshError("ssh: bad keyboard-interactive response count");
          }
          const answers: Array<string> = [];
          for (let i = 0; i < count; i++) {
            answers.push(rr.text());
          }
          return answers;
        };
        const res = await ask({ ...base, method: "keyboard-interactive", submethods, prompt });
        if (cancelled) {
          continue;
        }
        const done = await settle(res);
        if (done !== null) {
          return done;
        }
        continue;
      }

      await this.sendAuthFailure(conn);
    }
    return null;
  }

  /**
   * `hostkeys-prove-00@openssh.com`: sign each requested announced key, or null if one is
   * unknown or repeated. A proof depends only on the session id, key and algorithm, so `cache`
   * (one per connection) makes each key cost one signature however often it is asked for.
   */
  private async proveHostKeys(
    data: Uint8Array,
    sessionId: Uint8Array,
    cache: Map<string, Promise<Uint8Array>>,
    negotiatedHostKey?: string,
  ): Promise<Uint8Array | null> {
    const r = new Reader(data);
    const keys: Array<Identity> = [];
    while (r.remaining() > 0) {
      const blob = r.strView();
      const key = this.opts.hostKeys.find((k) => equalBytes(k.publicBlob, blob));
      if (!key || keys.includes(key)) {
        return null;
      }
      keys.push(key);
    }
    const out = new Writer(256);
    for (const key of keys) {
      const blob = key.publicBlob;
      const toSign = new Writer(64 + sessionId.length + blob.length)
        .str("hostkeys-prove-00@openssh.com")
        .str(sessionId)
        .str(blob)
        .bytes();
      // OpenSSH verifies RSA proofs with the host-key algorithm negotiated in key exchange.
      const algos = identityAlgorithms(key);
      const algo =
        negotiatedHostKey && algos.includes(negotiatedHostKey) ? negotiatedHostKey : algos[0];
      const cacheKey = `${this.opts.hostKeys.indexOf(key)}:${algo}`;
      let proof = cache.get(cacheKey);
      if (!proof) {
        proof = signWithIdentity(key, algo, toSign);
        cache.set(cacheKey, proof);
        proof.catch(() => cache.delete(cacheKey));
      }
      out.str(await proof);
    }
    return out.bytes();
  }

  private async sendAuthFailure(
    conn: Conn,
    methodsLeft: ReadonlyArray<string> = this.opts.authMethods ?? ["publickey", "password"],
    partialSuccess = false,
  ): Promise<void> {
    await conn.send(
      new Writer(48).u8(MSG.USERAUTH_FAILURE).names(methodsLeft).bool(partialSuccess).bytes(),
    );
  }

  private async runConnection(
    conn: Conn,
    state: KexState,
    clientIdent: string,
    username: string,
  ): Promise<void> {
    const maxChannels = this.opts.maxChannels ?? 16;
    const channels = new Map<number, ServerChannelEntry>();
    let nextLocalId = 0;
    let noMoreSessions = false;
    let globalReplies: Promise<void> = Promise.resolve();
    const hostKeyProofs = new Map<string, Promise<Uint8Array>>();

    // Server-initiated rekey. The receive loop below runs the exchange (it owns conn.recv());
    // conn.wake() interrupts it when it is idle.
    const rekeyAfter = this.opts.rekeyAfter ?? 1024 * 1024 * 1024;
    const rekeyAfterMs = this.opts.rekeyAfterMs ?? 0;
    let kexBytes = 0;
    let lastKexAt = Date.now();
    let pendingRekey: {
      promise: Promise<void>;
      resolve: () => void;
      reject: (error: Error) => void;
    } | null = null;
    const requestRekey = (): Promise<void> => {
      if (!pendingRekey) {
        let resolve!: () => void;
        let reject!: (error: Error) => void;
        const promise = new Promise<void>((res, rej) => {
          resolve = res;
          reject = rej;
        });
        void promise.catch(() => undefined);
        pendingRekey = { promise, resolve, reject };
        conn.wake();
      }
      return pendingRekey.promise;
    };
    const keysRenewed = (): void => {
      kexBytes = 0;
      lastKexAt = Date.now();
      const pending = pendingRekey;
      pendingRekey = null;
      pending?.resolve();
    };
    const failPendingRekey = (error: Error): void => {
      const pending = pendingRekey;
      pendingRekey = null;
      pending?.reject(error);
    };
    const rekeyDue = (): boolean =>
      pendingRekey !== null ||
      (rekeyAfter > 0 && kexBytes >= rekeyAfter) ||
      (rekeyAfterMs > 0 && Date.now() - lastKexAt >= rekeyAfterMs);
    const rekeyTimer =
      rekeyAfterMs > 0
        ? setInterval(
            () => {
              if (Date.now() - lastKexAt >= rekeyAfterMs) {
                void requestRekey();
              }
            },
            Math.max(1, Math.floor(rekeyAfterMs / 4)),
          )
        : undefined;
    let lastProbe = 0;
    let missedKeepalives = 0;
    const keepaliveMs = this.opts.keepaliveIntervalMs ?? 0;
    const keepaliveMax = this.opts.keepaliveCountMax ?? 3;
    let keepaliveTimer: ReturnType<typeof setInterval> | undefined;
    const keepaliveTick = (): void => {
      const now = Date.now();
      if (conn.closed) {
        return;
      }
      if (now - conn.lastActivity < keepaliveMs) {
        missedKeepalives = 0;
        return;
      }
      if (now - lastProbe < keepaliveMs) {
        return;
      }
      if (missedKeepalives >= keepaliveMax) {
        clearInterval(keepaliveTimer);
        void conn.abort(new SshError("ssh: keepalive timeout"), disconnect("keepalive timeout", 2));
        return;
      }
      missedKeepalives += 1;
      lastProbe = now;
      void conn.send(globalRequest("keepalive@openssh.com", true)).catch(() => undefined);
    };
    if (keepaliveMs > 0) {
      // Tick at half the interval so a quiet period is caught within 1.5 × interval.
      keepaliveTimer = setInterval(keepaliveTick, Math.max(1, Math.floor(keepaliveMs / 2)));
    }

    const closeEntry = async (entry: ServerChannelEntry): Promise<void> => {
      if (!entry.eofSent && !entry.localClosed) {
        entry.eofSent = true;
        await conn.send(channelEof(entry.remoteId)).catch(() => undefined);
      }
      if (!entry.localClosed) {
        entry.localClosed = true;
        const wake = entry.windowWaiter;
        entry.windowWaiter = null;
        wake?.();
        await conn.send(channelClose(entry.remoteId)).catch(() => undefined);
      }
      endInput(entry);
      channels.delete(entry.localId);
    };

    const makeChannelApi = (entry: ServerChannelEntry): ServerChannel => {
      const sendData = async (data: Uint8Array, extended: boolean): Promise<void> => {
        let off = 0;
        while (off < data.length) {
          if (entry.localClosed || entry.remoteClosed) {
            throw new SshError("ssh: channel closed");
          }
          while (entry.remoteWindow <= 0) {
            if (entry.localClosed || entry.remoteClosed) {
              throw new SshError("ssh: channel closed");
            }
            await new Promise<void>((resolve) => {
              const prev = entry.windowWaiter;
              entry.windowWaiter = () => {
                prev?.();
                resolve();
              };
            });
          }
          const n = Math.min(data.length - off, entry.remoteWindow, entry.remotePacket);
          entry.remoteWindow -= n;
          kexBytes += n;
          const piece = data.subarray(off, off + n);
          if (extended) {
            const hdr = new Writer(13)
              .u8(MSG.CHANNEL_EXTENDED_DATA)
              .u32(entry.remoteId)
              .u32(1)
              .u32(n)
              .bytes();
            await conn.sendParts([hdr, piece], 13 + n);
          } else {
            await conn.sendParts([channelDataHeader(entry.remoteId, n), piece], 9 + n);
          }
          off += n;
        }
      };

      return {
        stdin: entry.stdin,
        clientIdent,
        writeStdout: (data) => sendData(typeof data === "string" ? utf8(data) : data, false),
        writeStderr: (data) => sendData(typeof data === "string" ? utf8(data) : data, true),
        exit: async (code) => {
          if (entry.localClosed || entry.remoteClosed) {
            return;
          }
          await conn.send(
            new Writer(28)
              .u8(MSG.CHANNEL_REQUEST)
              .u32(entry.remoteId)
              .str("exit-status")
              .bool(false)
              .u32(code)
              .bytes(),
          );
          await closeEntry(entry);
        },
        exitSignal: async (signal, coreDumped = false, message = "") => {
          if (entry.localClosed || entry.remoteClosed) {
            return;
          }
          await conn.send(
            new Writer(40 + signal.length + message.length)
              .u8(MSG.CHANNEL_REQUEST)
              .u32(entry.remoteId)
              .str("exit-signal")
              .bool(false)
              .str(signal)
              .bool(coreDumped)
              .str(message)
              .str("en")
              .bytes(),
          );
          await closeEntry(entry);
        },
        eof: async () => {
          if (!entry.eofSent && !entry.localClosed) {
            entry.eofSent = true;
            await conn.send(channelEof(entry.remoteId));
          }
        },
        close: () => closeEntry(entry),
      };
    };

    const allocEntry = (
      remoteId: number,
      remoteWindow: number,
      remotePacket: number,
      confirmed: boolean,
    ): ServerChannelEntry => {
      const localId = nextLocalId++ >>> 0;
      const entry: ServerChannelEntry = {
        localId,
        remoteId,
        remoteWindow,
        remotePacket: Math.min(remotePacket || CHANNEL_MAX_PACKET, CHANNEL_MAX_PACKET),
        localWindow: SERVER_WINDOW,
        localLeft: SERVER_WINDOW,
        confirmed,
        eofSent: false,
        localClosed: false,
        remoteClosed: false,
        env: new Map(),
        envBytes: 0,
        stdin: new ReadableStream<Uint8Array>(),
        pending: [],
        delivered: 0,
        inputEnded: false,
        discardInput: false,
        pullWaiter: null,
        windowWaiter: null,
      };
      // Credit the peer's window only for bytes the handler has actually read, so a handler
      // that ignores stdin applies backpressure instead of buffering without bound.
      const credit = (n: number): void => {
        entry.delivered += n;
        if (
          entry.delivered >= entry.localWindow >>> 1 &&
          !entry.localClosed &&
          !entry.remoteClosed
        ) {
          const add = entry.delivered;
          entry.delivered = 0;
          entry.localLeft = addWindow(entry.localLeft, add);
          void conn.send(windowAdjust(entry.remoteId, add)).catch(() => undefined);
        }
      };
      entry.stdin = new ReadableStream<Uint8Array>(
        {
          pull: async (controller) => {
            while (true) {
              const chunk = entry.pending.shift();
              if (chunk) {
                controller.enqueue(chunk);
                credit(chunk.length);
                return;
              }
              if (entry.inputEnded) {
                controller.close();
                return;
              }
              await new Promise<void>((resolve) => {
                entry.pullWaiter = resolve;
              });
            }
          },
          cancel: () => {
            entry.discardInput = true;
            const queued = entry.pending.reduce((n, c) => n + c.length, 0);
            entry.pending = [];
            credit(queued);
          },
        },
        { highWaterMark: 0 },
      );
      entry.creditDiscarded = credit;
      channels.set(localId, entry);
      return entry;
    };

    /**
     * Run a channel handler detached. If it throws or rejects, end the channel (exit status
     * 255 for sessions, like OpenSSH) so the client is not left waiting and the slot is freed.
     * For session handlers, a returned promise that resolves while the channel is still open
     * ends it too (exit status 0); a handler returning `void` synchronously keeps owning it.
     */
    const runHandler = (
      entry: ServerChannelEntry,
      fn: () => void | Promise<void>,
      session = false,
    ): void => {
      const api = makeChannelApi(entry);
      const end = (code: number): Promise<void> => (session ? api.exit(code) : api.close());
      void Promise.resolve()
        .then(() => {
          const result = fn();
          if (session && result && typeof result.then === "function") {
            return Promise.resolve(result).then(() => end(0));
          }
          return undefined;
        })
        .catch(() => end(255))
        .catch(() => undefined);
    };

    const openOutbound = async (build: (localId: number) => Uint8Array): Promise<ServerChannel> => {
      if (channels.size >= maxChannels) {
        throw new SshError("ssh: channel limit reached");
      }
      const entry = allocEntry(0, 0, CHANNEL_MAX_PACKET, false);
      const opened = new Promise<void>((resolve, reject) => {
        entry.openWaiter = { resolve, reject };
      });
      try {
        await conn.send(build(entry.localId));
        await opened;
      } catch (error) {
        channels.delete(entry.localId);
        throw error;
      }
      return makeChannelApi(entry);
    };

    const serverConn: ServerConnection = {
      clientIdent,
      username,
      get negotiated() {
        if (!state.negotiated) {
          throw new SshError("ssh: not negotiated");
        }
        return state.negotiated;
      },
      openForwardedTcp: (boundAddr, boundPort, originAddr, originPort) =>
        openOutbound((localId) =>
          channelOpenForwardedTcp({
            localId,
            boundAddr,
            boundPort,
            originAddr,
            originPort,
            initialWindow: SERVER_WINDOW,
          }),
        ),
      openForwardedStreamLocal: (socketPath) =>
        openOutbound((localId) =>
          channelOpenHeader("forwarded-streamlocal@openssh.com", localId, 16 + socketPath.length)
            .str(socketPath)
            .str("")
            .bytes(),
        ),
      openX11: (originAddr, originPort) =>
        openOutbound((localId) =>
          channelOpenHeader("x11", localId, 8 + originAddr.length)
            .str(originAddr)
            .u32(originPort)
            .bytes(),
        ),
      openAgent: () =>
        openOutbound((localId) => channelOpenHeader("auth-agent@openssh.com", localId).bytes()),
      rekey: () =>
        conn.closed ? Promise.reject(new SshError("ssh: connection closed")) : requestRekey(),
      close: () => conn.close(),
    };

    try {
      while (!conn.closed) {
        if (rekeyDue()) {
          await serverInitiatedRekey(conn, state, this.opts.maxRekeyHeldBytes);
          keysRenewed();
        }
        const payload = await conn.recvOrWake();
        if (!payload) {
          continue;
        }
        kexBytes += payload.length;
        if (payload[0] === MSG.IGNORE || payload[0] === MSG.DEBUG || payload[0] === MSG.EXT_INFO) {
          continue;
        }
        const type = payload[0];
        if (type === MSG.DISCONNECT) {
          break;
        }
        if (type === MSG.KEXINIT) {
          await serverRekey(conn, state, payload);
          keysRenewed();
          continue;
        }
        if (type === MSG.GLOBAL_REQUEST) {
          const r = new Reader(payload);
          r.u8();
          const name = r.text();
          const wantReply = r.bool();
          const rest = r.takeView(r.remaining()).slice();
          type GlobalAnswer = { ok: boolean; data?: Uint8Array };
          let answer: GlobalAnswer | Promise<GlobalAnswer> = { ok: false };
          if (name === "no-more-sessions@openssh.com") {
            noMoreSessions = true;
            answer = { ok: true };
          } else if (name === "keepalive@openssh.com") {
            answer = { ok: true };
          } else if (
            name === "hostkeys-prove-00@openssh.com" &&
            this.opts.announceHostKeys !== false
          ) {
            answer = this.proveHostKeys(
              rest,
              state.sessionId,
              hostKeyProofs,
              state.negotiated?.hostKey,
            ).then(
              (proofs) => ({ ok: proofs !== null, data: proofs ?? undefined }),
              () => ({ ok: false, data: undefined }),
            );
          } else if (this.opts.onGlobalRequest) {
            const onGlobalRequest = this.opts.onGlobalRequest;
            answer = Promise.resolve()
              .then(() => onGlobalRequest(name, rest, serverConn))
              .catch(() => false as const)
              .then((result) =>
                typeof result === "boolean" ? { ok: result } : { ok: result.ok, data: result.data },
              );
          }
          // The handler may await connection methods (openForwardedTcp, rekey) that need this
          // loop, so it runs detached; the chain keeps replies in request order (RFC 4254 §4).
          const decided = answer;
          globalReplies = globalReplies
            .then(async () => {
              const { ok, data } = await decided;
              if (!wantReply) {
                return;
              }
              if (ok) {
                const out = new Writer(1 + (data?.length ?? 0)).u8(MSG.REQUEST_SUCCESS);
                if (data) {
                  out.raw(data);
                }
                await conn.send(out.bytes());
              } else {
                await conn.send(Uint8Array.of(MSG.REQUEST_FAILURE));
              }
            })
            .catch(() => undefined);
          continue;
        }
        if (type === MSG.CHANNEL_OPEN) {
          const r = new Reader(payload);
          r.u8();
          const kind = r.text();
          const remoteId = r.u32();
          const remoteWindow = r.u32();
          const remotePacket = r.u32();
          if (channels.size >= maxChannels) {
            await conn.send(channelOpenFailure(remoteId, 4, "channel limit reached"));
            continue;
          }
          if (kind === "session") {
            if (noMoreSessions || !this.opts.onSession) {
              await conn.send(channelOpenFailure(remoteId, 1, "sessions disabled"));
              continue;
            }
            const entry = allocEntry(remoteId, remoteWindow, remotePacket, true);
            const session: ServerSession = { env: entry.env, pty: null };
            entry.session = session;
            const onSession = this.opts.onSession;
            // Confirm only once an async onSession has set its handlers, so the client's first
            // request cannot race it. Detached, so onSession may use connection methods.
            void Promise.resolve()
              .then(() => onSession(session, serverConn))
              .then(
                () =>
                  conn.send(
                    channelOpenConfirmation(
                      remoteId,
                      entry.localId,
                      SERVER_WINDOW,
                      CHANNEL_MAX_PACKET,
                    ),
                  ),
                () => {
                  channels.delete(entry.localId);
                  return conn.send(channelOpenFailure(remoteId, 2, "session setup failed"));
                },
              )
              .catch(() => undefined);
            continue;
          }
          if (kind === "direct-tcpip") {
            const host = r.text();
            const port = r.u32();
            const originHost = r.text();
            const originPort = r.u32();
            if (!this.opts.onDirectTcp) {
              await conn.send(channelOpenFailure(remoteId, 1, "forwarding disabled"));
              continue;
            }
            const entry = allocEntry(remoteId, remoteWindow, remotePacket, true);
            await conn.send(
              channelOpenConfirmation(remoteId, entry.localId, SERVER_WINDOW, CHANNEL_MAX_PACKET),
            );
            const onDirectTcp = this.opts.onDirectTcp;
            runHandler(entry, () =>
              onDirectTcp(
                { host, port, originHost, originPort },
                makeChannelApi(entry),
                serverConn,
              ),
            );
            continue;
          }
          if (kind === "direct-streamlocal@openssh.com") {
            const socketPath = r.text();
            if (!this.opts.onDirectStreamLocal) {
              await conn.send(channelOpenFailure(remoteId, 1, "streamlocal disabled"));
              continue;
            }
            const entry = allocEntry(remoteId, remoteWindow, remotePacket, true);
            await conn.send(
              channelOpenConfirmation(remoteId, entry.localId, SERVER_WINDOW, CHANNEL_MAX_PACKET),
            );
            const onDirectStreamLocal = this.opts.onDirectStreamLocal;
            runHandler(entry, () =>
              onDirectStreamLocal({ socketPath }, makeChannelApi(entry), serverConn),
            );
            continue;
          }
          await conn.send(channelOpenFailure(remoteId, 3, `unknown channel ${kind}`));
          continue;
        }
        if (isChannelMessage(type)) {
          const r = new Reader(payload);
          r.u8();
          const localId = r.u32();
          const entry = channels.get(localId);
          if (!entry) {
            continue;
          }
          if (type === MSG.CHANNEL_OPEN_CONFIRMATION || type === MSG.CHANNEL_OPEN_FAILURE) {
            // Only answers to an open we sent and that is still pending count.
            if (!entry.openWaiter) {
              throw new SshError("ssh: unexpected channel open reply");
            }
          }
          if (type === MSG.CHANNEL_OPEN_CONFIRMATION) {
            entry.remoteId = r.u32();
            entry.remoteWindow = r.u32();
            entry.remotePacket = Math.min(r.u32() || CHANNEL_MAX_PACKET, CHANNEL_MAX_PACKET);
            entry.confirmed = true;
            entry.openWaiter?.resolve();
            entry.openWaiter = undefined;
            continue;
          }
          if (type === MSG.CHANNEL_OPEN_FAILURE) {
            const code = r.u32();
            channels.delete(localId);
            entry.openWaiter?.reject(new SshError(`ssh: channel open failed (${code})`));
            entry.openWaiter = undefined;
            continue;
          }
          if (type === MSG.CHANNEL_WINDOW_ADJUST) {
            entry.remoteWindow = addWindow(entry.remoteWindow, r.u32());
            const wake = entry.windowWaiter;
            entry.windowWaiter = null;
            wake?.();
            continue;
          }
          if (type === MSG.CHANNEL_DATA) {
            const data = r.str();
            if (data.length > entry.localLeft) {
              throw new SshError("ssh: peer exceeded channel window");
            }
            entry.localLeft -= data.length;
            if (entry.discardInput || entry.inputEnded) {
              entry.creditDiscarded?.(data.length);
            } else {
              entry.pending.push(data);
              const wake = entry.pullWaiter;
              entry.pullWaiter = null;
              wake?.();
            }
            continue;
          }
          if (type === MSG.CHANNEL_EXTENDED_DATA) {
            // Not delivered (no stderr from a client), but it still consumes and returns window.
            r.u32();
            const data = r.str();
            if (data.length > entry.localLeft) {
              throw new SshError("ssh: peer exceeded channel window");
            }
            entry.localLeft -= data.length;
            entry.creditDiscarded?.(data.length);
            continue;
          }
          if (type === MSG.CHANNEL_EOF) {
            endInput(entry);
            continue;
          }
          if (type === MSG.CHANNEL_CLOSE) {
            entry.remoteClosed = true;
            const wake = entry.windowWaiter;
            entry.windowWaiter = null;
            wake?.();
            endInput(entry);
            if (!entry.localClosed) {
              entry.localClosed = true;
              await conn.send(channelClose(entry.remoteId)).catch(() => undefined);
            }
            channels.delete(localId);
            continue;
          }
          if (type === MSG.CHANNEL_REQUEST && !entry.session) {
            // RFC 4254 §5.4: every want-reply request gets an answer, whatever the channel type.
            r.text();
            if (r.bool()) {
              await conn.send(channelReply(entry.remoteId, false));
            }
            continue;
          }
          if (type === MSG.CHANNEL_REQUEST && entry.session) {
            const reqName = r.text();
            const wantReply = r.bool();
            let ok = false;
            let verdict: Promise<boolean> | undefined;
            let start: (() => void) | undefined;
            if (reqName === "env") {
              const nameBytes = r.strView();
              const valueBytes = r.strView();
              const name = utf8Decode(nameBytes);
              const size = nameBytes.length + valueBytes.length;
              const prior = entry.env.get(name);
              const priorSize = prior === undefined ? 0 : nameBytes.length + utf8(prior).length;
              // Refuse (like OpenSSH's AcceptEnv) rather than let one client grow the isolate.
              if (
                (prior !== undefined || entry.env.size < (this.opts.maxEnvVars ?? 256)) &&
                entry.envBytes - priorSize + size <= (this.opts.maxEnvBytes ?? 64 * 1024)
              ) {
                entry.env.set(name, utf8Decode(valueBytes));
                entry.envBytes += size - priorSize;
                ok = true;
              }
            } else if (reqName === "pty-req") {
              entry.session.pty = {
                term: r.text(),
                columns: r.u32(),
                rows: r.u32(),
                pixelWidth: r.u32(),
                pixelHeight: r.u32(),
                modes: r.str(),
              };
              ok = true;
            } else if (reqName === "window-change") {
              const columns = r.u32();
              const rows = r.u32();
              const pixelWidth = r.u32();
              const pixelHeight = r.u32();
              ok = safeHook(() =>
                entry.session?.onResize?.({ columns, rows, pixelWidth, pixelHeight }),
              );
            } else if (reqName === "signal") {
              const signalName = r.text();
              ok = safeHook(() => entry.session?.onSignal?.(signalName));
            } else if (reqName === "x11-req" && entry.session.onX11Request) {
              const single = r.bool();
              const protocol = r.text();
              const cookie = r.text();
              const screen = r.u32();
              const onX11Request = entry.session.onX11Request;
              verdict = Promise.resolve()
                .then(() => onX11Request({ single, protocol, cookie, screen }))
                .catch(() => false);
            } else if (reqName === "auth-agent-req@openssh.com" && entry.session.onAgentForward) {
              const onAgentForward = entry.session.onAgentForward;
              verdict = Promise.resolve()
                .then(() => onAgentForward())
                .catch(() => false);
            } else if (!entry.handlerStarted) {
              const { onExec, onShell, onSubsystem } = entry.session;
              let handler: ((api: ServerChannel) => void | Promise<void>) | undefined;
              if (reqName === "exec" && onExec) {
                const command = r.text();
                handler = (api) => onExec(command, api);
              } else if (reqName === "shell" && onShell) {
                handler = (api) => onShell(api);
              } else if (reqName === "subsystem" && onSubsystem) {
                const subName = r.text();
                handler = (api) => onSubsystem(subName, api);
              }
              if (handler) {
                const run = handler;
                ok = true;
                entry.handlerStarted = true;
                start = () => runHandler(entry, () => run(makeChannelApi(entry)), true);
              }
            }
            // Hooks may await connection methods (openX11, rekey) that need this loop, so they
            // run detached; the chain keeps this channel's replies in request order.
            const decided = verdict ?? ok;
            entry.replyChain = (entry.replyChain ?? Promise.resolve())
              .then(async () => {
                const granted = await decided;
                if (wantReply && !entry.localClosed) {
                  await conn.send(channelReply(entry.remoteId, granted));
                }
                start?.();
              })
              .catch(() => undefined);
            continue;
          }
        }
      }
    } finally {
      clearInterval(keepaliveTimer);
      clearInterval(rekeyTimer);
      failPendingRekey(new SshError("ssh: connection closed"));
      for (const entry of channels.values()) {
        entry.remoteClosed = true;
        entry.localClosed = true;
        entry.openWaiter?.reject(new SshError("ssh: connection closed"));
        const wake = entry.windowWaiter;
        entry.windowWaiter = null;
        wake?.();
        endInput(entry);
      }
      channels.clear();
    }
  }
}

function channelOpenHeader(kind: string, localId: number, extra = 0): Writer {
  return new Writer(32 + kind.length + extra)
    .u8(MSG.CHANNEL_OPEN)
    .str(kind)
    .u32(localId)
    .u32(SERVER_WINDOW)
    .u32(CHANNEL_MAX_PACKET);
}

/** Mark stdin finished; the reader sees end-of-stream once queued data is drained. */
function endInput(entry: ServerChannelEntry): void {
  entry.inputEnded = true;
  const wake = entry.pullWaiter;
  entry.pullWaiter = null;
  wake?.();
}

/** Run a synchronous session hook; a throwing hook answers the request with failure. */
function safeHook(fn: () => void): boolean {
  try {
    fn();
    return true;
  } catch {
    return false;
  }
}
