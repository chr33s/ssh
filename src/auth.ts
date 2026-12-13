import { AGENT_SIGN_FLAGS } from "./agent.ts";
import type { SshAgent } from "./agent.ts";
import { Reader, Writer } from "./bytes.ts";
import type { Conn } from "./conn.ts";
import { SshError } from "./errors.ts";
import { identityAlgorithms, signWithIdentity } from "./keys.ts";
import type { Identity } from "./keys.ts";
import { disconnectError, MSG, parseExtInfo } from "./messages.ts";

export type KeyboardInteractivePrompt = {
  prompt: string;
  echo: boolean;
};

export type KeyboardInteractiveRequest = {
  name: string;
  instructions: string;
  lang: string;
  prompts: Array<KeyboardInteractivePrompt>;
};

export type KeyboardInteractiveHandler = (
  req: KeyboardInteractiveRequest,
) => Promise<ReadonlyArray<string>> | ReadonlyArray<string>;

export type HostbasedAuthOptions = {
  identity: Identity;
  localHostname: string;
  localUsername: string;
};

export type AuthStep =
  | { type: "none" }
  | { type: "password"; password: string }
  | { type: "publickey"; identity: Identity; precheck?: boolean }
  | { type: "agent"; agent: SshAgent; precheck?: boolean }
  | { type: "keyboard-interactive"; handler: KeyboardInteractiveHandler; submethods?: string }
  | { type: "hostbased"; identity: Identity; localHostname: string; localUsername: string };

export type AuthHandlerContext = {
  methodsLeft: Array<string> | null;
  partialSuccess: boolean;
};

export type AuthHandler = (
  ctx: AuthHandlerContext,
) => AuthStep | null | undefined | Promise<AuthStep | null | undefined>;

export type AuthOptions = {
  username: string;
  password?: string;
  identity?: Identity;
  /** Multiple public-key identities to try in order. */
  identities?: ReadonlyArray<Identity>;
  /** Query the server with `hasSig = false` (`USERAUTH_PK_OK`) before signing. */
  publicKeyPrecheck?: boolean;
  /** Programmatic SSH agent for authentication (and optional agent forwarding). */
  agent?: SshAgent;
  /** Handler for `keyboard-interactive` (PAM / 2FA / TOTP) prompts. */
  onKeyboardInteractive?: KeyboardInteractiveHandler;
  /** Handler for `SSH_MSG_USERAUTH_PASSWD_CHANGEREQ`; return the new password. */
  onChangePassword?: (prompt: string, lang: string) => Promise<string> | string;
  /** Hostbased authentication credentials. */
  hostbased?: HostbasedAuthOptions;
  /** Attempt `"none"` authentication. */
  authNone?: boolean;
  /** Custom multi-step / MFA authentication handler. */
  authHandler?: AuthHandler;
  /** Called when the server sends `SSH_MSG_USERAUTH_BANNER`. */
  onBanner?: (message: string, lang: string) => void;
};

/**
 * `skipped`: nothing was asked of the server (e.g. a signer refused), so `methodsLeft` carries
 * no information and the caller should keep what it already knew.
 */
type AuthReply =
  | { ok: true }
  | { ok: false; methodsLeft: Array<string>; partialSuccess: boolean; skipped?: boolean };

const MAX_PASSWORD_CHANGES = 8;

/**
 * Handle transport messages that may arrive at any time (RFC 4253 §11, RFC 8308, RFC 4252 §5.4).
 * Returns true when `payload` was consumed; throws on DISCONNECT.
 */
export function consumeTransportNoise(
  payload: Uint8Array,
  serverExtensions?: Map<string, string>,
  onBanner?: (message: string, lang: string) => void,
): boolean {
  const type = payload[0];
  if (type === MSG.IGNORE || type === MSG.DEBUG) {
    return true;
  }
  if (type === MSG.EXT_INFO) {
    if (serverExtensions) {
      for (const [k, v] of parseExtInfo(payload)) {
        serverExtensions.set(k, v);
      }
    }
    return true;
  }
  if (type === MSG.USERAUTH_BANNER) {
    if (onBanner) {
      const r = new Reader(payload);
      r.u8();
      const message = r.text();
      const lang = r.remaining() >= 4 ? r.text() : "";
      onBanner(message, lang);
    }
    return true;
  }
  if (type === MSG.DISCONNECT) {
    throw disconnectError(payload);
  }
  return false;
}

export async function recvAuthPacket(
  conn: Conn,
  serverExtensions: Map<string, string>,
  onBanner?: (message: string, lang: string) => void,
  signal?: AbortSignal,
): Promise<Uint8Array> {
  while (true) {
    const payload = await conn.recv(signal);
    if (!consumeTransportNoise(payload, serverExtensions, onBanner)) {
      return payload;
    }
  }
}

function parseFailure(payload: Uint8Array) {
  const r = new Reader(payload);
  r.u8();
  const methodsLeft = r.names();
  const partialSuccess = r.remaining() >= 1 ? r.bool() : false;
  return { methodsLeft, partialSuccess };
}

function filterByServerSigAlgs(
  algos: ReadonlyArray<string>,
  serverExtensions: ReadonlyMap<string, string>,
): Array<string> {
  const advertised = serverExtensions.get("server-sig-algs");
  if (!advertised) {
    return [...algos];
  }
  const supported = new Set(advertised.split(","));
  const matched = algos.filter((a) => supported.has(a));
  return matched.length > 0 ? matched : [...algos];
}

function agentKeyAlgorithms(blob: Uint8Array): Array<{ algo: string; flags: number }> {
  const type = new Reader(blob).text();
  if (type === "ssh-rsa") {
    return [
      { algo: "rsa-sha2-512", flags: AGENT_SIGN_FLAGS.RSA_SHA2_512 },
      { algo: "rsa-sha2-256", flags: AGENT_SIGN_FLAGS.RSA_SHA2_256 },
    ];
  }
  return [{ algo: type, flags: 0 }];
}

async function tryNone(
  conn: Conn,
  username: string,
  serverExtensions: Map<string, string>,
  onBanner?: (message: string, lang: string) => void,
  signal?: AbortSignal,
): Promise<AuthReply> {
  await conn.send(
    new Writer(48 + username.length)
      .u8(MSG.USERAUTH_REQUEST)
      .str(username)
      .str("ssh-connection")
      .str("none")
      .bytes(),
    signal,
  );
  const reply = await recvAuthPacket(conn, serverExtensions, onBanner, signal);
  if (reply[0] === MSG.USERAUTH_SUCCESS) {
    return { ok: true };
  }
  if (reply[0] === MSG.USERAUTH_FAILURE) {
    return { ok: false, ...parseFailure(reply) };
  }
  throw new SshError("ssh: authentication failed");
}

async function tryPassword(
  conn: Conn,
  username: string,
  password: string,
  serverExtensions: Map<string, string>,
  onBanner?: (message: string, lang: string) => void,
  onChangePassword?: (prompt: string, lang: string) => Promise<string> | string,
  signal?: AbortSignal,
): Promise<AuthReply> {
  await conn.send(
    new Writer(64 + username.length + password.length * 3)
      .u8(MSG.USERAUTH_REQUEST)
      .str(username)
      .str("ssh-connection")
      .str("password")
      .bool(false)
      .str(password)
      .bytes(),
    signal,
  );
  let reply = await recvAuthPacket(conn, serverExtensions, onBanner, signal);
  // RFC 4252 §8: the server may repeat CHANGEREQ when it rejects the new password.
  for (
    let changes = 0;
    reply[0] === MSG.USERAUTH_PASSWD_CHANGEREQ && changes < MAX_PASSWORD_CHANGES;
    changes++
  ) {
    if (!onChangePassword) {
      throw new SshError("ssh: server requires password change");
    }
    const r = new Reader(reply);
    r.u8();
    const prompt = r.text();
    const lang = r.remaining() >= 4 ? r.text() : "";
    const nextPassword = await onChangePassword(prompt, lang);
    await conn.send(
      new Writer(64 + username.length + (password.length + nextPassword.length) * 3)
        .u8(MSG.USERAUTH_REQUEST)
        .str(username)
        .str("ssh-connection")
        .str("password")
        .bool(true)
        .str(password)
        .str(nextPassword)
        .bytes(),
      signal,
    );
    reply = await recvAuthPacket(conn, serverExtensions, onBanner, signal);
  }
  if (reply[0] === MSG.USERAUTH_SUCCESS) {
    return { ok: true };
  }
  if (reply[0] === MSG.USERAUTH_FAILURE) {
    return { ok: false, ...parseFailure(reply) };
  }
  throw new SshError("ssh: authentication failed");
}

type SignCandidate = { algo: string; sign: (data: Uint8Array) => Promise<Uint8Array> };

/**
 * `publickey` for one key blob, trying each signature algorithm in turn (optionally probing
 * with `USERAUTH_PK_OK` first). Stops on success, partial success, or when the server no
 * longer offers `publickey`.
 */
async function tryKeyBlob(
  conn: Conn,
  username: string,
  blob: Uint8Array,
  candidates: ReadonlyArray<SignCandidate>,
  sessionId: Uint8Array,
  precheck: boolean,
  serverExtensions: Map<string, string>,
  onBanner?: (message: string, lang: string) => void,
  signal?: AbortSignal,
): Promise<AuthReply> {
  let lastFail: AuthReply = { ok: false, methodsLeft: [], partialSuccess: false };
  const request = (algo: string, withSig: boolean) =>
    new Writer(128 + username.length + blob.length)
      .u8(MSG.USERAUTH_REQUEST)
      .str(username)
      .str("ssh-connection")
      .str("publickey")
      .bool(withSig)
      .str(algo)
      .str(blob);
  // Only a USERAUTH_FAILURE tells us which methods remain; PK_OK does not.
  let informed = false;
  const skip = (): AuthReply =>
    informed ? lastFail : { ok: false, methodsLeft: [], partialSuccess: false, skipped: true };
  for (const { algo, sign } of candidates) {
    if (precheck) {
      await conn.send(request(algo, false).bytes(), signal);
      const probe = await recvAuthPacket(conn, serverExtensions, onBanner, signal);
      if (probe[0] === MSG.USERAUTH_FAILURE) {
        const fail = parseFailure(probe);
        lastFail = { ok: false, ...fail };
        informed = true;
        if (!fail.methodsLeft.includes("publickey")) {
          return lastFail;
        }
        continue;
      }
      if (probe[0] !== MSG.USERAUTH_PK_OK) {
        throw new SshError("ssh: expected USERAUTH_PK_OK");
      }
    }
    const toSign = new Writer(128 + username.length + blob.length)
      .str(sessionId)
      .raw(request(algo, true).bytes())
      .bytes();
    let sig: Uint8Array;
    try {
      sig = await sign(toSign);
    } catch {
      // A refused or failed signer (agent declined, remote KMS error) skips this key only.
      return skip();
    }
    await conn.send(request(algo, true).str(sig).bytes(), signal);
    const reply = await recvAuthPacket(conn, serverExtensions, onBanner, signal);
    if (reply[0] === MSG.USERAUTH_SUCCESS) {
      return { ok: true };
    }
    if (reply[0] !== MSG.USERAUTH_FAILURE) {
      throw new SshError("ssh: authentication failed");
    }
    const fail = parseFailure(reply);
    lastFail = { ok: false, ...fail };
    informed = true;
    if (fail.partialSuccess || !fail.methodsLeft.includes("publickey")) {
      return lastFail;
    }
  }
  return skip();
}

function tryPublicKey(
  conn: Conn,
  username: string,
  identity: Identity,
  sessionId: Uint8Array,
  precheck: boolean,
  serverExtensions: Map<string, string>,
  onBanner?: (message: string, lang: string) => void,
  signal?: AbortSignal,
): Promise<AuthReply> {
  const candidates = filterByServerSigAlgs(identityAlgorithms(identity), serverExtensions).map(
    (algo) => ({ algo, sign: (data: Uint8Array) => signWithIdentity(identity, algo, data) }),
  );
  return tryKeyBlob(
    conn,
    username,
    identity.publicBlob,
    candidates,
    sessionId,
    precheck,
    serverExtensions,
    onBanner,
    signal,
  );
}

async function tryAgent(
  conn: Conn,
  username: string,
  agent: SshAgent,
  sessionId: Uint8Array,
  precheck: boolean,
  serverExtensions: Map<string, string>,
  onBanner?: (message: string, lang: string) => void,
  signal?: AbortSignal,
): Promise<AuthReply> {
  let lastFail: AuthReply = { ok: false, methodsLeft: [], partialSuccess: false, skipped: true };
  let keys: Awaited<ReturnType<SshAgent["getIdentities"]>>;
  try {
    keys = await agent.getIdentities();
  } catch {
    return lastFail;
  }
  for (const key of keys) {
    const options = agentKeyAlgorithms(key.blob);
    const allowed = filterByServerSigAlgs(
      options.map((c) => c.algo),
      serverExtensions,
    );
    const candidates = allowed.map((algo) => {
      const flags = options.find((c) => c.algo === algo)?.flags ?? 0;
      return {
        algo,
        sign: (data: Uint8Array) => Promise.resolve(agent.sign(key.blob, data, flags)),
      };
    });
    const res = await tryKeyBlob(
      conn,
      username,
      key.blob,
      candidates,
      sessionId,
      precheck,
      serverExtensions,
      onBanner,
      signal,
    );
    if (!res.ok && res.skipped) {
      continue;
    }
    if (res.ok || res.partialSuccess || !res.methodsLeft.includes("publickey")) {
      return res;
    }
    lastFail = res;
  }
  return lastFail;
}

async function tryKeyboardInteractive(
  conn: Conn,
  username: string,
  handler: KeyboardInteractiveHandler,
  submethods: string,
  serverExtensions: Map<string, string>,
  onBanner?: (message: string, lang: string) => void,
  signal?: AbortSignal,
): Promise<AuthReply> {
  await conn.send(
    new Writer(64 + username.length + submethods.length)
      .u8(MSG.USERAUTH_REQUEST)
      .str(username)
      .str("ssh-connection")
      .str("keyboard-interactive")
      .str("")
      .str(submethods)
      .bytes(),
    signal,
  );
  while (true) {
    const reply = await recvAuthPacket(conn, serverExtensions, onBanner, signal);
    if (reply[0] === MSG.USERAUTH_SUCCESS) {
      return { ok: true };
    }
    if (reply[0] === MSG.USERAUTH_FAILURE) {
      return { ok: false, ...parseFailure(reply) };
    }
    if (reply[0] !== MSG.USERAUTH_INFO_REQUEST) {
      throw new SshError(`ssh: unexpected keyboard-interactive message ${reply[0]}`);
    }
    const r = new Reader(reply);
    r.u8();
    const name = r.text();
    const instructions = r.text();
    const lang = r.text();
    const count = r.u32();
    if (count > r.remaining() / 5) {
      throw new SshError("ssh: bad keyboard-interactive prompt count");
    }
    const prompts: Array<KeyboardInteractivePrompt> = [];
    for (let i = 0; i < count; i++) {
      prompts.push({ prompt: r.text(), echo: r.bool() });
    }
    const answers = await handler({ name, instructions, lang, prompts });
    const w = new Writer(64).u8(MSG.USERAUTH_INFO_RESPONSE).u32(answers.length);
    for (const answer of answers) {
      w.str(answer);
    }
    await conn.send(w.bytes(), signal);
  }
}

async function tryHostbased(
  conn: Conn,
  username: string,
  opts: HostbasedAuthOptions,
  sessionId: Uint8Array,
  serverExtensions: Map<string, string>,
  onBanner?: (message: string, lang: string) => void,
  signal?: AbortSignal,
): Promise<AuthReply> {
  const blob = opts.identity.publicBlob;
  const algos = filterByServerSigAlgs(identityAlgorithms(opts.identity), serverExtensions);
  let lastFail: AuthReply = { ok: false, methodsLeft: [], partialSuccess: false };
  for (const [index, algo] of algos.entries()) {
    const toSign = new Writer(
      128 + username.length + blob.length + opts.localHostname.length + opts.localUsername.length,
    )
      .str(sessionId)
      .u8(MSG.USERAUTH_REQUEST)
      .str(username)
      .str("ssh-connection")
      .str("hostbased")
      .str(algo)
      .str(blob)
      .str(opts.localHostname)
      .str(opts.localUsername)
      .bytes();
    const sig = await signWithIdentity(opts.identity, algo, toSign);
    await conn.send(
      new Writer(
        128 +
          username.length +
          blob.length +
          opts.localHostname.length +
          opts.localUsername.length +
          sig.length,
      )
        .u8(MSG.USERAUTH_REQUEST)
        .str(username)
        .str("ssh-connection")
        .str("hostbased")
        .str(algo)
        .str(blob)
        .str(opts.localHostname)
        .str(opts.localUsername)
        .str(sig)
        .bytes(),
      signal,
    );
    const reply = await recvAuthPacket(conn, serverExtensions, onBanner, signal);
    if (reply[0] === MSG.USERAUTH_SUCCESS) {
      return { ok: true };
    }
    if (reply[0] !== MSG.USERAUTH_FAILURE) {
      throw new SshError("ssh: authentication failed");
    }
    const fail = parseFailure(reply);
    lastFail = { ok: false, ...fail };
    if (
      fail.partialSuccess ||
      !fail.methodsLeft.includes("hostbased") ||
      index === algos.length - 1
    ) {
      return lastFail;
    }
  }
  return lastFail;
}

export function hasAuthConfig(opts: AuthOptions): boolean {
  return Boolean(
    opts.password !== undefined ||
    opts.identity ||
    (opts.identities && opts.identities.length > 0) ||
    opts.agent ||
    opts.onKeyboardInteractive ||
    opts.hostbased ||
    opts.authNone ||
    opts.authHandler,
  );
}

export async function runAuthentication(
  conn: Conn,
  opts: AuthOptions,
  sessionId: Uint8Array,
  serverExtensions: Map<string, string>,
  signal?: AbortSignal,
): Promise<void> {
  const execStep = async (step: AuthStep): Promise<AuthReply> => {
    switch (step.type) {
      case "none":
        return tryNone(conn, opts.username, serverExtensions, opts.onBanner, signal);
      case "password":
        return tryPassword(
          conn,
          opts.username,
          step.password,
          serverExtensions,
          opts.onBanner,
          opts.onChangePassword,
          signal,
        );
      case "publickey":
        return tryPublicKey(
          conn,
          opts.username,
          step.identity,
          sessionId,
          step.precheck ?? opts.publicKeyPrecheck ?? false,
          serverExtensions,
          opts.onBanner,
          signal,
        );
      case "agent":
        return tryAgent(
          conn,
          opts.username,
          step.agent,
          sessionId,
          step.precheck ?? opts.publicKeyPrecheck ?? true,
          serverExtensions,
          opts.onBanner,
          signal,
        );
      case "keyboard-interactive":
        return tryKeyboardInteractive(
          conn,
          opts.username,
          step.handler,
          step.submethods ?? "",
          serverExtensions,
          opts.onBanner,
          signal,
        );
      case "hostbased":
        return tryHostbased(
          conn,
          opts.username,
          step,
          sessionId,
          serverExtensions,
          opts.onBanner,
          signal,
        );
    }
  };

  let lastMethods: Array<string> | null = null;
  let partialSuccess = false;

  if (opts.authHandler) {
    for (let i = 0; i < 16; i++) {
      const step = await opts.authHandler({ methodsLeft: lastMethods, partialSuccess });
      if (!step) {
        break;
      }
      const res = await execStep(step);
      if (res.ok) {
        return;
      }
      if (!res.skipped) {
        lastMethods = res.methodsLeft;
        partialSuccess = res.partialSuccess;
      }
    }
    throw new SshError(
      lastMethods
        ? `ssh: authentication failed (${lastMethods.join(",")})`
        : "ssh: authentication failed",
    );
  }

  // Build default ordered auth steps; supports MFA partial-success continuation automatically.
  const steps: Array<AuthStep> = [];
  if (opts.authNone) {
    steps.push({ type: "none" });
  }
  const allIdentities: Array<Identity> = [];
  if (opts.identity) {
    allIdentities.push(opts.identity);
  }
  if (opts.identities) {
    allIdentities.push(...opts.identities);
  }
  for (const identity of allIdentities) {
    steps.push({ type: "publickey", identity });
  }
  if (opts.agent) {
    steps.push({ type: "agent", agent: opts.agent });
  }
  if (opts.hostbased) {
    steps.push({ type: "hostbased", ...opts.hostbased });
  }
  if (opts.password !== undefined) {
    steps.push({ type: "password", password: opts.password });
  }
  if (opts.onKeyboardInteractive) {
    steps.push({ type: "keyboard-interactive", handler: opts.onKeyboardInteractive });
  }

  // Repeatedly pick the first configured step the server still accepts. A partial success
  // starts a new round, so a later factor may use a method that failed (or was skipped)
  // earlier (e.g. `AuthenticationMethods password,publickey` with publickey listed first).
  const succeeded = new Set<AuthStep>();
  let failed = new Set<AuthStep>();
  for (let round = 0; round < 32; round++) {
    const step = steps.find((candidate) => {
      if (succeeded.has(candidate) || failed.has(candidate)) {
        return false;
      }
      const wireMethod = candidate.type === "agent" ? "publickey" : candidate.type;
      return lastMethods === null || lastMethods.length === 0 || lastMethods.includes(wireMethod);
    });
    if (!step) {
      break;
    }
    const res = await execStep(step);
    if (res.ok) {
      return;
    }
    if (!res.skipped) {
      lastMethods = res.methodsLeft;
    }
    if (res.partialSuccess) {
      succeeded.add(step);
      failed = new Set();
    } else {
      failed.add(step);
    }
  }

  throw new SshError(
    lastMethods
      ? `ssh: authentication failed (${lastMethods.join(",")})`
      : "ssh: authentication failed",
  );
}
