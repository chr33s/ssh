# @chr33s/ssh

An SSH-2 client and server for Cloudflare Workers. It speaks the protocol. It does not wrap [mscdex/ssh2](https://github.com/mscdex/ssh2).

The dial is [`cloudflare:sockets`](https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/) (imported on first dial, so it needs no export condition or bundler setting; bundlers leave `cloudflare:*` external). The cryptography is [Workers Web Crypto](https://developers.cloudflare.com/workers/runtime-apis/web-crypto/). There are no runtime dependencies, no `EventEmitter`, and no Node streams. `SshServer` never listens; it handles any socket you hand it (an inbound Workers TCP socket, a Durable Object socket, or an in-memory pair). The published build also runs on Node 22+.

```sh
npm install @chr33s/ssh
```

## Quick start

One-shot command execution (for a Workers `fetch` handler):

```ts
import { execCommand } from "@chr33s/ssh";

const result = await execCommand({
  hostname: "bastion.example",
  username: "ada",
  password: "analyzer",
  command: "uname -sm",
  maxOutputBytes: 1024 * 1024,
  timeoutMs: 10_000,
  hostKey: (info) => info.fingerprint === expected,
});
```

`hostKey` is required. Nothing is trusted on first sight.

> [!NOTE]
> Pin by fingerprint only for the host-key type you expect. The client prefers `ssh-ed25519`, then ECDSA, then RSA (OpenSSH order; since 0.4.0 ECDSA comes before RSA). On a server without Ed25519 that offers both ECDSA and RSA, the negotiated key changed from RSA to ECDSA in 0.4.0. Pin the ECDSA fingerprint, or keep RSA with `proposals: proposalsWith({ hostKey: ["ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256"] })`.

Persistent session with key auth, in-memory agent forwarding, and remote port forwarding:

```ts
import { Client, MemoryAgent, openTcp, parsePrivateKey } from "@chr33s/ssh";

const identity = await parsePrivateKey(env.SSH_KEY);
const ssh = await Client.connect(await openTcp("bastion.example", 22), {
  username: "ada",
  agent: new MemoryAgent([{ identity, comment: "worker" }]),
  hostKey: (info) => info.fingerprint === expected,
});

const fwd = await ssh.forwardIn("127.0.0.1", 0, (info, stream) => {
  /* each remote connection to fwd.port arrives here as an SshSocket-like stream */
});
const { stdout } = await ssh.exec("ssh-add -l", { agentForward: true });
await ssh.unforwardIn("127.0.0.1", fwd.port);
await ssh.close();
```

### Sockets, streaming & SFTP

- **Transport-agnostic sockets:** `Client.connect` takes any `SshSocket` (`{ readable, writable, closed, close }`). `openTcp` dials via `cloudflare:sockets`; `directTcp` returns an `SshSocket` you can pass straight into another `Client.connect()` for ProxyJump chaining; `createSocketPair` (from `@chr33s/ssh/testing`) provides an in-memory pair with write backpressure.
- **Buffered vs. streaming exec:** `exec` buffers stdout/stderr (pass `maxOutputBytes` to protect shared 128 MiB isolates); `execCommand` decodes UTF-8 incrementally while streaming. `execStream` and `shell` return `{ stdout, stderr, stdin, code, close }` (plus `resize()` on `shell`). Backpressure is coupled directly to `ReadableStream.pull()`: the SSH receive window (64 KiB default) is refilled only as the consumer pulls bytes, while the transport reader keeps processing control frames, keepalives, rekeys, and `stdin` window adjustments.
- **SFTP client:** `SftpClient` opens a 256 KiB channel window, uses slow-start pipelining up to 8 × ~32 KiB chunks on `get`, and coalesces small writes up to ~32 KiB on `put`. `list(path)` reads a directory with `OPENDIR`/`READDIR` and returns every entry (`.` and `..` included) as `{ filename, longname, attrs }`.

## SFTP server

`serveSftp(channel, handler)` runs SFTP v3 on an accepted `sftp` subsystem channel. Implement only the operations your backend supports (R2, KV, a Durable Object, memory); anything omitted answers `SSH_FX_OP_UNSUPPORTED`:

```ts
import { FX, serveSftp, SshError, SshServer } from "@chr33s/ssh";

const handler = {
  async stat(path: string) {
    const object = await env.BUCKET.head(path.slice(1));
    if (!object) throw new SshError("not found", FX.NO_SUCH_FILE);
    return {
      size: object.size,
      permissions: 0o100644,
      mtime: Math.floor(object.uploaded.getTime() / 1000),
    };
  },
  // open, read, write, close, opendir, readdir, mkdir, rename, … as needed
};

const server = new SshServer({
  hostKeys: [hostKey],
  onAuth,
  onSession: (session) => {
    session.onSubsystem = (name, channel) =>
      name === "sftp" ? serveSftp(channel, handler) : channel.exit(1);
  },
});
```

- Handles are opaque bytes you choose (up to 256 bytes). Throw `new SshError(message, FX.<code>)` to answer with a specific status; return `null` (or an empty `Uint8Array` from `read`) for end of file.
- The reversed `symlink` argument order of OpenSSH, Paramiko, and Go clients is normalized from the channel's client identification; pass `symlinkOrder` to force one.
- SFTP v3 sends `atime`/`mtime` and `uid`/`gid` as pairs: a lone time is used for both, and a lone `uid` or `gid` is an error.
- Client-supplied permissions carry no file-type bits, so keep your own when applying them. Verified against OpenSSH `sftp` (`put`, `get`, `ls -l`, `rename`, `symlink`, `chmod`, `df`, `rm`).

## Server on Workers (inbound TCP)

Workers' `connect(socket)` handler (public beta) accepts raw TCP from a [Spectrum application with a Worker origin](https://developers.cloudflare.com/workers/runtime-apis/handlers/connect/). Hand the socket to a Durable Object and run `SshServer` there so stock `ssh` clients connect directly:

```ts
import { DurableObject } from "cloudflare:workers";
import { SshServer } from "@chr33s/ssh";

export class SshHost extends DurableObject<Env> {
  // The promise must stay pending for the whole session; the socket closes when it settles.
  async connect(socket: Socket) {
    await server.handle(socket); // server: SshServer built once with a persistent host key
  }
}

export default {
  async connect(socket: Socket, env: Env) {
    const upstream = env.SSH.getByName("default").connect("ssh-host:22");
    await Promise.all([
      socket.readable.pipeTo(upstream.writable),
      upstream.readable.pipeTo(socket.writable),
    ]);
  },
};
```

- **Local dev:** add `"connect": [{ "protocol": "tcp", "port": 8788 }]` to your Wrangler config, run `wrangler dev`, then `ssh -p 8788 user@localhost`. See [test/fixtures/worker-tcp.ts](test/fixtures/worker-tcp.ts) for a minimal working example.
- **Host key persistence:** load the host key from a Workers Secret or Durable Object storage, not per instance, or clients will reject it as changed.
- **Session lifetime:** an open session keeps the Durable Object resident, and SSH state does not survive eviction or a deploy. Set `keepaliveIntervalMs` on `SshServer` (like OpenSSH `ClientAliveInterval`) to keep traffic flowing and drop dead peers. Cloudflare does not document idle limits for this path; [examples/spectrum-probe](examples/spectrum-probe) measures them.

## What it speaks

### Transport & cryptography

- **Framing & extensions:** RFC 4253 framing (with pipelined `ident` + `KEXINIT`), strict kex (`kex-strict-*`), RFC 8308 `EXT_INFO` (`server-sig-algs`)
- **Key exchange:** post-quantum hybrid `mlkem768x25519-sha256` (OpenSSH 10's default; offered when Web Crypto supports ML-KEM-768, see below), `curve25519-sha256`, `ecdh-sha2-nistp256`, `ecdh-sha2-nistp384`, `ecdh-sha2-nistp521`
- **Host & user keys:** `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `rsa-sha2-512`, `rsa-sha2-256` (RSA >= 2048 bits; SHA-1 `ssh-rsa` signatures are refused and never offered)
- **Ciphers & MACs:** `aes128-gcm@openssh.com` and `aes256-gcm@openssh.com` (preferred); `aes128-ctr` and `aes256-ctr` with `hmac-sha2-256-etm@openssh.com`, `hmac-sha2-512-etm@openssh.com`, `hmac-sha2-256`, or `hmac-sha2-512` (EtM preferred), only when strict kex was negotiated. Ciphers and MACs are negotiated independently per direction
- **Rekeying & keepalives:** rekey after 1 GiB (`rekeyAfter`), after an interval (`rekeyAfterMs`), or on demand (`rekey()`), with bounded held packets and bytes (the first exchange hash stays the session id; sequence numbers reset only on the first `NEWKEYS`); SSH keepalives (`keepaliveIntervalMs`, `keepaliveCountMax`); `onGreeting`, `onBanner`, `onHandshake`, and `onHostKeys` / `proveHostKeys()` (`hostkeys-00` / `hostkeys-prove-00@openssh.com`)

### Post-quantum key exchange

`mlkem768x25519-sha256` uses Web Crypto ML-KEM-768 from the WICG modern-algorithms draft. In Workers, enable it with the compatibility flag:

```jsonc
// wrangler.jsonc
{ "compatibility_flags": ["webcrypto_modern_algorithms"] }
```

Without the flag, both `Client` and `SshServer` silently omit it and negotiate `curve25519-sha256`. Node 24.7+ has ML-KEM-768 built in (it prints an `ExperimentalWarning` on first use). To opt out anywhere, pass `proposals` without it. With the hybrid enabled, OpenSSH 10 stops warning that the connection is "not using a post-quantum key exchange algorithm".

### Client

- **Auth:** `publickey` (multiple `identities`, optional `USERAUTH_PK_OK` pre-check), `password` (with `PASSWD_CHANGEREQ`), `keyboard-interactive` (multi-round), `hostbased`, `none`, partial-success MFA chaining, and a custom `authHandler`. `MemoryAgent` / `SshAgent` sign in place of raw keys, and `serveAgentChannel` serves forwarded agent channels
- **Channels:** multiplexed sessions (`maxChannels`, default 16) with streaming `exec`, `shell` with or without a PTY (terminal modes, pixel sizes, `resize()`), `env`, `signal`, `exit-signal`, arbitrary `subsys`, and `no-more-sessions@openssh.com`
- **Forwarding:** `directTcp` (with origin host/port; `SshSocket`-compatible for ProxyJump), `directStreamLocal`, `forwardIn` / `unforwardIn` (`tcpip-forward`), `forwardInStreamLocal` / `unforwardInStreamLocal`, agent forwarding (`agentForward`), and X11 (`x11` + `onX11`)
- **SFTP v3:** pipelined `get` / `put`, `readFile` / `writeFile` / `appendFile`, directory listing, handle I/O, metadata, links, plus OpenSSH extensions (`posix-rename`, `statvfs`, `fstatvfs`, `hardlink`, `fsync`, `lsetstat`, `expand-path`, `copy-data`, `limits`) with concurrent requests on one channel
- **Cancellation & limits:** `AbortSignal` / `timeoutMs` on connect, channel open, exec, SFTP, and close; `maxOutputBytes` guard on buffered `exec` / `execCommand`

### Server (`SshServer`)

- **Algorithms & host keys:** serves the same algorithms as the client, with multiple host keys
- **Auth:** every auth method above via `onAuth`, including partial-success MFA with per-connection `ctx.partialMethods`, password change (`PASSWD_CHANGEREQ`), a login deadline (`loginTimeoutMs`, default 120 s), and server-side signature verification that does not depend on calling `ctx.verify()`
- **Sessions & SFTP:** `exec`, `shell`, `subsystem` (including `serveSftp`), PTY, `env` (with per-channel `maxEnvVars` / `maxEnvBytes` limits), and `signal` hooks
- **Forwarding & requests:** `direct-tcpip`, `direct-streamlocal`, global requests, X11 and agent-forwarding requests, and server-opened `forwarded-tcpip`, `forwarded-streamlocal`, `x11`, and `auth-agent` channels
- **Lifecycle:** rekey initiated by either side (`conn.rekey()`, `rekeyAfter`, `rekeyAfterMs`), server keepalives (`keepaliveIntervalMs` / `keepaliveCountMax`), and an `onError` hook for errors the server otherwise swallows (such as a throwing `onAuth` or an abnormal disconnect)

### Private keys & key generation

- `parsePrivateKey()` parses OpenSSH (`ssh-ed25519`, `ssh-rsa`, ECDSA; unencrypted or `aes128-ctr` / `aes256-ctr` with lazy-loaded `bcrypt-pbkdf`), PKCS#8 (including PBES2 encrypted keys: PBKDF2 + AES-128/256-CBC), PKCS#1, SEC1, and unencrypted PuTTY PPK (with `Private-MAC` verification).
- Legacy `Proc-Type: 4,ENCRYPTED` PEM and encrypted PPK require MD5, SHA-1-derived keys, or Argon2, so they are rejected with a conversion hint.
- Key generation & formatting: `generateEd25519`, `generateEcdsa`, `generateRsa`, `identityFromSeed`, `formatPublicKey`, and `fingerprint`.

## What it refuses

`sntrup761x25519-sha512` (no Web Crypto support), ChaCha20-Poly1305 in the OpenSSH packet-length construction, UMAC, CBC, SHA-1 (`ssh-rsa` signatures, `hmac-sha1*`), finite-field Diffie-Hellman (`diffie-hellman-group*`), `aes192-*`, and `zlib` compression.

Workers Web Crypto provides AES-GCM, AES-CTR, AES-CBC, HMAC, ECDH, and ECDSA. It does not provide ChaCha20, Poly1305, UMAC, or 192-bit AES, and finite-field DH or stateful `zlib` (`CompressionStream` has no sync flush) would require pure-JS or WASM. OpenSSH 9.x and 10.x overlap on `curve25519-sha256`, `ssh-ed25519`, and `aes*-gcm@openssh.com`, so these are not required to connect.

CBC and SHA-1 exist in Web Crypto and are still refused. The length-hiding construction and padding oracle are not worth a fallback when AES-GCM is already offered.

## Workers limits & performance

- **Outbound `connect()`:** cannot reach private, loopback, or Cloudflare IP ranges; the runtime rejects them. A `fetch` handler must finish the session before returning (`execCommand`, or stream directly via `new Response(await sftpGet(...))`).
- **Interactive shells & socket limits:** a shell must live in a Durable Object; an open socket delays idle eviction for about fifteen minutes and does not survive hibernation. Multiple channels share one TCP socket (`maxChannels`, default 16) to stay within Workers' 6-socket-per-request limit.
- **Encrypted private keys & CPU budget:** `bcrypt-pbkdf` at OpenSSH's default 16 rounds takes ~160 ms of pure-JS CPU in V8, exceeding the Workers Free plan's 10 ms CPU cap. Prefer unencrypted Ed25519 keys in Workers Secrets, or call `parsePrivateKey()` lazily once and cache the returned `Identity` (`CryptoKey`) in module/isolate scope across requests. `bcrypt.ts` is lazy-imported only when unwrapping encrypted keys.

## Entrypoints

- `@chr33s/ssh` — client (`Client`, `SftpClient`, `execCommand`, `execOnSocket`, `sftpGet`, `sftpGetOnSocket`, `sftpPut`, `createShellBridge`, `textResult`), server (`SshServer`, `serveSftp`), agents (`MemoryAgent`, `serveAgentChannel`), keys (`parsePrivateKey`, `parseOpenSshPrivate`, `generateEd25519`, `generateEcdsa`, `generateRsa`, `identityFromSeed`, `formatPublicKey`, `fingerprint`), negotiation & errors (`CLIENT_DEFAULTS`, `proposalsWith`, `FX`, `FXF`, `SshError`), and `openTcp`
- `@chr33s/ssh/cloudflare` — `openTcp` and `SshSocket`
- `@chr33s/ssh/testing` — loopback peer & test helpers (`serveOnce`, `createSocketPair`, `OPENSSH_99`, `PEER_DEFAULTS`, `runSftpServer`, `serverInitialKex`, `serverRekey`)

## Development

Node 24 is used for development (the published `dist/` runs on Node 22+). `ssh2` is a dev dependency used as the peer in `test/ssh2-interop.test.ts`. `wrangler`'s `createTestHarness()` runs `test/workerd.test.ts` (outbound `cloudflare:sockets`) and `test/workerd-tcp.test.ts` (inbound TCP → Durable Object → `SshServer`) inside real `workerd`.

```sh
npm install
npm test
npm run check
npm run test:e2e:docker
```

- `npm test` runs the in-memory wire suite, property tests, client ↔ `SshServer` feature suites (`gaps`, `parity`, `sftp-serve`, `review`), the `ssh2` interop suite, and both `workerd` suites. Refused ciphers are not in that set.
- `npm run test:e2e:docker` builds `Dockerfile` (Alpine + real OpenSSH `sshd` and `sftp-server`) and runs `test/e2e-openssh.test.ts` against it.
- The loopback peer (`serveOnce`) accepts a public key only when its blob is listed in `authorizedKeys`; a valid signature alone is not enough.

### Publish

```sh
npm publish
```

`prepublishOnly` runs `npm run build` (`tsc -p tsconfig.build.json` → `dist/`), `npm run check`, and `npm test`. Only `dist/`, `README.md`, and `LICENSE` are published.
