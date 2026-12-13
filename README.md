# ssh

An SSH-2 client and server for Cloudflare Workers. It speaks the protocol. It does not wrap [mscdex/ssh2](https://github.com/mscdex/ssh2).

The dial is [`cloudflare:sockets`](https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/) (imported on first dial, so it needs no export condition or bundler setting; bundlers leave `cloudflare:*` external). The cryptography is [Workers Web Crypto](https://developers.cloudflare.com/workers/runtime-apis/web-crypto/). There are no runtime dependencies, no `EventEmitter`, and no Node stream. `SshServer` never listens; it handles a socket you hand it (an inbound Workers TCP socket, a Durable Object socket, or an in-memory pair).

## What it speaks

- RFC 4253 framing (with pipelined `ident` + `KEXINIT`), strict kex, RFC 8308 `EXT_INFO` (`server-sig-algs`)
- Key exchange: post-quantum hybrid `mlkem768x25519-sha256` (OpenSSH 10's default; offered only when Web Crypto has ML-KEM-768, see below), then `curve25519-sha256`, `ecdh-sha2-nistp256`, `ecdh-sha2-nistp384`, `ecdh-sha2-nistp521`
- Host and user keys: `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `rsa-sha2-512` and `rsa-sha2-256` (RSA keys of 2048 bits or more; SHA-1 `ssh-rsa` signatures are refused and never offered)
- `aes128-gcm@openssh.com` and `aes256-gcm@openssh.com` (preferred)
- `aes128-ctr` and `aes256-ctr` with `hmac-sha2-256-etm@openssh.com`, `hmac-sha2-512-etm@openssh.com`, `hmac-sha2-256` or `hmac-sha2-512` (EtM preferred), only when strict kex was negotiated. Ciphers and MACs are negotiated independently per direction
- Auth: `publickey` (several `identities`, optional `USERAUTH_PK_OK` pre-check), `password` (with `PASSWD_CHANGEREQ`), `keyboard-interactive` (multi-round), `hostbased`, `none`, partial-success MFA chaining, and a custom `authHandler`. `MemoryAgent` / `SshAgent` sign in place of raw keys and serve forwarded agent channels
- Multiplexed channels (`maxChannels`, default 16): streaming `exec`, `shell` with or without a PTY (terminal modes, pixel sizes, `resize()`), `env`, `signal`, `exit-signal`, arbitrary `subsys`, `no-more-sessions@openssh.com`
- Forwarding: `directTcp` (with origin host/port; `SshSocket`-compatible for ProxyJump chaining), `directStreamLocal`, `forwardIn` / `unforwardIn` (`tcpip-forward`), `forwardInStreamLocal` / `unforwardInStreamLocal`, agent forwarding (`agentForward`), and X11 (`x11` + `onX11`)
- SFTP v3: pipelined `get` / `put`, `readFile` / `writeFile` / `appendFile`, directory listing, handle I/O, metadata, links, plus OpenSSH extensions (`posix-rename`, `statvfs`, `fstatvfs`, `hardlink`, `fsync`, `lsetstat`, `expand-path`, `copy-data`, `limits`) with concurrent requests on one channel
- `AbortSignal` / `timeoutMs` on connect, channel open, exec, SFTP, and close; `maxOutputBytes` guard on buffered `exec` / `execCommand`
- Rekey after 1 GiB (`rekeyAfter`), after a time (`rekeyAfterMs`), or on demand (`client.rekey()`), with bounded held packets and bytes. The first exchange hash stays the session id. Sequence numbers reset only on the first NEWKEYS
- SSH keepalives (`keepaliveIntervalMs`, `keepaliveCountMax`), `onGreeting`, `onBanner`, `onHandshake`, and `onHostKeys` / `proveHostKeys()` (`hostkeys-00` / `hostkeys-prove-00@openssh.com`)
- Private keys via `parsePrivateKey()`: OpenSSH (`ssh-ed25519`, `ssh-rsa`, ECDSA; `aes128-ctr` / `aes256-ctr` encryption with lazy-loaded `bcrypt-pbkdf`), PKCS#8 (including encrypted PBES2 keys: PBKDF2 + AES-128/256-CBC), PKCS#1, SEC1, and unencrypted PuTTY PPK (its `Private-MAC` is verified). Legacy `Proc-Type: 4,ENCRYPTED` PEM and encrypted PPK need MD5, SHA-1-derived keys or Argon2, so they are rejected with a conversion hint. `generateEd25519`, `generateEcdsa`, `generateRsa`, and `formatPublicKey` for key generation

`hostKey` is required. Nothing is trusted on first sight.

`SshServer` serves the same algorithms: several host keys, every auth method above (via `onAuth`, including partial success with per-connection `ctx.partialMethods`, password change, and server-side signature verification that does not depend on `ctx.verify()`), a login deadline (`loginTimeoutMs`, default 120 s), sessions with exec / shell / subsystem / PTY / env / signal hooks, an SFTP v3 server (`serveSftp`), `direct-tcpip` and `direct-streamlocal`, rekey started by either side (`conn.rekey()`, `rekeyAfter` bytes, `rekeyAfterMs`), server keepalives (`keepaliveIntervalMs` / `keepaliveCountMax`), an `onError` hook for errors the server otherwise swallows (a throwing `onAuth`, an abnormal connection end), per-channel `env` limits (`maxEnvVars`, `maxEnvBytes`), global requests, X11 and agent-forwarding requests, and server-opened `forwarded-tcpip`, `forwarded-streamlocal`, `x11`, and `auth-agent` channels.

### Post-quantum key exchange

`mlkem768x25519-sha256` uses Web Crypto ML-KEM-768 from the WICG modern-algorithms draft. In Workers, turn it on with the compatibility flag:

```jsonc
// wrangler.jsonc
{ "compatibility_flags": ["webcrypto_modern_algorithms"] }
```

Without the flag, the client and `SshServer` silently leave it out of their offer and negotiate `curve25519-sha256`. Node 24.7+ has ML-KEM-768 built in (it prints an `ExperimentalWarning` the first time it is used). To opt out anywhere, pass `proposals` without it. With the hybrid, OpenSSH 10 stops warning that the connection is "not using a post-quantum key exchange algorithm".

## What it refuses

`sntrup761x25519-sha512` (no Web Crypto support), ChaCha20-Poly1305 in the OpenSSH packet-length construction, umac, CBC, SHA-1 (`ssh-rsa` signatures, `hmac-sha1*`), finite-field Diffie-Hellman (`diffie-hellman-group*`), `aes192-*`, and `zlib` compression. Workers Web Crypto has AES-GCM, AES-CTR, AES-CBC, HMAC, ECDH, and ECDSA. It does not have ChaCha20, Poly1305, UMAC, or 192-bit AES, and finite-field DH or stateful `zlib` (`CompressionStream` has no sync flush) would need pure-JS or WASM. OpenSSH 9.x and 10.x overlap on curve25519, ssh-ed25519, and aes-gcm, so these gaps are not required to connect.

CBC and SHA-1 are present in Web Crypto and still refused. The length-hiding construction and the padding oracle are not worth a fallback when AES-GCM is already offered.

## Workers limits & performance notes

- Outbound `connect()` cannot reach private, loopback, or Cloudflare ranges; the runtime rejects them. A fetch handler must finish the session before it returns (`execCommand`, or stream directly via `new Response(await sftpGet(...))`).
- A shell has to live in a Durable Object: an open socket delays idle eviction for about fifteen minutes and does not survive hibernation. Multiple channels share one TCP socket (`maxChannels`, default 16) to stay within Workers' 6-socket-per-request limit.
- **Encrypted private keys & CPU budget:** `bcrypt-pbkdf` at OpenSSH's default 16 rounds requires ~160 ms of pure-JS CPU in V8 (exceeding the Workers Free plan's 10 ms CPU cap). Prefer unencrypted Ed25519 keys stored in Workers Secrets, or lazily call `parseOpenSshPrivate()` once and cache the returned `Identity` (`CryptoKey`) in module/isolate scope across requests. `bcrypt.ts` is lazy-imported only when unwrapping encrypted keys.

## Entrypoints

- `@chr33s/ssh` — client (`Client`, `SftpClient`, `execCommand`, `execOnSocket`, `sftpGet`, `sftpPut`, `createShellBridge`), server (`SshServer`, `serveSftp`), agents (`MemoryAgent`, `serveAgentChannel`), keys (`parsePrivateKey`, `parseOpenSshPrivate`, `generateEd25519`, `generateEcdsa`, `generateRsa`, `formatPublicKey`, `fingerprint`), and `openTcp`
- `@chr33s/ssh/cloudflare` — `openTcp` and `SshSocket`
- `@chr33s/ssh/testing` — loopback peer & test helpers (`serveOnce`, `createSocketPair`, `OPENSSH_99`, `PEER_DEFAULTS`, `runSftpServer`, `serverInitialKex`, `serverRekey`)

## Use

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

Pin by fingerprint only for the host-key type you expect: the client prefers `ssh-ed25519`, then ECDSA, then RSA (OpenSSH order; since 0.4.0 ECDSA comes before RSA). On a server without ed25519 that has both ECDSA and RSA keys, the negotiated key changed from RSA to ECDSA in 0.4.0. Pin the new fingerprint, or keep RSA with `proposals: proposalsWith({ hostKey: ["ssh-ed25519", "rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256"] })`.

`Client.connect` takes any `SshSocket` (`readable`, `writable`, `closed`, `close`). `openTcp` is the Workers dial. `createSocketPair` (from `@chr33s/ssh/testing`) is the in-memory pair with write backpressure used by tests.

`exec` buffers (pass `maxOutputBytes` to protect shared 128 MiB isolates); `execCommand` decodes UTF-8 incrementally while streaming. `execStream` and `shell` return `{ stdout, stderr, stdin, code, close }` (plus `resize()` on `shell`). Backpressure is coupled directly to `ReadableStream.pull()`: the SSH receive window (64 KiB default) is refilled only as the consumer pulls bytes, while the transport reader keeps processing control frames, keepalives, rekeys, and `stdin` window adjustments. `directTcp` returns an `SshSocket` (`{ readable, writable, closed, close }`) that can be passed directly into another `Client.connect()`. `SftpClient` opens a 256 KiB channel window, uses slow-start pipelining up to 8 × ~32 KiB chunks on `get`, and coalesces small chunks up to ~32 KiB on `put`. `list(path)` reads a directory with OPENDIR/READDIR and returns every entry (`.` and `..` included) as `{ filename, longname, attrs }`.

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

## SFTP server

`serveSftp(channel, handler)` runs SFTP v3 on an accepted `sftp` subsystem channel. Implement only the operations your backend supports (R2, KV, a Durable Object, memory); anything missing answers `SSH_FX_OP_UNSUPPORTED`:

```ts
import { FX, serveSftp, SshError, SshServer } from "@chr33s/ssh";

const server = new SshServer({
  hostKeys: [hostKey],
  onAuth,
  onSession: (session) => {
    session.onSubsystem = (name, channel) =>
      name === "sftp" ? serveSftp(channel, handler) : channel.exit(1);
  },
});

const handler = {
  async stat(path) {
    const object = await env.BUCKET.head(path.slice(1));
    if (!object) throw new SshError("not found", FX.NO_SUCH_FILE);
    return { size: object.size, permissions: 0o100644, mtime: object.uploaded.getTime() / 1000 };
  },
  // open, read, write, close, opendir, readdir, mkdir, rename, … as needed
};
```

Handles are opaque bytes you choose. Throw `SshError(message, FX.<code>)` to answer with a status; return `null` (or, for `read`, an empty array) from `read` / `readdir` for end of file. The reversed `symlink` argument order of OpenSSH, Paramiko and Go clients is normalised from the channel's client identification; pass `symlinkOrder` to force one. SFTP v3 sends `atime`/`mtime` and `uid`/`gid` as pairs: a lone time is used for both, and a lone `uid` or `gid` is an error. Client-supplied permissions carry no file-type bits, so keep your own when applying them. Verified with OpenSSH `sftp` (put, get, `ls -l`, rename, symlink, chmod, `df`, rm).

## Server on Workers (inbound TCP)

Workers' `connect(socket)` handler (public beta) accepts raw TCP from a [Spectrum application with a Worker origin](https://developers.cloudflare.com/workers/runtime-apis/handlers/connect/). Hand the socket to a Durable Object and run `SshServer` there, so stock `ssh` clients connect directly:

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

Local dev: add `"connect": [{ "protocol": "tcp", "port": 8788 }]` to the wrangler config, run `wrangler dev`, then `ssh -p 8788 user@localhost`. Load the host key from a secret or DO storage, not per instance, or clients will see it change. An open session keeps the DO resident, and SSH state does not survive eviction or a deploy. Set `keepaliveIntervalMs` on `SshServer` (like OpenSSH `ClientAliveInterval`) so idle sessions keep traffic flowing and dead peers are dropped. Cloudflare does not document idle limits for this path; [`examples/spectrum-probe`](examples/spectrum-probe) measures them. `test/fixtures/worker-tcp.ts` is a minimal working example.

## Test

Node 24 for development (the published `dist/` runs on Node 22+). `ssh2` is a dev dependency, used as the other side of `test/ssh2-interop.test.ts`. `wrangler`'s `createTestHarness()` runs `test/workerd.test.ts` (outbound `cloudflare:sockets`) and `test/workerd-tcp.test.ts` (inbound TCP → Durable Object → `SshServer`) inside real `workerd`.

```sh
npm install
npm test
npm run check
npm run test:e2e:docker
```

## Publish

```sh
npm publish
```

`prepublishOnly` runs `npm run build` (`tsc -p tsconfig.build.json` → `dist/`), `npm run check`, and `npm test`. Only `dist/`, `README.md`, and `LICENSE` are published.

`npm run test:e2e:docker` builds `Dockerfile` (Alpine + real OpenSSH `sshd` and `sftp-server`) and runs `test/e2e-openssh.test.ts` against it.

`npm test` runs the in-memory wire suite, property tests, client ↔ `SshServer` feature suites (`gaps`, `parity`: auth methods, forwarding, agent, X11, host-key rotation, rekey ordering), the ssh2 interop suite, and both workerd suites. The ciphers this library refuses are not in that set.

The loopback peer accepts a public key only when its blob is listed in `authorizedKeys`. A signature that verifies is not enough.
