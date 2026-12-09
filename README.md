# ssh

A client-only SSH-2 implementation for Cloudflare Workers. It speaks the protocol. It does not wrap [mscdex/ssh2](https://github.com/mscdex/ssh2).

The dial is [`cloudflare:sockets`](https://developers.cloudflare.com/workers/runtime-apis/tcp-sockets/) (imported on first dial, so it needs no export condition or bundler setting; bundlers leave `cloudflare:*` external). The cryptography is [Workers Web Crypto](https://developers.cloudflare.com/workers/runtime-apis/web-crypto/). There is no listening socket, no `EventEmitter`, and no Node stream.

## What it speaks

- RFC 4253 framing (with pipelined `ident` + `KEXINIT`), curve25519-sha256, strict kex
- Host keys: `ssh-ed25519`, then `rsa-sha2-512` and `rsa-sha2-256` (RSA keys of 2048 bits or more; `ssh-rsa` SHA-1 signatures are refused)
- `aes128-gcm@openssh.com` and `aes256-gcm@openssh.com` (preferred)
- `aes128-ctr` and `aes256-ctr` with `hmac-sha2-256-etm@openssh.com`, `hmac-sha2-512-etm@openssh.com`, `hmac-sha2-256` or `hmac-sha2-512` (EtM preferred), only when strict kex was negotiated
- Password and public-key auth: `ssh-ed25519`, or RSA keys of 2048 bits or more signing `rsa-sha2-512` (retried as `rsa-sha2-256` if refused; SHA-1 `ssh-rsa` is never offered)
- Multiplexed channels (`maxChannels`, default 16): streaming `exec`, `pty-req` + `shell` (with `resize()`), pipelined SFTP get/put, SFTP directory listing (`list`, with size, mode, owner and times), and `direct-tcpip` (`SshSocket`-compatible for ProxyJump chaining)
- `AbortSignal` / `timeoutMs` on connect, channel open, exec, SFTP, and close; `maxOutputBytes` guard on buffered `exec` / `execCommand`
- Rekey after 1 GiB (bounded held packets and bytes). The first exchange hash stays the session id. Sequence numbers reset only on the first NEWKEYS
- OpenSSH private keys (`ssh-ed25519` and `ssh-rsa`), including `aes128-ctr` / `aes256-ctr` with lazy-loaded `bcrypt-pbkdf`

`hostKey` is required. Nothing is trusted on first sight.

## What it refuses

ChaCha20-Poly1305 in the OpenSSH packet-length construction, umac, CBC, group14, P-256 key exchange, and ECDSA host keys. Workers Web Crypto has AES-GCM, AES-CTR, AES-CBC, HMAC, ECDH, and ECDSA, and it does not have ChaCha20, Poly1305, UMAC, or finite-field Diffie-Hellman. OpenSSH 9.x still overlaps this client on curve25519, ssh-ed25519, and aes128-gcm, so those gaps are not required to connect.

CBC is present in Web Crypto and still refused. The length-hiding construction and the padding oracle are not worth a pure-JS fallback when AES-GCM is already offered.

## Workers limits & performance notes

- `connect()` only. Private, loopback, and Cloudflare ranges are rejected by the runtime. A fetch handler must finish the session before it returns (`execCommand`, or stream directly via `new Response(await sftpGet(...))`).
- A shell has to live in a Durable Object: an open socket delays idle eviction for about fifteen minutes and does not survive hibernation. Multiple channels share one TCP socket (`maxChannels`, default 16) to stay within Workers' 6-socket-per-request limit.
- **Encrypted private keys & CPU budget:** `bcrypt-pbkdf` at OpenSSH's default 16 rounds requires ~160 ms of pure-JS CPU in V8 (exceeding the Workers Free plan's 10 ms CPU cap). Prefer unencrypted Ed25519 keys stored in Workers Secrets, or lazily call `parseOpenSshPrivate()` once and cache the returned `Identity` (`CryptoKey`) in module/isolate scope across requests. `bcrypt.ts` is lazy-imported only when unwrapping encrypted keys.

## Entrypoints

- `@chr33s/ssh` — production client API (`Client`, `SftpClient`, `execCommand`, `sftpGet`, `sftpPut`, `createShellBridge`, `parseOpenSshPrivate`, `openTcp`)
- `@chr33s/ssh/cloudflare` — `openTcp` and `SshSocket`
- `@chr33s/ssh/testing` — loopback peer & test helpers (`serveOnce`, `createSocketPair`, `OPENSSH_99`, `PEER_DEFAULTS`, `runSftpServer`, `serverRekey`)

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

`Client.connect` takes any `SshSocket` (`readable`, `writable`, `closed`, `close`). `openTcp` is the Workers dial. `createSocketPair` (from `@chr33s/ssh/testing`) is the in-memory pair with write backpressure used by tests.

`exec` buffers (pass `maxOutputBytes` to protect shared 128 MiB isolates); `execCommand` decodes UTF-8 incrementally while streaming. `execStream` and `shell` return `{ stdout, stderr, stdin, code, close }` (plus `resize()` on `shell`). Backpressure is coupled directly to `ReadableStream.pull()`: the SSH receive window (64 KiB default) is refilled only as the consumer pulls bytes, while the transport reader keeps processing control frames, keepalives, rekeys, and `stdin` window adjustments. `directTcp` returns an `SshSocket` (`{ readable, writable, closed, close }`) that can be passed directly into another `Client.connect()`. `SftpClient` opens a 256 KiB channel window, uses slow-start pipelining up to 8 × ~32 KiB chunks on `get`, and coalesces small chunks up to ~32 KiB on `put`. `list(path)` reads a directory with OPENDIR/READDIR and returns every entry (`.` and `..` included) as `{ filename, longname, attrs }`.

## Test

Node 24 for development (the published `dist/` runs on Node 22+). `ssh2` is a dev dependency, used as the other side of `test/ssh2-interop.test.ts`. `wrangler`'s `createTestHarness()` runs `test/workerd.test.ts` inside real `workerd`.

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

`npm test` runs the in-memory suite, property tests, and the ssh2 interop suite. Agent forwarding, keyboard-interactive, and the ciphers this client refuses are not in that set.

The loopback peer accepts a public key only when its blob is listed in `authorizedKeys`. A signature that verifies is not enough.
