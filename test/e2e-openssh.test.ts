import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import net from "node:net";
import { test } from "node:test";
import { utf8 } from "../src/bytes.ts";
import { Client, textResult } from "../src/client.ts";
import type { ConnectOptions } from "../src/client.ts";
import { parseOpenSshPrivate } from "../src/keys.ts";
import { proposalsWith } from "../src/negotiate.ts";
import type { SshSocket } from "../src/socket.ts";

const HOST = process.env.SSH_E2E_HOST;
const PORT = Number(process.env.SSH_E2E_PORT ?? "2222");
const USER = process.env.SSH_E2E_USER ?? "ada";
const PASSWORD = process.env.SSH_E2E_PASSWORD ?? "analyzer";
const KEY_PATH = process.env.SSH_E2E_KEY_PATH ?? "/keys/id_ed25519";
const ENC_KEY_PATH = process.env.SSH_E2E_ENC_KEY_PATH ?? "/keys/id_ed25519_enc";
const RSA_KEY_PATH = process.env.SSH_E2E_RSA_KEY_PATH ?? "/keys/id_rsa";
const ENC_KEY_PASSPHRASE = process.env.SSH_E2E_ENC_KEY_PASSPHRASE ?? "s3cret-pass";
const HOST_FP = process.env.SSH_E2E_HOST_FP;

const skip = !HOST ? "set SSH_E2E_HOST (or run via Dockerfile) to run OpenSSH e2e tests" : false;

function dialTcp(host: string, port: number): Promise<SshSocket> {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, host);
    socket.once("error", reject);
    socket.once("connect", () => {
      const readable = new ReadableStream<Uint8Array>({
        start(controller) {
          socket.on("data", (chunk: Buffer) => {
            controller.enqueue(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength));
          });
          socket.on("end", () => {
            try {
              controller.close();
            } catch {
              /* already closed */
            }
          });
          socket.on("error", (err) => {
            try {
              controller.error(err);
            } catch {
              /* already errored */
            }
          });
        },
        cancel() {
          socket.destroy();
        },
      });
      const writable = new WritableStream<Uint8Array>({
        write(chunk) {
          return new Promise<void>((done, fail) => {
            socket.write(chunk, (err) => {
              if (err) {
                fail(err);
              } else {
                done();
              }
            });
          });
        },
        close() {
          socket.end();
        },
        abort() {
          socket.destroy();
        },
      });
      resolve({
        readable,
        writable,
        closed: new Promise((done) => {
          socket.on("close", () => {
            done();
          });
        }),
        close: () => {
          socket.end();
        },
      });
    });
  });
}

async function connectSsh(overrides: Partial<ConnectOptions> = {}): Promise<Client> {
  assert.ok(HOST);
  const socket = await dialTcp(HOST, PORT);
  return Client.connect(socket, {
    username: USER,
    password: PASSWORD,
    hostKey: (info) =>
      HOST_FP ? info.fingerprint === HOST_FP : info.fingerprint.startsWith("SHA256:"),
    ...overrides,
  });
}

void test("openssh e2e: rejects mismatched host key fingerprint", { skip }, async () => {
  assert.ok(HOST);
  const socket = await dialTcp(HOST, PORT);
  await assert.rejects(
    Client.connect(socket, {
      username: USER,
      password: PASSWORD,
      hostKey: () => false,
    }),
    /host key rejected/,
  );
});

void test("openssh e2e: password auth and exec stdout/stderr/exit code", { skip }, async () => {
  const ssh = await connectSsh();
  try {
    const res = textResult(
      await ssh.exec(String.raw`printf 'hello-out\n'; printf 'hello-err\n' >&2; exit 42`),
    );
    assert.equal(res.stdout, "hello-out\n");
    assert.equal(res.stderr, "hello-err\n");
    assert.equal(res.code, 42);
  } finally {
    await ssh.close();
  }
});

void test(
  "openssh e2e: public key auth with unencrypted, passphrase-encrypted and rsa ssh-keygen keys",
  { skip },
  async () => {
    const plainId = await parseOpenSshPrivate(readFileSync(KEY_PATH, "utf8"));
    const ssh1 = await connectSsh({ password: undefined, identity: plainId });
    try {
      const res = textResult(await ssh1.exec("whoami"));
      assert.equal(res.stdout.trim(), USER);
      assert.equal(res.code, 0);
    } finally {
      await ssh1.close();
    }

    const encId = await parseOpenSshPrivate(readFileSync(ENC_KEY_PATH, "utf8"), ENC_KEY_PASSPHRASE);
    const ssh2 = await connectSsh({ password: undefined, identity: encId });
    try {
      const res = textResult(await ssh2.exec("whoami"));
      assert.equal(res.stdout.trim(), USER);
      assert.equal(res.code, 0);
    } finally {
      await ssh2.close();
    }

    const rsaId = await parseOpenSshPrivate(readFileSync(RSA_KEY_PATH, "utf8"));
    const ssh3 = await connectSsh({ password: undefined, identity: rsaId });
    try {
      const res = textResult(await ssh3.exec("whoami"));
      assert.equal(res.stdout.trim(), USER);
      assert.equal(res.code, 0);
    } finally {
      await ssh3.close();
    }
  },
);

void test("openssh e2e: aes256-gcm, aes128-ctr, and aes256-ctr ciphers", { skip }, async () => {
  for (const cipher of ["aes256-gcm@openssh.com", "aes128-ctr", "aes256-ctr"]) {
    const ssh = await connectSsh({
      proposals: proposalsWith({ cipherC2S: [cipher], cipherS2C: [cipher] }),
    });
    try {
      const res = textResult(await ssh.exec(`printf '%s' '${cipher}'`));
      assert.equal(res.stdout, cipher);
      assert.equal(res.code, 0);
    } finally {
      await ssh.close();
    }
  }
});

void test("openssh e2e: interactive shell with pty-req", { skip }, async () => {
  const ssh = await connectSsh();
  try {
    const sh = await ssh.shell({ columns: 80, rows: 24 });
    void sh.stderr.cancel();
    const writer = sh.stdin.getWriter();
    await writer.write(utf8("echo SHELL_OK\nexit\n"));
    await writer.close();
    const reader = sh.stdout.getReader();
    let out = "";
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      out += new TextDecoder().decode(value);
    }
    assert.ok(
      out.includes("SHELL_OK"),
      `expected SHELL_OK in shell output, got: ${JSON.stringify(out)}`,
    );
    assert.equal(await sh.code, 0);
  } finally {
    await ssh.close();
  }
});

void test(
  "openssh e2e: sftp put and get round-trip against real sftp-server",
  { skip },
  async () => {
    const ssh = await connectSsh();
    const payload = new Uint8Array(150 * 1024);
    for (let i = 0; i < payload.length; i++) {
      payload[i] = (i * 31) & 0xff;
    }
    const remotePath = `/tmp/e2e-${Date.now()}.bin`;
    try {
      const sftp = await ssh.sftp();
      let off = 0;
      const source = new ReadableStream<Uint8Array>({
        pull(controller) {
          if (off >= payload.length) {
            controller.close();
            return;
          }
          const end = Math.min(payload.length, off + 20_000);
          controller.enqueue(payload.subarray(off, end));
          off = end;
        },
      });
      await sftp.put(remotePath, source);
      const stream = await sftp.get(remotePath);
      const reader = stream.getReader();
      const chunks: Array<Uint8Array> = [];
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        chunks.push(value);
      }
      await sftp.close();
      const total = chunks.reduce((sum, c) => sum + c.length, 0);
      const got = new Uint8Array(total);
      let cursor = 0;
      for (const c of chunks) {
        got.set(c, cursor);
        cursor += c.length;
      }
      assert.deepEqual(got, payload);
    } finally {
      await ssh.close();
    }
  },
);

void test("openssh e2e: rekey mid-transfer preserves output", { skip }, async () => {
  const ssh = await connectSsh({ rekeyAfter: 4096 });
  try {
    const res = textResult(await ssh.exec(String.raw`head -c 65536 /dev/zero | tr '\0' 'x'`));
    assert.equal(res.stdout.length, 65_536);
    assert.equal(res.stdout, "x".repeat(65_536));
    assert.equal(res.code, 0);
  } finally {
    await ssh.close();
  }
});

void test(
  "openssh e2e: direct-tcpip port forwarding to a local echo server",
  { skip },
  async () => {
    const echo = net.createServer((sock) => {
      sock.on("data", (chunk) => sock.write(chunk));
    });
    await new Promise<void>((resolve) => {
      echo.listen(0, "127.0.0.1", resolve);
    });
    const addr = echo.address();
    assert.ok(addr && typeof addr !== "string");

    const ssh = await connectSsh();
    try {
      const tunnel = await ssh.directTcp("127.0.0.1", addr.port);
      const writer = tunnel.writable.getWriter();
      const reader = tunnel.readable.getReader();
      await writer.write(utf8("ping-through-openssh"));
      const first = await reader.read();
      assert.equal(first.done, false);
      assert.equal(new TextDecoder().decode(first.value), "ping-through-openssh");
      await writer.close();
      await reader.cancel();
      await tunnel.closed;
    } finally {
      await ssh.close();
      echo.close();
    }
  },
);
