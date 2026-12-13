import assert from "node:assert/strict";
import net from "node:net";
import { join } from "node:path";
import { test } from "node:test";
import ssh2 from "ssh2";
import { createTestHarness } from "wrangler";
import { utf8, utf8Decode } from "../src/bytes.ts";
import { Client } from "../src/client.ts";
import type { SshSocket } from "../src/socket.ts";

const { Client: Ssh2Client } = ssh2;

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("no port"));
        return;
      }
      srv.close(() => resolve(addr.port));
    });
  });
}

/** Plain Node TCP socket as an `SshSocket` (stands in for an internet client hitting Spectrum). */
function tcpSocket(port: number): Promise<SshSocket> {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, "127.0.0.1");
    sock.once("error", reject);
    sock.once("connect", () => {
      const closed = new Promise<void>((r) => {
        sock.once("close", () => r());
      });
      resolve({
        readable: new ReadableStream<Uint8Array>({
          start(c) {
            sock.on("data", (d: Buffer) => c.enqueue(new Uint8Array(d)));
            sock.once("end", () => c.close());
            sock.once("error", (e) => c.error(e));
          },
        }),
        writable: new WritableStream<Uint8Array>({
          write: (chunk) =>
            new Promise<void>((res, rej) => {
              sock.write(chunk, (err) => (err ? rej(err) : res()));
            }),
          close: () =>
            new Promise<void>((res) => {
              sock.end(() => res());
            }),
        }),
        closed,
        close: () => {
          sock.destroy();
        },
      });
    });
  });
}

function ssh2Exec(port: number, command: string): Promise<{ out: string; banner: string }> {
  return new Promise((resolve, reject) => {
    const c = new Ssh2Client();
    let banner = "";
    c.on("banner", (b: string) => {
      banner = b;
    });
    c.on("error", reject);
    c.on("ready", () => {
      c.exec(command, (err, stream) => {
        if (err) {
          reject(err);
          return;
        }
        let out = "";
        stream.on("data", (d: Buffer) => {
          out += d.toString();
        });
        stream.stderr.on("data", () => undefined);
        stream.on("close", () => {
          c.end();
          resolve({ out, banner });
        });
      });
    });
    c.connect({ host: "127.0.0.1", port, username: "ada", password: "analyzer" });
  });
}

async function startWorker(compatibilityFlags: Array<string>) {
  const port = await freePort();
  const harness = createTestHarness({
    root: join(import.meta.dirname, ".."),
    workers: [
      {
        config: {
          name: "ssh-workerd-tcp",
          main: "./test/fixtures/worker-tcp.ts",
          compatibility_date: "2026-04-01",
          compatibility_flags: compatibilityFlags,
          connect: [{ protocol: "tcp", port }],
          durable_objects: { bindings: [{ name: "SSH", class_name: "SshHost" }] },
          migrations: [{ tag: "v1", new_sqlite_classes: ["SshHost"] }],
        },
      },
    ],
  });
  await harness.listen();
  return { port, harness };
}

void test("inbound TCP: Worker connect() → Durable Object → SshServer (our client + ssh2)", async () => {
  // webcrypto_modern_algorithms gives the DO ML-KEM-768, so SshServer offers the hybrid kex.
  const { port, harness } = await startWorker(["webcrypto_modern_algorithms"]);

  try {
    // 1. This library's client, over a raw TCP socket.
    const banners: Array<string> = [];
    const kexes: Array<string> = [];
    const ssh = await Client.connect(await tcpSocket(port), {
      username: "ada",
      password: "analyzer",
      hostKey: (info) => info.algo === "ssh-ed25519",
      onBanner: (b) => banners.push(b),
      onHandshake: (n) => kexes.push(n.kex),
      timeoutMs: 10_000,
    });
    try {
      const [a, b] = await Promise.all([ssh.exec("first"), ssh.exec("second")]);
      assert.match(utf8Decode(a.stdout), /^do:ada:first:\d$/);
      assert.match(utf8Decode(b.stdout), /^do:ada:second:\d$/);
      assert.equal(utf8Decode(a.stderr), "do-err");
      assert.equal(a.code, 0);
      assert.deepEqual(banners, ["workerd durable object\n"]);

      // Interactive shell: bytes round-trip through Worker → DO → SshServer and back.
      const sh = await ssh.shell({ pty: false });
      const w = sh.stdin.getWriter();
      await w.write(utf8("ping over spectrum"));
      await w.close();
      const reader = sh.stdout.getReader();
      let echoed = "";
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        echoed += utf8Decode(value);
      }
      assert.equal(echoed, "ping over spectrum");

      await ssh.rekey();
      assert.match(utf8Decode((await ssh.exec("after-rekey")).stdout), /^do:ada:after-rekey:/);
      assert.deepEqual(kexes, ["mlkem768x25519-sha256", "mlkem768x25519-sha256"]);
    } finally {
      await ssh.close();
    }

    // 2. mscdex/ssh2 (no ML-KEM) falls back to curve25519; same DO instance keeps state.
    const res = await ssh2Exec(port, "from-ssh2");
    assert.match(res.out, /^do:ada:from-ssh2:4$/);
    assert.equal(res.banner, "workerd durable object\n");
  } finally {
    await harness.close();
  }
});

void test("inbound TCP without webcrypto_modern_algorithms: SshServer falls back to curve25519", async () => {
  const { port, harness } = await startWorker([]);
  try {
    const kexes: Array<string> = [];
    const ssh = await Client.connect(await tcpSocket(port), {
      username: "ada",
      password: "analyzer",
      hostKey: () => true,
      onHandshake: (n) => kexes.push(n.kex),
      timeoutMs: 10_000,
    });
    try {
      assert.match(utf8Decode((await ssh.exec("no-flag")).stdout), /^do:ada:no-flag:/);
      assert.deepEqual(kexes, ["curve25519-sha256"]);
    } finally {
      await ssh.close();
    }
  } finally {
    await harness.close();
  }
});
