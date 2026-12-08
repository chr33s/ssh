import assert from "node:assert/strict";
import net from "node:net";
import { join } from "node:path";
import { test } from "node:test";
import ssh2 from "ssh2";
import { createTestHarness } from "wrangler";

const { Server: Ssh2Server, utils: ssh2utils } = ssh2;

const USER = "ada";
const PASSWORD = "analyzer";
const hostKeyPem = ssh2utils.generateKeyPairSync("ed25519").private;

function startSshServer(files: Map<string, Buffer>): Promise<{ port: number; close: () => void }> {
  const { STATUS_CODE } = ssh2utils.sftp;
  const handles = new Map<number, string>();
  let nextHandle = 1;
  return new Promise((resolve) => {
    const server = new Ssh2Server({ hostKeys: [hostKeyPem] }, (conn) => {
      conn.on("authentication", (ctx) => {
        if (ctx.method === "password" && ctx.username === USER && ctx.password === PASSWORD) {
          ctx.accept();
        } else {
          ctx.reject(["password"]);
        }
      });
      conn.on("ready", () => {
        conn.on("session", (accept) => {
          const session = accept();
          session.on("exec", (acceptExec, _reject, info) => {
            const stream = acceptExec();
            stream.write(`workerd:${info.command}`);
            stream.stderr.write("err-line");
            stream.exit(0);
            stream.end();
          });
          session.on("sftp", (acceptSftp) => {
            const sftp = acceptSftp();
            sftp.on("end", () => sftp.end());
            sftp.on("OPEN", (id, path, flags) => {
              const write = (flags & 0x2) !== 0;
              if (write) {
                if (!files.has(path) || (flags & 0x10) !== 0) {
                  files.set(path, Buffer.alloc(0));
                }
              } else if (!files.has(path)) {
                sftp.status(id, STATUS_CODE.NO_SUCH_FILE);
                return;
              }
              const h = Buffer.alloc(4);
              h.writeUInt32BE(nextHandle);
              handles.set(nextHandle, path);
              nextHandle += 1;
              sftp.handle(id, h);
            });
            sftp.on("READ", (id, handle, offset, len) => {
              const file = files.get(handles.get(handle.readUInt32BE(0)) ?? "") ?? Buffer.alloc(0);
              const at = Number(offset);
              if (at >= file.length) {
                sftp.status(id, STATUS_CODE.EOF);
                return;
              }
              sftp.data(id, file.subarray(at, Math.min(file.length, at + len)));
            });
            sftp.on("WRITE", (id, handle, offset, data) => {
              const path = handles.get(handle.readUInt32BE(0)) ?? "";
              const cur = files.get(path) ?? Buffer.alloc(0);
              const at = Number(offset);
              const end = at + data.length;
              const next = Buffer.alloc(Math.max(cur.length, end));
              cur.copy(next);
              data.copy(next, at);
              files.set(path, next);
              sftp.status(id, STATUS_CODE.OK);
            });
            sftp.on("CLOSE", (id) => {
              sftp.status(id, STATUS_CODE.OK);
            });
          });
        });
      });
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        throw new Error("ssh2 server did not bind");
      }
      resolve({ port: addr.port, close: () => server.close() });
    });
  });
}

function getClosedPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      if (!addr || typeof addr === "string") {
        srv.close();
        reject(new Error("failed to allocate ephemeral port"));
        return;
      }
      const { port } = addr;
      srv.close(() => resolve(port));
    });
  });
}

void test("workerd/Miniflare smoke: cloudflare:sockets exec, SFTP stream put/get, multiplexing, and dial error", async () => {
  const sample = Buffer.alloc(96 * 1024);
  for (let i = 0; i < sample.length; i++) {
    sample[i] = (i * 17) & 0xff;
  }
  const files = new Map<string, Buffer>([["/hello.bin", sample]]);
  const sshServer = await startSshServer(files);
  const closedPort = await getClosedPort();

  const harness = createTestHarness({
    root: join(import.meta.dirname, ".."),
    workers: [
      {
        config: {
          name: "ssh-workerd-smoke",
          main: "./test/fixtures/worker.ts",
          compatibility_date: "2026-04-01",
        },
      },
    ],
  });

  try {
    await harness.listen();

    // 1. execCommand over real cloudflare:sockets + Workers WebCrypto
    const execRes = await harness.fetch("/exec", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        hostname: "127.0.0.1",
        port: sshServer.port,
        username: USER,
        password: PASSWORD,
        command: "uname -a",
      }),
    });
    assert.equal(execRes.status, 200);
    assert.deepEqual(await execRes.json(), {
      stdout: "workerd:uname -a",
      stderr: "err-line",
      code: 0,
    });

    // 2. sftpGet streamed directly as a Worker Response body
    const getRes = await harness.fetch(`/sftp-get?port=${sshServer.port}&path=/hello.bin`);
    assert.equal(getRes.status, 200);
    const downloaded = Buffer.from(await getRes.arrayBuffer());
    assert.deepEqual(downloaded, sample);

    // 3. sftpPut streaming an HTTP request body straight into SFTP
    const uploadPayload = Buffer.alloc(80 * 1024, 0xab);
    const putRes = await harness.fetch(`/sftp-put?port=${sshServer.port}&path=/upload.bin`, {
      method: "POST",
      body: uploadPayload,
    });
    assert.equal(putRes.status, 200);
    assert.deepEqual(files.get("/upload.bin"), uploadPayload);

    // 4. Multiplexed concurrent exec channels on one cloudflare:sockets connection
    const muxRes = await harness.fetch(`/multiplex?port=${sshServer.port}`);
    assert.equal(muxRes.status, 200);
    assert.deepEqual(await muxRes.json(), {
      a: "workerd:first",
      b: "workerd:second",
    });

    // 5. Failed TCP dial surfaces cleanly without unhandled socket.closed rejections
    const failRes = await harness.fetch(`/dial-fail?port=${closedPort}`);
    assert.equal(failRes.status, 502);
    const failBody: unknown = await failRes.json();
    assert.ok(
      typeof failBody === "object" &&
        failBody !== null &&
        "error" in failBody &&
        typeof failBody.error === "string" &&
        failBody.error.length > 0,
    );
  } finally {
    await harness.close();
    sshServer.close();
  }
});
