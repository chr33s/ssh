/**
 * The cases in mscdex/ssh2 test/ (exec, shell, public key, SFTP, key parser),
 * run with that package on one side and this client on the other.
 */
import assert from "node:assert/strict";
import net from "node:net";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { Duplex } from "node:stream";
import { test } from "node:test";
import ssh2 from "ssh2";
import type { ClientChannel, Connection } from "ssh2";
import { utf8 } from "../src/bytes.ts";
import { Client } from "../src/client.ts";
import type { ConnectOptions, ExecResult } from "../src/client.ts";
import type { SshSocket } from "../src/socket.ts";
import { createSocketPair } from "../src/memory.ts";
import { fingerprint, parseOpenSshPrivate } from "../src/keys.ts";
import type { Identity } from "../src/keys.ts";
import { CLIENT_DEFAULTS } from "../src/negotiate.ts";
import type { Proposals } from "../src/negotiate.ts";
import { serveOnce } from "../src/peer.ts";
import type { PeerExec } from "../src/peer.ts";

const { Client: Ssh2Client, Server: Ssh2Server, utils: ssh2utils } = ssh2;

const USER = "ada";
const PASSWORD = "analyzer";
const here = import.meta.dirname;

function nodeSocket(port: number): Promise<SshSocket> {
  return new Promise((resolve, reject) => {
    const socket = net.connect(port, "127.0.0.1");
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

function ssh2Sock(side: SshSocket): Duplex {
  const reader = side.readable.getReader();
  const writer = side.writable.getWriter();
  let pumping = false;
  return new Duplex({
    read() {
      if (pumping) {
        return;
      }
      pumping = true;
      void (async () => {
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) {
              this.push(null);
              return;
            }
            if (!this.push(Buffer.from(value))) {
              pumping = false;
              return;
            }
          }
        } catch (error) {
          this.destroy(error instanceof Error ? error : new Error(String(error)));
        }
      })();
    },
    write(chunk: Buffer | Uint8Array, _enc, cb) {
      writer.write(chunk).then(
        () => cb(),
        (error: unknown) => cb(error instanceof Error ? error : new Error(String(error))),
      );
    },
    final(cb) {
      writer.close().then(
        () => cb(),
        (error: unknown) => cb(error instanceof Error ? error : new Error(String(error))),
      );
    },
  });
}

const privateHostKey = ssh2utils.generateKeyPairSync("ed25519").private;

function withSsh2Server(
  onConnection: (conn: Connection) => void,
  opts?: {
    banner?: string;
    hostKey?: string;
    algorithms?: ssh2.Algorithms;
    /** When set, publickey auth accepts only this key and verifies its signature. */
    userKey?: { publicKey: string; signed: Array<string> };
  },
): Promise<{ port: number; close: () => void }> {
  return new Promise((resolve) => {
    const config = {
      hostKeys: [opts?.hostKey ?? privateHostKey],
      banner: opts?.banner,
      algorithms: opts?.algorithms,
    };
    const server = new Ssh2Server(config, (conn) => {
      conn.on("authentication", (ctx) => {
        if (ctx.method === "password" && ctx.username === USER && ctx.password === PASSWORD) {
          ctx.accept();
        } else if (ctx.method === "publickey" && opts?.userKey) {
          const key = ssh2utils.parseKey(opts.userKey.publicKey);
          if (key instanceof Error || Array.isArray(key)) {
            throw new Error("bad user key");
          }
          const verified =
            ctx.username === USER &&
            ctx.signature !== undefined &&
            ctx.blob !== undefined &&
            Buffer.compare(ctx.key.data, key.getPublicSSH()) === 0 &&
            key.verify(ctx.blob, ctx.signature, ctx.hashAlgo) === true;
          if (ctx.signature) {
            opts.userKey.signed.push(`${ctx.hashAlgo ?? ""}:${verified}`);
          }
          if (verified) {
            ctx.accept();
          } else {
            ctx.reject(["publickey"]);
          }
        } else if (
          ctx.method === "publickey" &&
          ctx.username === USER &&
          ctx.signature &&
          ctx.key.algo === "ssh-ed25519"
        ) {
          ctx.accept();
        } else {
          ctx.reject(["password", "publickey"]);
        }
      });
      conn.on("ready", () => onConnection(conn));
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

async function ourExec(
  port: number,
  auth: { password?: string; identity?: Identity; proposals?: Proposals; rekeyAfter?: number },
  command: string,
): Promise<ExecResult> {
  const socket = await nodeSocket(port);
  const opts: ConnectOptions = {
    username: USER,
    hostKey: () => true,
    password: auth.password,
    identity: auth.identity,
    proposals: auth.proposals,
    rekeyAfter: auth.rekeyAfter,
  };
  const ssh = await Client.connect(socket, opts);
  try {
    return await ssh.exec(command);
  } finally {
    await ssh.close();
  }
}

function readStream(
  stream: ClientChannel,
): Promise<{ stdout: string; stderr: string; code: number | null }> {
  return new Promise((resolve, reject) => {
    let stdout = "";
    let stderr = "";
    let code: number | null = null;
    stream.on("data", (chunk: Buffer) => {
      stdout += chunk.toString();
    });
    stream.stderr.on("data", (chunk: Buffer) => {
      stderr += chunk.toString();
    });
    stream.on("exit", (status: number | null) => {
      code = status;
    });
    stream.on("close", () => resolve({ stdout, stderr, code }));
    stream.on("error", reject);
  });
}

void test("ssh2 key parser fixture matches this parser", async () => {
  const pem = readFileSync(join(here, "fixtures/keyParser/openssh_new_ed25519"), "utf8");
  const parsedJson: unknown = JSON.parse(
    readFileSync(join(here, "fixtures/keyParser/openssh_new_ed25519.result"), "utf8"),
  );
  assert.ok(
    typeof parsedJson === "object" &&
      parsedJson !== null &&
      "publicSSH" in parsedJson &&
      "type" in parsedJson &&
      typeof parsedJson.publicSSH === "string" &&
      typeof parsedJson.type === "string",
  );
  const expected = parsedJson;
  const ours = await parseOpenSshPrivate(pem);
  const theirs = ssh2utils.parseKey(pem);
  assert.ok("getPublicSSH" in theirs);
  assert.equal(expected.type, "ssh-ed25519");
  assert.equal(Buffer.from(ours.publicBlob).toString("base64"), expected.publicSSH);
  assert.deepEqual(Buffer.from(ours.publicBlob), theirs.getPublicSSH());
});

void test("exec against an ssh2 server returns stdout, stderr, and the exit code", async () => {
  const command = "foo --bar";
  const stdout = "stdout data!\n";
  const stderr = "stderr data!\n";
  const { port, close } = await withSsh2Server((conn) => {
    conn.on("session", (accept) => {
      accept().on("exec", (_accept, _reject, info) => {
        assert.equal(info.command, command);
        const stream = _accept();
        stream.stderr.write(stderr);
        stream.write(stdout);
        stream.exit(100);
        stream.end();
      });
    });
  });
  try {
    const result = await ourExec(port, { password: PASSWORD }, command);
    assert.equal(new TextDecoder().decode(result.stdout), stdout);
    assert.equal(new TextDecoder().decode(result.stderr), stderr);
    assert.equal(result.code, 100);
  } finally {
    close();
  }
});

void test("public key auth against an ssh2 server", async () => {
  const pair = ssh2utils.generateKeyPairSync("ed25519");
  const identity = await parseOpenSshPrivate(pair.private);
  const { port, close } = await withSsh2Server((conn) => {
    conn.on("session", (accept) => {
      accept().on("exec", (acceptExec) => {
        const stream = acceptExec();
        stream.write("ok");
        stream.exit(0);
        stream.end();
      });
    });
  });
  try {
    const result = await ourExec(port, { identity }, "true");
    assert.equal(new TextDecoder().decode(result.stdout), "ok");
    assert.equal(result.code, 0);
  } finally {
    close();
  }
});

void test("rsa public key auth against an ssh2 server signs rsa-sha2-512", async () => {
  const pair = ssh2utils.generateKeyPairSync("rsa", { bits: 2048 });
  const identity = await parseOpenSshPrivate(pair.private);
  const signed: Array<string> = [];
  const { port, close } = await withSsh2Server(
    (conn) => {
      conn.on("session", (accept) => {
        accept().on("exec", (acceptExec) => {
          const stream = acceptExec();
          stream.write("rsa");
          stream.exit(0);
          stream.end();
        });
      });
    },
    { userKey: { publicKey: pair.public, signed } },
  );
  try {
    const result = await ourExec(port, { identity }, "true");
    assert.equal(new TextDecoder().decode(result.stdout), "rsa");
    assert.deepEqual(signed, ["sha512:true"]);
  } finally {
    close();
  }
});

void test("shell against an ssh2 server is pty-req then shell", async () => {
  const banner = "shell output!\n";
  const { port, close } = await withSsh2Server((conn) => {
    conn.on("session", (accept) => {
      const session = accept();
      let sawPty = false;
      session.on("pty", (acceptPty: () => void) => {
        sawPty = true;
        acceptPty();
      });
      session.on("shell", (acceptShell) => {
        assert.equal(sawPty, true);
        const stream = acceptShell();
        stream.write(banner);
        let input = "";
        stream.on("data", (chunk: Buffer) => {
          input += chunk.toString();
          if (input === "exit\n") {
            stream.exit(0);
            stream.end();
          }
        });
      });
    });
  });
  const socket = await nodeSocket(port);
  try {
    const ssh = await Client.connect(socket, {
      username: USER,
      password: PASSWORD,
      hostKey: () => true,
    });
    const sh = await ssh.shell({ columns: 80, rows: 24 });
    void sh.stderr.getReader().read();
    const writer = sh.stdin.getWriter();
    await writer.write(utf8("exit\n"));
    await writer.close();
    const reader = sh.stdout.getReader();
    let text = "";
    while (true) {
      const next = await reader.read();
      if (next.done) {
        break;
      }
      text += new TextDecoder().decode(next.value);
    }
    assert.equal(text, banner);
    assert.equal(await sh.code, 0);
    await ssh.close();
  } finally {
    close();
  }
});

void test("ssh2 client exec and shell against this peer", async () => {
  const hostPem = privateHostKey;
  const host = await parseOpenSshPrivate(hostPem);
  const { client, server } = createSocketPair();
  const served = serveOnce(server, {
    username: USER,
    password: PASSWORD,
    host,
    exec: (command): PeerExec => ({ stdout: `peer: ${command}\n`, stderr: "err\n", code: 7 }),
  });
  const ssh2 = new Ssh2Client();
  const done = new Promise<void>((resolve, reject) => {
    ssh2.on("error", reject);
    ssh2.on("ready", () => {
      ssh2.exec("uname", (err, stream) => {
        if (err) {
          return reject(err);
        }
        void readStream(stream).then((result) => {
          assert.equal(result.stdout, "peer: uname\n");
          assert.equal(result.stderr, "err\n");
          assert.equal(result.code, 7);
          ssh2.end();
          resolve();
        }, reject);
      });
    });
  });
  ssh2.connect({
    sock: ssh2Sock(client),
    username: USER,
    password: PASSWORD,
    hostVerifier: () => true,
  });
  await done;
  assert.equal((await served).ok, true);
});

void test("ssh2 client shell is echoed by this peer", async () => {
  const host = await parseOpenSshPrivate(privateHostKey);
  const { client, server } = createSocketPair();
  const served = serveOnce(server, { username: USER, password: PASSWORD, host });
  const ssh2 = new Ssh2Client();
  const output = new Promise<string>((resolve, reject) => {
    ssh2.on("error", reject);
    ssh2.on("ready", () => {
      ssh2.shell((err, stream) => {
        if (err) {
          return reject(err);
        }
        let text = "";
        stream.on("data", (chunk: Buffer) => {
          text += chunk.toString();
          if (text.includes("hi\n")) {
            stream.end();
          }
        });
        stream.on("close", () => resolve(text));
        stream.write("hi\n");
      });
    });
  });
  ssh2.connect({
    sock: ssh2Sock(client),
    username: USER,
    password: PASSWORD,
    hostVerifier: () => true,
  });
  assert.equal(await output, "ssh2-cf shell\nhi\n");
  assert.equal((await served).ok, true);
});

void test("sftp put and get against an ssh2 server", async () => {
  const { STATUS_CODE } = ssh2utils.sftp;
  const files = new Map<string, Buffer>();
  const handles = new Map<number, string>();
  let nextHandle = 1;
  const { port, close } = await withSsh2Server((conn) => {
    conn.on("session", (accept) => {
      accept().on("sftp", (acceptSftp) => {
        const sftp = acceptSftp();
        sftp.on("end", () => sftp.end());
        sftp.on("OPEN", (id: number, path: string, flags: number) => {
          const write = (flags & 0x2) !== 0;
          if (write) {
            if (!files.has(path) || (flags & 0x10) !== 0) {
              files.set(path, Buffer.alloc(0));
            }
          } else if (!files.has(path)) {
            sftp.status(id, STATUS_CODE.NO_SUCH_FILE);
            return;
          }
          const handle = Buffer.alloc(4);
          handle.writeUInt32BE(nextHandle);
          handles.set(nextHandle, path);
          nextHandle += 1;
          sftp.handle(id, handle);
        });
        sftp.on("READ", (id: number, handle: Buffer, offset: number, len: number) => {
          const file = files.get(handles.get(handle.readUInt32BE(0)) ?? "") ?? Buffer.alloc(0);
          const at = Number(offset);
          if (at >= file.length) {
            sftp.status(id, STATUS_CODE.EOF);
            return;
          }
          sftp.data(id, file.subarray(at, Math.min(file.length, at + len)));
        });
        sftp.on("WRITE", (id: number, handle: Buffer, offset: number, data: Buffer) => {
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
        sftp.on("CLOSE", (id: number) => {
          sftp.status(id, STATUS_CODE.OK);
        });
      });
    });
  });
  const socket = await nodeSocket(port);
  try {
    const ssh = await Client.connect(socket, {
      username: USER,
      password: PASSWORD,
      hostKey: () => true,
    });
    const sftp = await ssh.sftp();
    const body = utf8("node.js");
    await sftp.put(
      "/tmp/foo.txt",
      new ReadableStream({
        start(controller) {
          controller.enqueue(body);
          controller.close();
        },
      }),
    );
    const reader = (await sftp.get("/tmp/foo.txt")).getReader();
    const parts: Array<Uint8Array> = [];
    while (true) {
      const next = await reader.read();
      if (next.done) {
        break;
      }
      parts.push(next.value);
    }
    await sftp.close();
    await ssh.close();
    const got = Buffer.concat(parts.map((part) => Buffer.from(part)));
    assert.equal(got.toString(), "node.js");
  } finally {
    close();
  }
});

const CTR: Proposals = {
  ...CLIENT_DEFAULTS,
  cipherC2S: ["aes128-ctr"],
  cipherS2C: ["aes128-ctr"],
};

void test("an auth banner does not fail the login", async () => {
  const { port, close } = await withSsh2Server(
    (conn) => {
      conn.on("session", (accept) => {
        accept().on("exec", (acceptExec) => {
          const stream = acceptExec();
          stream.write("after-banner");
          stream.exit(0);
          stream.end();
        });
      });
    },
    { banner: "welcome\n" },
  );
  try {
    const result = await ourExec(port, { password: PASSWORD }, "true");
    assert.equal(new TextDecoder().decode(result.stdout), "after-banner");
    assert.equal(result.code, 0);
  } finally {
    close();
  }
});

void test("aes128-ctr against an ssh2 server", async () => {
  const { port, close } = await withSsh2Server((conn) => {
    conn.on("session", (accept) => {
      accept().on("exec", (acceptExec) => {
        const stream = acceptExec();
        stream.write("ctr");
        stream.exit(0);
        stream.end();
      });
    });
  });
  try {
    const result = await ourExec(port, { password: PASSWORD, proposals: CTR }, "true");
    assert.equal(new TextDecoder().decode(result.stdout), "ctr");
  } finally {
    close();
  }
});

void test("ssh2 client aes128-ctr against this peer", async () => {
  const host = await parseOpenSshPrivate(privateHostKey);
  const { client, server } = createSocketPair();
  const served = serveOnce(server, {
    username: USER,
    password: PASSWORD,
    host,
    exec: () => ({ stdout: "ctr-peer\n", code: 0 }),
  });
  const ssh2 = new Ssh2Client();
  const done = new Promise<string>((resolve, reject) => {
    ssh2.on("error", reject);
    ssh2.on("ready", () => {
      ssh2.exec("true", (err, stream) => {
        if (err) {
          return reject(err);
        }
        void readStream(stream).then((result) => {
          ssh2.end();
          resolve(result.stdout);
        }, reject);
      });
    });
  });
  ssh2.connect({
    sock: ssh2Sock(client),
    username: USER,
    password: PASSWORD,
    hostVerifier: () => true,
    algorithms: {
      cipher: ["aes128-ctr"],
      hmac: ["hmac-sha2-256-etm@openssh.com"],
    },
  });
  assert.equal(await done, "ctr-peer\n");
  assert.equal((await served).ok, true);
});

void test("rekey against an ssh2 server keeps the rest of stdout", async () => {
  const body = "z".repeat(8000);
  const { port, close } = await withSsh2Server((conn) => {
    conn.on("session", (accept) => {
      accept().on("exec", (acceptExec) => {
        const stream = acceptExec();
        stream.write(Buffer.from(body));
        stream.exit(0);
        stream.end();
      });
    });
  });
  try {
    const result = await ourExec(port, { password: PASSWORD, rekeyAfter: 1500 }, "cat");
    assert.equal(new TextDecoder().decode(result.stdout), body);
    assert.equal(result.code, 0);
  } finally {
    close();
  }
});

void test("an ssh2 server rekey does not drop the command output", async () => {
  const head = "H".repeat(40);
  const tail = "T".repeat(40);
  const { port, close } = await withSsh2Server((conn) => {
    conn.on("session", (accept) => {
      accept().on("exec", (acceptExec) => {
        const stream = acceptExec();
        stream.write(head);
        conn.rekey(() => {
          stream.write(tail);
          stream.exit(0);
          stream.end();
        });
      });
    });
  });
  try {
    const result = await ourExec(port, { password: PASSWORD }, "cat");
    assert.equal(new TextDecoder().decode(result.stdout), head + tail);
    assert.equal(result.code, 0);
  } finally {
    close();
  }
});

void test("ssh2 client can put a 32 KiB sftp write", async () => {
  const host = await parseOpenSshPrivate(privateHostKey);
  const files: Record<string, Uint8Array> = {};
  const { client, server } = createSocketPair();
  const served = serveOnce(server, { username: USER, password: PASSWORD, host, files });
  const ssh2 = new Ssh2Client();
  const body = Buffer.alloc(40 * 1024, 7);
  const done = new Promise<Buffer>((resolve, reject) => {
    ssh2.on("error", reject);
    ssh2.on("ready", () => {
      ssh2.sftp((err, sftp) => {
        if (err) {
          return reject(err);
        }
        sftp.open("/big", "w", (openErr, handle) => {
          if (openErr) {
            return reject(openErr);
          }
          sftp.write(handle, body, 0, body.length, 0, (writeErr) => {
            if (writeErr) {
              return reject(writeErr);
            }
            sftp.close(handle, (closeErr) => {
              if (closeErr) {
                return reject(closeErr);
              }
              sftp.open("/big", "r", (reopenErr, readHandle) => {
                if (reopenErr) {
                  return reject(reopenErr);
                }
                const out = Buffer.alloc(body.length);
                sftp.read(readHandle, out, 0, out.length, 0, (readErr, n) => {
                  if (readErr) {
                    return reject(readErr);
                  }
                  sftp.close(readHandle, () => {
                    ssh2.end();
                    resolve(out.subarray(0, n));
                  });
                });
              });
            });
          });
        });
      });
    });
  });
  ssh2.connect({
    sock: ssh2Sock(client),
    username: USER,
    password: PASSWORD,
    hostVerifier: () => true,
  });
  const got = await done;
  assert.equal(got.length, body.length);
  assert.equal(got[0], 7);
  assert.equal(got.at(-1), 7);
  assert.equal((await served).ok, true);
});

void test("multiplexed exec and sftp channels run concurrently on one Client against ssh2", async () => {
  const { STATUS_CODE } = ssh2utils.sftp;
  const files = new Map<string, Buffer>([["/hello.txt", Buffer.from("concurrent-sftp")]]);
  const { port, close } = await withSsh2Server((conn) => {
    conn.on("session", (accept) => {
      const sess = accept();
      sess.on("exec", (acceptExec, _reject, info) => {
        const stream = acceptExec();
        setTimeout(() => {
          stream.write(`reply:${info.command}`);
          stream.exit(0);
          stream.end();
        }, 15);
      });
      sess.on("sftp", (acceptSftp) => {
        const sftp = acceptSftp();
        sftp.on("end", () => sftp.end());
        sftp.on("OPEN", (id: number) => {
          sftp.handle(id, Buffer.from([0, 0, 0, 1]));
        });
        sftp.on("READ", (id: number, _handle: Buffer, offset: number, len: number) => {
          const data = files.get("/hello.txt")!;
          const at = Number(offset);
          if (at >= data.length) {
            sftp.status(id, STATUS_CODE.EOF);
            return;
          }
          sftp.data(id, data.subarray(at, Math.min(data.length, at + len)));
        });
        sftp.on("CLOSE", (id: number) => {
          sftp.status(id, STATUS_CODE.OK);
        });
      });
    });
  });
  const socket = await nodeSocket(port);
  try {
    const ssh = await Client.connect(socket, {
      username: USER,
      password: PASSWORD,
      hostKey: () => true,
    });
    const [a, b, sftpData] = await Promise.all([
      ssh.exec("one"),
      ssh.exec("two"),
      (async () => {
        const sftp = await ssh.sftp();
        const reader = (await sftp.get("/hello.txt")).getReader();
        const chunks: Array<Uint8Array> = [];
        while (true) {
          const { done, value } = await reader.read();
          if (done) {
            break;
          }
          chunks.push(value);
        }
        await sftp.close();
        return Buffer.concat(chunks.map((c) => Buffer.from(c))).toString();
      })(),
    ]);
    assert.equal(new TextDecoder().decode(a.stdout), "reply:one");
    assert.equal(new TextDecoder().decode(b.stdout), "reply:two");
    assert.equal(sftpData, "concurrent-sftp");
    await ssh.close();
  } finally {
    close();
  }
});

void test("an RSA host key with aes-ctr and each hmac-sha2 against an ssh2 server", async () => {
  const rsa = ssh2utils.generateKeyPairSync("rsa", { bits: 2048 });
  const parsed = ssh2utils.parseKey(rsa.public);
  assert.ok(!(parsed instanceof Error));
  const expected = await fingerprint(new Uint8Array(parsed.getPublicSSH()));
  const { STATUS_CODE } = ssh2utils.sftp;
  for (const hmac of [
    "hmac-sha2-256",
    "hmac-sha2-512",
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com",
  ] as const) {
    const { port, close } = await withSsh2Server(
      (conn) => {
        conn.on("session", (accept) => {
          accept().on("sftp", (acceptSftp) => {
            const sftp = acceptSftp();
            let listed = false;
            sftp.on("OPENDIR", (id: number) => sftp.handle(id, Buffer.from("d")));
            sftp.on("READDIR", (id: number) => {
              if (listed) {
                sftp.status(id, STATUS_CODE.EOF);
                return;
              }
              listed = true;
              const attrs = { mode: 0o10_0644, size: 2 ** 33, uid: 0, gid: 0, atime: 1, mtime: 2 };
              const dir = { mode: 0o04_0755, size: 0, uid: 0, gid: 0, atime: 1, mtime: 2 };
              sftp.name(id, [
                { filename: "CA.zip", longname: "-rw-r--r-- CA.zip", attrs },
                { filename: "old", longname: "drwxr-xr-x old", attrs: dir },
              ]);
            });
            sftp.on("CLOSE", (id: number) => sftp.status(id, STATUS_CODE.OK));
          });
        });
      },
      {
        hostKey: rsa.private,
        algorithms: {
          serverHostKey: ["rsa-sha2-512", "rsa-sha2-256"],
          cipher: ["aes128-ctr", "aes256-ctr"],
          hmac: [hmac],
        },
      },
    );
    const seen: Array<{ algo: string; fingerprint: string }> = [];
    const socket = await nodeSocket(port);
    try {
      const ssh = await Client.connect(socket, {
        username: USER,
        password: PASSWORD,
        hostKey: (info) => {
          seen.push({ algo: info.algo, fingerprint: info.fingerprint });
          return info.fingerprint === expected;
        },
      });
      const sftp = await ssh.sftp();
      const entries = await sftp.list(".");
      await sftp.close();
      await ssh.close();
      assert.deepEqual(
        entries.map((entry) => [entry.filename, entry.attrs.size, entry.attrs.permissions]),
        [
          ["CA.zip", 2 ** 33, 0o10_0644],
          ["old", 0, 0o04_0755],
        ],
        hmac,
      );
      assert.deepEqual(seen, [{ algo: "rsa-sha2-512", fingerprint: expected }], hmac);
    } finally {
      close();
    }
  }
});

void test("a pinned RSA host key that does not match is refused before login", async () => {
  const rsa = ssh2utils.generateKeyPairSync("rsa", { bits: 2048 });
  let authenticated = false;
  const { port, close } = await withSsh2Server(
    () => {
      authenticated = true;
    },
    { hostKey: rsa.private, algorithms: { serverHostKey: ["rsa-sha2-256"] } },
  );
  const socket = await nodeSocket(port);
  try {
    await assert.rejects(
      Client.connect(socket, {
        username: USER,
        password: PASSWORD,
        hostKey: (info) => info.algo === "rsa-sha2-256" && info.fingerprint === "SHA256:nope",
      }),
      /host key rejected/,
    );
  } finally {
    close();
  }
  assert.equal(authenticated, false);
});
