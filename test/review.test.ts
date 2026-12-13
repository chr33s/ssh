// Regression tests for code-review findings.
import assert from "node:assert/strict";
import { createHmac, generateKeyPairSync } from "node:crypto";
import { test } from "node:test";
import { AGENT_SIGN_FLAGS, MemoryAgent } from "../src/agent.ts";
import { recvAuthPacket, runAuthentication } from "../src/auth.ts";
import { equalBytes, Reader, utf8, utf8Decode, Writer } from "../src/bytes.ts";
import { channelData, channelOpenSession, channelRequestExec } from "../src/channels.ts";
import { Client } from "../src/client.ts";
import type { ConnectOptions } from "../src/client.ts";
import { Conn } from "../src/conn.ts";
import { generateEd25519, generateRsa, parsePrivateKey } from "../src/keys.ts";
import type { Identity } from "../src/keys.ts";
import { createSocketPair } from "../src/memory.ts";
import { buildKexInit, MSG, serviceRequest } from "../src/messages.ts";
import { availableProposals, CLIENT_DEFAULTS } from "../src/negotiate.ts";
import type { Proposals } from "../src/negotiate.ts";
import { clientInitialKex, clientRekey } from "../src/rekey.ts";
import { SshServer } from "../src/server.ts";
import type { ServerChannel, ServerConnection, SshServerOptions } from "../src/server.ts";
import { serveSftp } from "../src/sftp-serve.ts";
import { SshError } from "../src/errors.ts";
import { globalRequest } from "../src/messages.ts";
import { FX, FXP, frameBody, SftpClient, writeAttrs } from "../src/sftp.ts";
import type { SftpAttrs, SftpWire } from "../src/sftp.ts";
import type { SftpServerHandler } from "../src/sftp-serve.ts";

const sleep = (ms: number) =>
  new Promise<void>((resolve) => {
    setTimeout(resolve, ms);
  });

async function serve(
  opts: Omit<SshServerOptions, "hostKeys">,
  connect: Omit<ConnectOptions, "hostKey" | "username"> & { username?: string },
  body: (ssh: Client) => Promise<void>,
): Promise<void> {
  const server = new SshServer({ hostKeys: [await generateEd25519()], ...opts });
  const { client, server: srvSock } = createSocketPair();
  const served = server.handle(srvSock);
  const ssh = await Client.connect(client, { username: "ada", hostKey: () => true, ...connect });
  try {
    await body(ssh);
  } finally {
    await ssh.close();
    await served;
  }
}

type Gate = { promise: Promise<void>; resolve: (v: void) => void };

function gate(): Gate {
  let resolve!: (v: void) => void;
  const promise = new Promise<void>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

/** A client identity whose signatures are garbage but whose public blob is the real one. */
function forged(real: Identity, other: Identity): Identity {
  return { ...other, publicBlob: real.publicBlob, publicRaw: real.publicRaw };
}

type RawSession = { conn: Conn; remoteId: number; served: Promise<void> };

/**
 * A hand-driven client: kex, password auth and one session channel, for sending packets the
 * real Client never would. `beforeAuth` runs after SERVICE_ACCEPT.
 */
async function rawSession(
  server: SshServer,
  beforeAuth?: (ctx: {
    conn: Conn;
    hash: Uint8Array;
    proposals: Proposals;
    ident: string;
    serverIdent: string;
  }) => Promise<void>,
): Promise<RawSession> {
  const { client, server: srvSock } = createSocketPair();
  const served = server.handle(srvSock);
  const conn = new Conn(client, "client");
  const ident = "SSH-2.0-raw-test";
  await conn.writeIdent(ident);
  const proposals = await availableProposals(CLIENT_DEFAULTS);
  const clientKex = buildKexInit(crypto.getRandomValues(new Uint8Array(16)), proposals);
  await conn.send(clientKex);
  const serverIdent = await conn.readIdent();
  const { hash } = await clientInitialKex({
    conn,
    proposals,
    clientIdent: ident,
    serverIdent,
    clientKex,
    hostKey: () => true,
  });
  const extensions = new Map<string, string>();
  await conn.send(serviceRequest());
  assert.equal((await recvAuthPacket(conn, extensions))[0], MSG.SERVICE_ACCEPT);
  await beforeAuth?.({ conn, hash, proposals, ident, serverIdent });
  await runAuthentication(conn, { username: "ada", password: "x" }, hash, extensions);
  await conn.send(channelOpenSession(0));
  while (true) {
    const pkt = await conn.recv();
    if (pkt[0] === MSG.CHANNEL_OPEN_CONFIRMATION) {
      const r = new Reader(pkt);
      r.u8();
      r.u32();
      return { conn, remoteId: r.u32(), served };
    }
  }
}

void test("server verifies publickey signatures even when onAuth only compares blobs", async () => {
  const real = await generateEd25519();
  const attacker = await generateEd25519();
  const server = new SshServer({
    hostKeys: [await generateEd25519()],
    // The tempting mistake: authorize by blob without calling ctx.verify().
    onAuth: (ctx) => ({ ok: ctx.method === "publickey" && equalBytes(ctx.blob, real.publicBlob) }),
    onSession: (s) => {
      s.onExec = async (_c, ch) => ch.exit(0);
    },
  });
  const { client, server: srvSock } = createSocketPair();
  const served = server.handle(srvSock);
  await assert.rejects(
    Client.connect(client, {
      username: "ada",
      identity: forged(real, attacker),
      hostKey: () => true,
    }),
    /authentication failed/,
  );
  await served;
});

void test("multi-factor progress is per connection", async () => {
  const key = await generateEd25519();
  const opts: Omit<SshServerOptions, "hostKeys"> = {
    onAuth: async (ctx) => {
      if (ctx.method === "publickey") {
        return (await ctx.verify(key.publicBlob))
          ? ctx.hasSignature
            ? { ok: false, partialSuccess: true, methodsLeft: ["password"] }
            : { ok: true }
          : { ok: false, methodsLeft: ["publickey"] };
      }
      if (ctx.method === "password") {
        return { ok: ctx.partialMethods.includes("publickey") && ctx.password === "otp" };
      }
      return { ok: false, methodsLeft: ["publickey"] };
    },
    onSession: (s) => {
      s.onExec = async (_c, ch) => {
        await ch.writeStdout("in");
        await ch.exit(0);
      };
    },
  };
  // Both factors: allowed.
  await serve(opts, { identity: key, password: "otp" }, async (ssh) => {
    assert.equal(utf8Decode((await ssh.exec("x")).stdout), "in");
  });
  // A second connection cannot skip the first factor because another connection passed it.
  const server = new SshServer({ hostKeys: [await generateEd25519()], ...opts });
  const pair = createSocketPair();
  const served = server.handle(pair.server);
  await assert.rejects(
    Client.connect(pair.client, { username: "ada", password: "otp", hostKey: () => true }),
    /authentication failed/,
  );
  await served;
});

void test("client default auth order completes `AuthenticationMethods password,publickey`", async () => {
  const key = await generateEd25519();
  await serve(
    {
      onAuth: async (ctx) => {
        if (ctx.method === "password" && ctx.password === "pw") {
          return { ok: false, partialSuccess: true, methodsLeft: ["publickey"] };
        }
        if (ctx.method === "publickey" && ctx.partialMethods.includes("password")) {
          return { ok: await ctx.verify(key.publicBlob) };
        }
        return { ok: false, methodsLeft: ["password"] };
      },
      onSession: (s) => {
        s.onExec = async (_c, ch) => {
          await ch.writeStdout("mfa");
          await ch.exit(0);
        };
      },
    },
    // publickey is tried first (rejected), then password (partial), then publickey again.
    { identity: key, password: "pw" },
    async (ssh) => {
      assert.equal(utf8Decode((await ssh.exec("x")).stdout), "mfa");
    },
  );
});

void test("server stdin is flow-controlled by the handler's reads", async () => {
  let received = 0;
  const { promise: startReading, resolve: readNow } = gate();
  await serve(
    {
      onAuth: () => ({ ok: true }),
      trace: (e) => {
        if (e.dir === "in" && e.msg === 94) {
          received += e.bytes;
        }
      },
      onSession: (s) => {
        s.onExec = async (_c, ch) => {
          await startReading;
          let total = 0;
          for await (const chunk of ch.stdin) {
            total += chunk.length;
          }
          await ch.writeStdout(String(total));
          await ch.exit(0);
        };
      },
    },
    { password: "x" },
    async (ssh) => {
      const stream = await ssh.execStream("sink");
      const w = stream.stdin.getWriter();
      const payload = new Uint8Array(2 * 1024 * 1024);
      const writing = w.write(payload).then(() => w.close());
      await sleep(150);
      // Nobody read yet: at most one window (256 KiB) plus framing may have crossed.
      assert.ok(received <= 300 * 1024, `server buffered ${received} unread bytes`);
      readNow();
      await writing;
      const out = await new Response(stream.stdout).text();
      assert.equal(out, String(payload.length));
    },
  );
});

void test("a throwing handler ends its channel instead of hanging the client", async () => {
  await serve(
    {
      onAuth: () => ({ ok: true }),
      onSession: (s) => {
        s.onExec = async () => {
          throw new Error("backend down");
        };
        s.onResize = () => {
          throw new Error("hook bug");
        };
        s.onShell = async (ch) => {
          for await (const _ of ch.stdin) {
            /* drain */
          }
          await ch.exit(0);
        };
      },
    },
    { password: "x" },
    async (ssh) => {
      const res = await ssh.exec("boom", { timeoutMs: 2000 });
      assert.equal(res.code, 255);
      // The connection survived both failures.
      const sh = await ssh.shell();
      await sh.resize(100, 30).catch(() => undefined);
      await sh.stdin.close();
      assert.equal(await sh.code, 0);
      assert.equal((await ssh.exec("again", { timeoutMs: 2000 })).code, 255);
    },
  );
});

void test("login timeout drops a client that never authenticates", async () => {
  const server = new SshServer({
    hostKeys: [await generateEd25519()],
    loginTimeoutMs: 50,
    onAuth: () => ({ ok: false }),
  });
  const { server: srvSock } = createSocketPair();
  const started = Date.now();
  await server.handle(srvSock); // the client side never sends a byte
  assert.ok(Date.now() - started < 1000);
});

void test("agent and x11 channels are refused unless a session asked for forwarding", async () => {
  const userKey = await generateEd25519();
  let conn: ServerConnection | undefined;
  await serve(
    {
      onAuth: () => ({ ok: true }),
      onSession: (s, c) => {
        conn = c;
        s.onExec = async (_c, ch) => ch.exit(0);
      },
    },
    { password: "x", agent: new MemoryAgent([{ identity: userKey }]), onX11: () => undefined },
    async (ssh) => {
      await ssh.exec("no-forwarding");
      assert.ok(conn);
      await assert.rejects(() => conn?.openAgent() ?? Promise.resolve(), /open failed/);
      await assert.rejects(
        () => conn?.openX11("1.2.3.4", 6000) ?? Promise.resolve(),
        /open failed/,
      );
    },
  );
});

void test("forwardIn callbacks that throw do not close the connection", async () => {
  let conn: ServerConnection | undefined;
  await serve(
    {
      onAuth: () => ({ ok: true }),
      onGlobalRequest: (_n, _d, c) => {
        conn = c;
        return true;
      },
      onSession: (s) => {
        s.onExec = async (_c, ch) => {
          await ch.writeStdout("alive");
          await ch.exit(0);
        };
      },
    },
    { password: "x" },
    async (ssh) => {
      await ssh.forwardIn("127.0.0.1", 7000, () => {
        throw new Error("handler bug");
      });
      assert.ok(conn);
      const ch = await conn.openForwardedTcp("127.0.0.1", 7000, "10.0.0.1", 1234);
      await ch.writeStdout(utf8("x")).catch(() => undefined);
      assert.equal(utf8Decode((await ssh.exec("x")).stdout), "alive");
    },
  );
});

void test("an aborted rekey() is withdrawn; a later rekey() still works", async () => {
  const kexes: Array<string> = [];
  await serve(
    {
      onAuth: () => ({ ok: true }),
      onSession: (s) => {
        s.onExec = async (_c, ch) => ch.exit(0);
      },
    },
    { password: "x", onHandshake: (n) => kexes.push(n.kex) },
    async (ssh) => {
      await assert.rejects(() => ssh.rekey({ signal: AbortSignal.abort() }));
      await ssh.rekey();
      assert.equal(kexes.length, 2);
    },
  );
});

void test("MemoryAgent refuses RSA signatures it cannot produce as requested", async () => {
  const rsa = await generateRsa(2048);
  const agent = new MemoryAgent([{ identity: rsa }]);
  const data = utf8("challenge");
  await assert.rejects(() => agent.sign(rsa.publicBlob, data, 0), /ssh-rsa \(SHA-1\)/);
  const sig = await agent.sign(rsa.publicBlob, data, AGENT_SIGN_FLAGS.RSA_SHA2_512);
  assert.ok(utf8Decode(sig.subarray(4, 16)).startsWith("rsa-sha2-512"));
  const noSha256 = new MemoryAgent([{ identity: { ...rsa, privateKeySha256: undefined } }]);
  await assert.rejects(
    () => noSha256.sign(rsa.publicBlob, data, AGENT_SIGN_FLAGS.RSA_SHA2_256),
    /rsa-sha2-256/,
  );
});

void test("login timeout drops a client that stalls after its identification line", async () => {
  const server = new SshServer({
    hostKeys: [await generateEd25519()],
    loginTimeoutMs: 100,
    onAuth: () => ({ ok: false }),
  });
  const { client, server: srvSock } = createSocketPair();
  const started = Date.now();
  const served = server.handle(srvSock);
  const writer = client.writable.getWriter();
  await writer.write(utf8("SSH-2.0-stall\r\n")); // then never send KEXINIT
  void client.readable.pipeTo(new WritableStream()).catch(() => undefined);
  await served;
  assert.ok(Date.now() - started < 1000, `took ${Date.now() - started} ms`);
});

void test("server sends KEXINIT without waiting for the client's", async () => {
  const server = new SshServer({
    hostKeys: [await generateEd25519()],
    onAuth: () => ({ ok: false }),
  });
  const { client, server: srvSock } = createSocketPair();
  const served = server.handle(srvSock);
  const writer = client.writable.getWriter();
  await writer.write(utf8("SSH-2.0-wait\r\n"));
  const reader = client.readable.getReader();
  let seen = new Uint8Array(0);
  // Ident line, then a cleartext packet whose message type is KEXINIT (20).
  while (true) {
    const { value, done } = await reader.read();
    assert.ok(!done && value);
    const next = new Uint8Array(seen.length + value.length);
    next.set(seen);
    next.set(value, seen.length);
    seen = next;
    const nl = seen.indexOf(0x0a);
    if (nl >= 0 && seen.length >= nl + 1 + 6) {
      assert.equal(seen[nl + 1 + 5], 20);
      break;
    }
  }
  await writer.abort();
  await served;
});

void test("a session channel runs only one exec/shell/subsystem", async () => {
  const started: Array<string> = [];
  const server = new SshServer({
    hostKeys: [await generateEd25519()],
    onAuth: () => ({ ok: true }),
    onSession: (s) => {
      s.onExec = async (cmd, ch) => {
        started.push(cmd);
        await sleep(20);
        await ch.exit(0);
      };
    },
  });
  // A raw client that sends two `exec` requests on one session channel.
  const { conn, remoteId, served } = await rawSession(server);
  await conn.send(channelRequestExec(remoteId, "first"));
  await conn.send(channelRequestExec(remoteId, "second"));
  const replies: Array<number> = [];
  while (true) {
    const pkt = await conn.recv();
    if (pkt[0] === MSG.CHANNEL_SUCCESS || pkt[0] === MSG.CHANNEL_FAILURE) {
      replies.push(pkt[0]);
    }
    if (pkt[0] === MSG.CHANNEL_CLOSE) {
      break;
    }
  }
  await conn.close();
  await served;
  assert.deepEqual(started, ["first"]);
  assert.deepEqual(replies, [MSG.CHANNEL_SUCCESS, MSG.CHANNEL_FAILURE]);
});

void test("an async session handler that returns without exit() ends its channel", async () => {
  await serve(
    {
      onAuth: () => ({ ok: true }),
      onSession: (s) => {
        s.onExec = async (_cmd, ch) => {
          await ch.writeStdout("hi");
        };
      },
    },
    { password: "x" },
    async (ssh) => {
      const res = await ssh.exec("x", { timeoutMs: 2000 });
      assert.equal(utf8Decode(res.stdout), "hi");
      assert.equal(res.code, 0);
    },
  );
});

void test("a failing agent signer falls back to the next auth method", async () => {
  const key = await generateEd25519();
  const agent = {
    getIdentities: () => [{ blob: key.publicBlob, comment: "kms" }],
    sign: () => Promise.reject(new Error("KMS unavailable")),
  };
  await serve(
    {
      onAuth: async (ctx) => {
        if (ctx.method === "publickey") {
          return { ok: false };
        }
        return { ok: ctx.method === "password" && ctx.password === "pw" };
      },
      onSession: (s) => {
        s.onExec = async (_c, ch) => ch.exit(0);
      },
    },
    { agent, password: "pw" },
    async (ssh) => {
      assert.equal((await ssh.exec("ok", { timeoutMs: 2000 })).code, 0);
    },
  );
});

void test("the client answers a repeated PASSWD_CHANGEREQ", async () => {
  const prompts: Array<string> = [];
  await serve(
    {
      onAuth: (ctx) => {
        if (ctx.method !== "password") {
          return { ok: false };
        }
        if (ctx.newPassword === undefined) {
          return { ok: false, changePassword: { prompt: "expired" } };
        }
        if (ctx.newPassword.length < 8) {
          return { ok: false, changePassword: { prompt: "too short" } };
        }
        return { ok: true };
      },
      onSession: (s) => {
        s.onExec = async (_c, ch) => ch.exit(0);
      },
    },
    {
      password: "old",
      onChangePassword: (prompt) => {
        prompts.push(prompt);
        return prompts.length === 1 ? "short" : "long-enough";
      },
    },
    async (ssh) => {
      assert.equal((await ssh.exec("ok", { timeoutMs: 2000 })).code, 0);
      assert.deepEqual(prompts, ["expired", "too short"]);
    },
  );
});

void test("rekeyAfterMs rekeys a quiet session", async () => {
  const handshakes: Array<string> = [];
  await serve(
    { onAuth: () => ({ ok: true }) },
    { password: "x", rekeyAfterMs: 20, onHandshake: (n) => handshakes.push(n.kex) },
    async () => {
      await sleep(150);
      assert.ok(handshakes.length >= 2, `expected a rekey, saw ${handshakes.length} handshakes`);
    },
  );
});

void test("a too-small PKCS#8 RSA key reports its size, not 'unsupported'", async () => {
  const pair = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 1024,
      publicExponent: Uint8Array.of(1, 0, 1),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  );
  const der = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
  const b64 = Buffer.from(der).toString("base64").replaceAll(/.{64}/g, "$&\n");
  const pem = `-----BEGIN PRIVATE KEY-----\n${b64}\n-----END PRIVATE KEY-----\n`;
  await assert.rejects(parsePrivateKey(pem), /rsa key size not accepted: 1024 bits/);
});

void test("PuTTY ed25519 keys whose stored seed lost its high zero byte still parse", async () => {
  // Find a seed ending in 0x00 (PuTTY stores it little-endian with high zeros dropped).
  const seed = crypto.getRandomValues(new Uint8Array(32));
  seed[31] = 0;
  const pkcs8 = new Uint8Array([
    0x30,
    0x2e,
    0x02,
    0x01,
    0x00,
    0x30,
    0x05,
    0x06,
    0x03,
    0x2b,
    0x65,
    0x70,
    0x04,
    0x22,
    0x04,
    0x20,
    ...seed,
  ]);
  const key = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
  const jwk = await crypto.subtle.exportKey("jwk", key);
  assert.ok(jwk.x);
  const pubBlob = new Writer(64).str("ssh-ed25519").str(Buffer.from(jwk.x, "base64url")).bytes();
  const privBody = new Writer(40).str(seed.subarray(0, 31)).bytes();
  const ppkMac = createHmac("sha256", new Uint8Array(0))
    .update(
      new Writer(256).str("ssh-ed25519").str("none").str("test").str(pubBlob).str(privBody).bytes(),
    )
    .digest("hex");
  const ppk = [
    "PuTTY-User-Key-File-3: ssh-ed25519",
    "Encryption: none",
    "Comment: test",
    "Public-Lines: 1",
    Buffer.from(pubBlob).toString("base64"),
    "Private-Lines: 1",
    Buffer.from(privBody).toString("base64"),
    `Private-MAC: ${ppkMac}`,
  ].join("\n");
  const id = await parsePrivateKey(ppk);
  assert.deepEqual(id.publicBlob, pubBlob);
});

void test("forward callbacks may return non-Promise values; onGlobalRequest may await the connection", async () => {
  let srv: ServerConnection | undefined;
  await serve(
    {
      onAuth: () => ({ ok: true }),
      onGlobalRequest: async (name, _data, conn) => {
        // Used to deadlock: rekey() needs the receive loop that awaited this handler.
        await conn.rekey();
        srv = conn;
        return name === "tcpip-forward";
      },
    },
    { password: "x" },
    async (ssh) => {
      const streams: Array<{ readable: ReadableStream<Uint8Array> }> = [];
      // `push` returns a number; that must not be mistaken for a failure.
      await ssh.forwardIn("127.0.0.1", 8080, (_info, stream) => streams.push(stream));
      assert.ok(srv);
      const ch = await srv.openForwardedTcp("127.0.0.1", 8080, "203.0.113.9", 5555);
      await ch.writeStdout("hello");
      await ch.eof();
      while (streams.length === 0) {
        await sleep(1);
      }
      const reader = streams[0].readable.getReader();
      const { value } = await reader.read();
      assert.ok(value);
      assert.equal(utf8Decode(value), "hello");
      await ch.close();
    },
  );
});

void test("SEC1 PEM with a leading EC PARAMETERS block parses", async () => {
  const { privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const sec1 = privateKey.export({ type: "sec1", format: "pem" }).toString();
  const pem = `-----BEGIN EC PARAMETERS-----\nBggqhkjOPQMBBw==\n-----END EC PARAMETERS-----\n${sec1}`;
  const id = await parsePrivateKey(pem);
  assert.equal(id.type, "ecdsa-sha2-nistp256");
});

void test("an agent key that refuses after PK_OK does not stop the agent's other keys", async () => {
  const k1 = await generateEd25519();
  const k2 = await generateEd25519();
  const inner = new MemoryAgent([
    { identity: k1, comment: "confirm" },
    { identity: k2, comment: "plain" },
  ]);
  const agent = {
    getIdentities: () => inner.getIdentities(),
    sign: (blob: Uint8Array, data: Uint8Array, flags?: number) =>
      equalBytes(blob, k1.publicBlob)
        ? Promise.reject(new Error("user declined"))
        : inner.sign(blob, data, flags),
  };
  await serve(
    {
      onAuth: async (ctx) => ({
        ok:
          ctx.method === "publickey" &&
          ((await ctx.verify(k1.publicBlob)) || (await ctx.verify(k2.publicBlob))),
      }),
      onSession: (s) => {
        s.onExec = async (_c, ch) => ch.exit(0);
      },
    },
    { agent },
    async (ssh) => {
      assert.equal((await ssh.exec("ok", { timeoutMs: 2000 })).code, 0);
    },
  );
});

void test("authMethods controls the methods advertised on failure", async () => {
  await serve(
    {
      authMethods: ["keyboard-interactive"],
      onAuth: async (ctx) => {
        if (ctx.method !== "keyboard-interactive") {
          return { ok: false };
        }
        const [code] = await ctx.prompt([{ prompt: "Code: ", echo: true }]);
        return { ok: code === "123456" };
      },
      onSession: (s) => {
        s.onExec = async (_c, ch) => ch.exit(0);
      },
    },
    { authNone: true, onKeyboardInteractive: () => ["123456"] },
    async (ssh) => {
      assert.equal((await ssh.exec("ok", { timeoutMs: 2000 })).code, 0);
    },
  );
});

void test("an async onSession finishes before the channel is confirmed", async () => {
  await serve(
    {
      onAuth: () => ({ ok: true }),
      onSession: async (s) => {
        await sleep(20);
        s.onExec = async (cmd, ch) => {
          await ch.writeStdout(cmd);
          await ch.exit(0);
        };
      },
    },
    { password: "x" },
    async (ssh) => {
      assert.equal(utf8Decode((await ssh.exec("late", { timeoutMs: 2000 })).stdout), "late");
    },
  );
});

void test("CHANNEL_OPEN_FAILURE for an open session is a protocol error", async () => {
  const server = new SshServer({
    hostKeys: [await generateEd25519()],
    onAuth: () => ({ ok: true }),
    onSession: (s) => {
      s.onShell = async (ch) => {
        for await (const _ of ch.stdin) {
          /* wait */
        }
      };
    },
  });
  const { conn, remoteId, served } = await rawSession(server);
  await conn.send(
    new Writer(32).u8(MSG.CHANNEL_OPEN_FAILURE).u32(remoteId).u32(2).str("").str("").bytes(),
  );
  // The server drops the connection instead of forgetting a live channel.
  await served;
  await conn.close();
});

void test("client extended data still returns window credit", async () => {
  const server = new SshServer({
    hostKeys: [await generateEd25519()],
    onAuth: () => ({ ok: true }),
    onSession: (s) => {
      s.onShell = async (ch) => {
        for await (const _ of ch.stdin) {
          /* drain */
        }
        await ch.exit(0);
      };
    },
  });
  const { conn, remoteId, served } = await rawSession(server);
  await conn.send(
    new Writer(32).u8(MSG.CHANNEL_REQUEST).u32(remoteId).str("shell").bool(false).bytes(),
  );
  const chunk = new Uint8Array(32_000);
  for (let i = 0; i < 5; i++) {
    await conn.send(
      new Writer(32_016).u8(MSG.CHANNEL_EXTENDED_DATA).u32(remoteId).u32(1).str(chunk).bytes(),
    );
  }
  let adjusted = 0;
  while (adjusted === 0) {
    const pkt = await conn.recv();
    if (pkt[0] === MSG.CHANNEL_WINDOW_ADJUST) {
      const r = new Reader(pkt);
      r.u8();
      r.u32();
      adjusted = r.u32();
    }
  }
  assert.ok(adjusted >= 128 * 1024, `adjusted ${adjusted}`);
  await conn.close();
  await served;
});

void test("the server runs a client rekey during authentication", async () => {
  const server = new SshServer({
    hostKeys: [await generateEd25519()],
    onAuth: () => ({ ok: true }),
    onSession: () => undefined,
  });
  const { conn, served } = await rawSession(
    server,
    async ({ conn: c, hash, proposals, ident, serverIdent }) => {
      await c.withSendLock(() =>
        clientRekey({
          conn: c,
          proposals,
          clientIdent: ident,
          serverIdent,
          sessionId: hash,
          strictKex: true,
          hostKey: () => true,
        }),
      );
    },
  );
  await conn.close();
  await served;
});

void test("x11 and agent grants end with the session that requested them", async () => {
  let srv: ServerConnection | undefined;
  await serve(
    {
      onAuth: () => ({ ok: true }),
      onSession: (s, conn) => {
        srv = conn;
        s.onX11Request = () => true;
        s.onExec = async (_c, ch) => ch.exit(0);
      },
    },
    { password: "x", onX11: () => undefined },
    async (ssh) => {
      assert.equal((await ssh.exec("xterm", { x11: true, timeoutMs: 2000 })).code, 0);
      assert.ok(srv);
      await assert.rejects(srv.openX11("10.0.0.5", 6010), /open failed/);
    },
  );
});

const fxp = (body: Uint8Array) => new Writer(4 + body.length).str(body).bytes();

void test("a malformed SFTP request gets BAD_MESSAGE and the session continues", async () => {
  const init = fxp(new Writer(5).u8(FXP.INIT).u32(3).bytes());
  // READ with a handle and an offset of 2^60, beyond what the server accepts.
  const badRead = fxp(
    new Writer(32)
      .u8(FXP.READ)
      .u32(7)
      .str(utf8("h"))
      .u64BigInt(1n << 60n)
      .u32(16)
      .bytes(),
  );
  const realpath = fxp(new Writer(16).u8(FXP.REALPATH).u32(8).str(utf8(".")).bytes());
  const replies: Array<Uint8Array> = [];
  const channel: ServerChannel = {
    stdin: new ReadableStream({
      start(c) {
        c.enqueue(init);
        c.enqueue(badRead);
        c.enqueue(realpath);
        c.close();
      },
    }),
    writeStdout: async (d) => {
      replies.push(typeof d === "string" ? utf8(d) : d);
    },
    writeStderr: async () => undefined,
    exit: async () => undefined,
    exitSignal: async () => undefined,
    eof: async () => undefined,
    close: async () => undefined,
  };
  await serveSftp(channel, { realpath: () => "/" });
  assert.equal(replies.length, 3);
  const status = new Reader(replies[1]);
  status.u32();
  assert.equal(status.u8(), FXP.STATUS);
  assert.equal(status.u32(), 7);
  assert.equal(status.u32(), FX.BAD_MESSAGE);
  assert.equal(replies[2][4], FXP.NAME);
});

// ---- 0.4.0 review ----

/** SFTP over a real client/server pair, with `handler` behind `serveSftp`. */
async function withSftp(
  handler: SftpServerHandler,
  body: (sftp: SftpClient) => Promise<void>,
): Promise<void> {
  await serve(
    {
      onAuth: () => ({ ok: true }),
      onSession: (session) => {
        session.onSubsystem = (name, ch) => (name === "sftp" ? serveSftp(ch, handler) : ch.exit(1));
      },
    },
    { password: "x" },
    async (ssh) => {
      const sftp = await ssh.sftp();
      try {
        await body(sftp);
      } finally {
        await sftp.close();
      }
    },
  );
}

void test("a lone time or owner attribute is not silently dropped", async () => {
  // Wire level: one time stands in for both; one id is refused.
  const r = new Reader(writeAttrs(new Writer(32), { mtime: 1700 }).bytes());
  assert.equal(r.u32(), 8);
  assert.deepEqual([r.u32(), r.u32()], [1700, 1700]);
  assert.throws(() => writeAttrs(new Writer(32), { uid: 1000 }), /both uid and gid/);

  // setstat fills the missing half from the file's current attributes.
  const current: SftpAttrs = { size: 1, uid: 10, gid: 20, atime: 111, mtime: 222 };
  const sets: Array<SftpAttrs> = [];
  await withSftp(
    { stat: () => current, setstat: (_path, attrs) => void sets.push(attrs) },
    async (sftp) => {
      await sftp.setstat("/f", { mtime: 999 });
      await sftp.setstat("/f", { uid: 1000 });
      // A server stat with only mtime (the README's R2 shape) still reaches the client.
      assert.equal((await sftp.stat("/f")).mtime, 222);
    },
  );
  assert.deepEqual(sets, [
    { atime: 111, mtime: 999 },
    { uid: 1000, gid: 20 },
  ]);
});

void test("write() splits a buffer larger than one SFTP packet", async () => {
  const stored = new Uint8Array(300 * 1024);
  const sizes: Array<number> = [];
  const data = crypto.getRandomValues(new Uint8Array(65_536));
  const big = new Uint8Array(300 * 1024);
  for (let off = 0; off < big.length; off += data.length) {
    big.set(data.subarray(0, Math.min(data.length, big.length - off)), off);
  }
  await withSftp(
    {
      open: () => utf8("h"),
      close: () => undefined,
      write: (_h, offset, chunk) => {
        sizes.push(chunk.length);
        stored.set(chunk, offset);
      },
    },
    async (sftp) => {
      const handle = await sftp.open("/big", "w");
      await sftp.write(handle, big, 0);
      await sftp.closeHandle(handle);
    },
  );
  assert.ok(equalBytes(stored, big));
  assert.ok(sizes.length > 1 && Math.max(...sizes) <= 32 * 1024);
});

void test("serveSftp answers an empty read with EOF", async () => {
  const file = utf8("hello");
  await withSftp(
    {
      open: () => utf8("h"),
      close: () => undefined,
      // Never returns null: past the end it returns an empty slice.
      read: (_h, offset, length) => file.subarray(offset, offset + length),
    },
    async (sftp) => {
      assert.equal(utf8Decode(await sftp.readFile("/f")), "hello");
    },
  );
});

void test("put() reports a failed close; get() still runs onDone when close fails", async () => {
  let done = 0;
  await withSftp(
    {
      open: () => utf8("h"),
      write: () => undefined,
      read: () => null,
      close: () => {
        throw new SshError("commit failed", FX.FAILURE);
      },
    },
    async (sftp) => {
      await assert.rejects(() => sftp.writeFile("/f", "data"), /commit failed/);
      const stream = await sftp.get("/f", {
        onDone: async () => {
          done += 1;
        },
      });
      await assert.rejects(() => stream.getReader().read(), /commit failed/);
    },
  );
  assert.equal(done, 1);
});

/** Serve one SYMLINK(/target, /link) request and return what the handler saw. */
async function symlinkSeen(
  clientIdent: string | undefined,
  order?: "openssh" | "standard",
): Promise<[string, string]> {
  const seen: Array<[string, string]> = [];
  const channel: ServerChannel = {
    stdin: new ReadableStream({
      start(c) {
        c.enqueue(
          frameBody(new Writer(64).u8(FXP.SYMLINK).u32(9).str("/target").str("/link").bytes()),
        );
        c.close();
      },
    }),
    writeStdout: async () => undefined,
    writeStderr: async () => undefined,
    exit: async () => undefined,
    exitSignal: async () => undefined,
    eof: async () => undefined,
    close: async () => undefined,
    clientIdent,
  };
  await serveSftp(
    channel,
    { symlink: (link, target) => void seen.push([link, target]) },
    { symlinkOrder: order },
  );
  return seen[0];
}

void test("serveSftp picks the symlink order from the channel's client ident or symlinkOrder", async () => {
  // No third argument needed: the channel knows who the client is.
  assert.deepEqual(await symlinkSeen("SSH-2.0-OpenSSH_10.5"), ["/link", "/target"]);
  assert.deepEqual(await symlinkSeen("SSH-2.0-paramiko_3.4.0"), ["/link", "/target"]);
  assert.deepEqual(await symlinkSeen("SSH-2.0-other"), ["/target", "/link"]);
  assert.deepEqual(await symlinkSeen("SSH-2.0-other", "openssh"), ["/link", "/target"]);
  assert.deepEqual(await symlinkSeen("SSH-2.0-OpenSSH_10.5", "standard"), ["/target", "/link"]);
});

void test("an SFTP request cut off mid-packet breaks the session instead of corrupting it", async () => {
  const unhandled: Array<unknown> = [];
  const onUnhandled = (reason: unknown) => void unhandled.push(reason);
  process.on("unhandledRejection", onUnhandled);
  try {
    const version = frameBody(new Writer(5).u8(FXP.VERSION).u32(3).bytes());
    let served = false;
    const wire: SftpWire = {
      remoteId: 0,
      // Room for INIT (9 bytes) and then only the first 10 bytes of the next request.
      remoteWindow: 19,
      remotePacket: 32_768,
      send: async () => undefined,
      recv: (signal) => {
        if (!served) {
          served = true;
          return Promise.resolve(new Writer(32).u8(MSG.CHANNEL_DATA).u32(0).str(version).bytes());
        }
        // Stalled server: no window adjust ever arrives.
        return new Promise((_resolve, reject) => {
          signal?.addEventListener("abort", () => reject(new SshError("ssh: aborted")));
        });
      },
    };
    const sftp = await SftpClient.start(wire, () => undefined);
    await assert.rejects(() => sftp.stat("/some/long/path", { timeoutMs: 30 }));
    await assert.rejects(() => sftp.unlink("/some/long/path"), /broken by an interrupted request/);
    await sleep(10);
    assert.deepEqual(unhandled, []);
  } finally {
    process.off("unhandledRejection", onUnhandled);
  }
});

void test("a server rekey survives many small packets already in flight", async () => {
  let srv: ServerConnection | undefined;
  const server = new SshServer({
    hostKeys: [await generateEd25519()],
    onAuth: () => ({ ok: true }),
    onSession: (_session, conn) => {
      srv = conn;
    },
  });
  let kex:
    | { hash: Uint8Array; proposals: Proposals; ident: string; serverIdent: string }
    | undefined;
  const { conn, remoteId, served } = await rawSession(server, async (ctx) => {
    kex = ctx;
  });
  assert.ok(srv && kex);
  const rekeyed = srv.rekey();
  await sleep(20);
  for (let i = 0; i < 400; i++) {
    await conn.send(channelData(remoteId, utf8("0123456789")));
  }
  const { hash, proposals, ident, serverIdent } = kex;
  await conn.withSendLock(() =>
    clientRekey({
      conn,
      proposals,
      clientIdent: ident,
      serverIdent,
      sessionId: hash,
      strictKex: true,
      hostKey: () => true,
    }),
  );
  await rekeyed;
  await conn.close();
  await served;
});

void test("env requests are capped per channel", async () => {
  const server = new SshServer({
    hostKeys: [await generateEd25519()],
    onAuth: () => ({ ok: true }),
    onSession: () => undefined,
    maxEnvVars: 2,
    maxEnvBytes: 64,
  });
  const { conn, remoteId, served } = await rawSession(server);
  const env = async (name: string, value: string): Promise<number> => {
    await conn.send(
      new Writer(64 + value.length)
        .u8(MSG.CHANNEL_REQUEST)
        .u32(remoteId)
        .str("env")
        .bool(true)
        .str(name)
        .str(value)
        .bytes(),
    );
    while (true) {
      const pkt = await conn.recv();
      if (pkt[0] === MSG.CHANNEL_SUCCESS || pkt[0] === MSG.CHANNEL_FAILURE) {
        return pkt[0];
      }
    }
  };
  assert.equal(await env("A", "1"), MSG.CHANNEL_SUCCESS);
  assert.equal(await env("B", "x".repeat(100)), MSG.CHANNEL_FAILURE);
  assert.equal(await env("B", "2"), MSG.CHANNEL_SUCCESS);
  assert.equal(await env("C", "3"), MSG.CHANNEL_FAILURE);
  assert.equal(await env("A", "replaced"), MSG.CHANNEL_SUCCESS);
  await conn.close();
  await served;
});

void test("hostkeys-prove refuses a repeated key blob", async () => {
  const hostKey = await generateEd25519();
  const server = new SshServer({
    hostKeys: [hostKey],
    onAuth: () => ({ ok: true }),
    onSession: () => undefined,
  });
  const { conn, served } = await rawSession(server);
  const prove = async (count: number): Promise<number> => {
    const body = new Writer(128);
    for (let i = 0; i < count; i++) {
      body.str(hostKey.publicBlob);
    }
    await conn.send(globalRequest("hostkeys-prove-00@openssh.com", true, body.bytes()));
    while (true) {
      const pkt = await conn.recv();
      if (pkt[0] === MSG.REQUEST_SUCCESS || pkt[0] === MSG.REQUEST_FAILURE) {
        return pkt[0];
      }
    }
  };
  assert.equal(await prove(1), MSG.REQUEST_SUCCESS);
  assert.equal(await prove(2), MSG.REQUEST_FAILURE);
  assert.equal(await prove(1), MSG.REQUEST_SUCCESS);
  await conn.close();
  await served;
});

void test("a PuTTY key with a wrong Private-MAC is rejected", async () => {
  const key = await generateEd25519();
  const seed = new Uint8Array(32).fill(7);
  const privBody = new Writer(40).str(seed).bytes();
  const body = (mac: string) =>
    [
      "PuTTY-User-Key-File-3: ssh-ed25519",
      "Encryption: none",
      "Comment: test",
      "Public-Lines: 1",
      Buffer.from(key.publicBlob).toString("base64"),
      "Private-Lines: 1",
      Buffer.from(privBody).toString("base64"),
      `Private-MAC: ${mac}`,
    ].join("\n");
  await assert.rejects(() => parsePrivateKey(body("00")), /integrity check/);
  // A correct MAC over a public key that does not belong to the seed is still refused.
  const mac = createHmac("sha256", new Uint8Array(0))
    .update(
      new Writer(256)
        .str("ssh-ed25519")
        .str("none")
        .str("test")
        .str(key.publicBlob)
        .str(privBody)
        .bytes(),
    )
    .digest("hex");
  await assert.rejects(() => parsePrivateKey(body(mac)), /does not match its private key/);
});

void test("a forwardIn that times out cancels the listener the server grants late", async () => {
  const names: Array<string> = [];
  const cancelled = gate();
  await serve(
    {
      onAuth: () => ({ ok: true }),
      onGlobalRequest: async (name) => {
        names.push(name);
        if (name === "tcpip-forward") {
          await sleep(60);
        } else if (name === "cancel-tcpip-forward") {
          cancelled.resolve();
        }
        return true;
      },
    },
    { password: "x" },
    async (ssh) => {
      await assert.rejects(() =>
        ssh.forwardIn("0.0.0.0", 8080, () => undefined, { timeoutMs: 10 }),
      );
      await cancelled.promise;
    },
  );
  assert.deepEqual(names, ["tcpip-forward", "cancel-tcpip-forward"]);
});

void test("onError reports a throwing onAuth", async () => {
  const seen: Array<[string, string]> = [];
  await assert.rejects(() =>
    serve(
      {
        onAuth: () => {
          throw new TypeError("binding is undefined");
        },
        onError: (error, info) => void seen.push([info.phase, String(error)]),
      },
      { password: "x" },
      async () => undefined,
    ),
  );
  assert.ok(seen.some(([phase, msg]) => phase === "auth" && msg.includes("binding is undefined")));
});
