import assert from "node:assert/strict";
import { test } from "node:test";
import { AGENT, MemoryAgent } from "../src/agent.ts";
import { equalBytes, Reader, utf8, utf8Decode, Writer } from "../src/bytes.ts";
import { Client } from "../src/client.ts";
import type { DirectTcpStream } from "../src/client.ts";
import { clientKexStart, MLKEM768_X25519, mlKemAvailable, serverKexRespond } from "../src/kex.ts";
import { generateEcdsa, generateEd25519 } from "../src/keys.ts";
import type { Identity } from "../src/keys.ts";
import { createSocketPair } from "../src/memory.ts";
import { PEER_DEFAULTS } from "../src/negotiate.ts";
import { SshServer } from "../src/server.ts";
import type {
  ServerChannel,
  ServerConnection,
  ServerX11Request,
  SshServerOptions,
} from "../src/server.ts";

async function readAll(stream: ReadableStream<Uint8Array>): Promise<Uint8Array> {
  const chunks: Array<Uint8Array> = [];
  let total = 0;
  for await (const c of stream) {
    chunks.push(c);
    total += c.length;
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return out;
}

const readText = async (s: ReadableStream<Uint8Array>) => utf8Decode(await readAll(s));

async function echoUpper(stream: DirectTcpStream): Promise<void> {
  const text = await readText(stream.readable);
  const w = stream.writable.getWriter();
  await w.write(utf8(text.toUpperCase()));
  await w.close();
}

async function roundTrip(ch: ServerChannel, message: string): Promise<string> {
  await ch.writeStdout(message);
  await ch.eof();
  const reply = await readText(ch.stdin);
  await ch.close();
  return reply;
}

type Deferred<T> = { promise: Promise<T>; resolve: (v: T) => void };

function deferred<T>(): Deferred<T> {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>((r) => {
    resolve = r;
  });
  return { promise, resolve };
}

async function withServer(
  opts: Omit<SshServerOptions, "hostKeys"> & { hostKeys?: ReadonlyArray<Identity> },
  connect: Omit<Parameters<typeof Client.connect>[1], "hostKey" | "username"> & {
    username?: string;
    hostKey?: Parameters<typeof Client.connect>[1]["hostKey"];
  },
  body: (ssh: Client) => Promise<void>,
): Promise<void> {
  const hostKeys = opts.hostKeys ?? [await generateEd25519()];
  const server = new SshServer({ ...opts, hostKeys });
  const { client, server: srvSock } = createSocketPair();
  const served = server.handle(srvSock);
  const ssh = await Client.connect(client, {
    username: "ada",
    hostKey: () => true,
    ...connect,
  });
  try {
    await body(ssh);
  } finally {
    await ssh.close();
    await served;
  }
}

const sleep = (ms: number) =>
  new Promise<void>((resolve) => {
    setTimeout(resolve, ms);
  });

const execIn: SshServerOptions["onSession"] = (s) => {
  s.onExec = async (_c, ch) => {
    await ch.writeStdout("in");
    await ch.exit(0);
  };
};

const passwordAuth = { onAuth: () => ({ ok: true as const }) };

void test("forwardIn / unforwardIn with server openForwardedTcp and port-0 allocation", async () => {
  const bound = new Map<string, ServerConnection>();
  const cancelled: Array<string> = [];
  await withServer(
    {
      ...passwordAuth,
      onGlobalRequest: (name, data, conn) => {
        const r = new Reader(data);
        const addr = r.text();
        const port = r.u32();
        if (name === "tcpip-forward") {
          const real = port === 0 ? 40_123 : port;
          bound.set(`${addr}:${real}`, conn);
          return { ok: true, data: port === 0 ? new Writer(4).u32(real).bytes() : undefined };
        }
        if (name === "cancel-tcpip-forward") {
          cancelled.push(`${addr}:${port}`);
          return bound.delete(`${addr}:${port}`);
        }
        return false;
      },
    },
    { password: "x" },
    async (ssh) => {
      const seen: Array<string> = [];
      const handle = await ssh.forwardIn("127.0.0.1", 0, (info, stream) => {
        seen.push(`${info.boundAddr}:${info.boundPort}<-${info.originAddr}:${info.originPort}`);
        void echoUpper(stream);
      });
      assert.equal(handle.port, 40_123);
      const conn = bound.get("127.0.0.1:40123");
      assert.ok(conn);
      const ch = await conn.openForwardedTcp("127.0.0.1", 40_123, "203.0.113.9", 5555);
      assert.equal(await roundTrip(ch, "hello"), "HELLO");
      assert.deepEqual(seen, ["127.0.0.1:40123<-203.0.113.9:5555"]);

      await ssh.unforwardIn("127.0.0.1", 40_123);
      assert.deepEqual(cancelled, ["127.0.0.1:40123"]);
      await assert.rejects(() => ssh.unforwardIn("127.0.0.1", 40_123), /no tcpip-forward/);
      await assert.rejects(
        () => conn.openForwardedTcp("127.0.0.1", 40_123, "203.0.113.9", 5556),
        /channel open failed/,
      );
      // Server refusing cancel surfaces as an error.
      await ssh.forwardIn("127.0.0.1", 9000, () => undefined);
      bound.delete("127.0.0.1:9000");
      await assert.rejects(() => ssh.unforwardIn("127.0.0.1", 9000), /rejected/);
    },
  );
});

void test("forwardInStreamLocal / unforwardInStreamLocal with server openForwardedStreamLocal", async () => {
  const conn = deferred<ServerConnection>();
  const requests: Array<string> = [];
  await withServer(
    {
      ...passwordAuth,
      onGlobalRequest: (name, data, c) => {
        requests.push(`${name}:${new Reader(data).text()}`);
        conn.resolve(c);
        return true;
      },
    },
    { password: "x" },
    async (ssh) => {
      const handle = await ssh.forwardInStreamLocal("/tmp/app.sock", (info, stream) => {
        assert.equal(info.socketPath, "/tmp/app.sock");
        void echoUpper(stream);
      });
      const c = await conn.promise;
      const ch = await c.openForwardedStreamLocal("/tmp/app.sock");
      assert.equal(await roundTrip(ch, "unix"), "UNIX");
      await handle.close();
      await assert.rejects(() => c.openForwardedStreamLocal("/tmp/app.sock"), /open failed/);
      assert.deepEqual(requests, [
        "streamlocal-forward@openssh.com:/tmp/app.sock",
        "cancel-streamlocal-forward@openssh.com:/tmp/app.sock",
      ]);
    },
  );
});

void test("agentForward: server opens auth-agent channel and lists forwarded identities", async () => {
  const userKey = await generateEd25519();
  let accepted = false;
  await withServer(
    {
      ...passwordAuth,
      onSession: (session, conn) => {
        session.onAgentForward = () => {
          accepted = true;
          return true;
        };
        session.onExec = async (_cmd, ch) => {
          const agentCh = await conn.openAgent();
          await agentCh.writeStdout(new Writer(8).u32(1).u8(AGENT.REQUEST_IDENTITIES).bytes());
          const reader = agentCh.stdin.getReader();
          const { value } = await reader.read();
          reader.releaseLock();
          await agentCh.close();
          assert.ok(value);
          const r = new Reader(value.subarray(4));
          assert.equal(r.u8(), AGENT.IDENTITIES_ANSWER);
          const n = r.u32();
          const blob = r.str();
          await ch.writeStdout(`${n}:${equalBytes(blob, userKey.publicBlob)}:${r.text()}`);
          await ch.exit(0);
        };
      },
    },
    { password: "x", agent: new MemoryAgent([{ identity: userKey, comment: "fwd" }]) },
    async (ssh) => {
      const res = await ssh.exec("ssh-add -l", { agentForward: true });
      assert.equal(accepted, true);
      assert.equal(utf8Decode(res.stdout), "1:true:fwd");
    },
  );

  // Server without onAgentForward refuses the request.
  await withServer(
    {
      ...passwordAuth,
      onSession: (s) => {
        s.onExec = async (_c, ch) => ch.exit(0);
      },
    },
    { password: "x", agent: new MemoryAgent([]) },
    async (ssh) => {
      await assert.rejects(() => ssh.exec("x", { agentForward: true }));
    },
  );
});

const pad = (n: number) => (n + 3) & ~3;

/** X11 connection setup (little-endian) carrying `name`/`data` authorization. */
function x11Setup(name: string, data: Uint8Array): Uint8Array {
  const nameBytes = utf8(name);
  const out = new Uint8Array(12 + pad(nameBytes.length) + pad(data.length));
  const view = new DataView(out.buffer);
  out[0] = 0x6c;
  view.setUint16(2, 11, true);
  view.setUint16(6, nameBytes.length, true);
  view.setUint16(8, data.length, true);
  out.set(nameBytes, 12);
  out.set(data, 12 + pad(nameBytes.length));
  return out;
}

const hexBytes = (hex: string) =>
  Uint8Array.from(hex.match(/../g) ?? [], (h) => Number.parseInt(h, 16));

async function x11RoundTrip(xch: ServerChannel, setup: Uint8Array, message: string) {
  await xch.writeStdout(setup);
  await xch.writeStdout(message);
  await xch.eof();
  const reply = await readText(xch.stdin);
  await xch.close();
  return reply;
}

void test("x11: x11-req is surfaced to the server and openX11 reaches onX11", async () => {
  const reqs: Array<ServerX11Request> = [];
  const x11Seen: Array<string> = [];
  const setups: Array<Uint8Array> = [];
  const fake = "00112233445566778899aabbccddeeff";
  const real = "ffeeddccbbaa99887766554433221100";
  await withServer(
    {
      ...passwordAuth,
      onSession: (session, conn) => {
        session.onX11Request = (req) => {
          reqs.push(req);
          return true;
        };
        session.onExec = async (_cmd, ch) => {
          const xch = await conn.openX11("10.0.0.5", 6010);
          const setup = x11Setup("MIT-MAGIC-COOKIE-1", hexBytes(fake));
          await ch.writeStdout(await x11RoundTrip(xch, setup, "xproto"));
          await ch.exit(0);
        };
      },
    },
    {
      password: "x",
      onX11: (info, stream) => {
        x11Seen.push(`${info.originAddr}:${info.originPort}`);
        void (async () => {
          const all = await readAll(stream.readable);
          const setupLen = 12 + 20 + 16;
          setups.push(all.subarray(0, setupLen));
          const w = stream.writable.getWriter();
          await w.write(utf8(utf8Decode(all.subarray(setupLen)).toUpperCase()));
          await w.close();
        })();
      },
    },
    async (ssh) => {
      const res = await ssh.exec("xterm", {
        x11: { single: true, cookie: fake, realCookie: hexBytes(real), screen: 2 },
      });
      assert.equal(utf8Decode(res.stdout), "XPROTO");
      assert.deepEqual(reqs, [
        { single: true, protocol: "MIT-MAGIC-COOKIE-1", cookie: fake, screen: 2 },
      ]);
      assert.deepEqual(x11Seen, ["10.0.0.5:6010"]);
      // The local X server sees the real cookie, never the forwarded one.
      assert.deepEqual(setups, [x11Setup("MIT-MAGIC-COOKIE-1", hexBytes(real))]);
    },
  );
});

void test("x11: an inbound X11 channel with the wrong cookie never reaches onX11", async () => {
  let reached = false;
  await withServer(
    {
      ...passwordAuth,
      onSession: (session, conn) => {
        session.onX11Request = () => true;
        session.onExec = async (_cmd, ch) => {
          const xch = await conn.openX11("10.0.0.5", 6010);
          const setup = x11Setup("MIT-MAGIC-COOKIE-1", new Uint8Array(16));
          const reply = await x11RoundTrip(xch, setup, "xproto").catch(() => "");
          await ch.writeStdout(`reply=${reply}`);
          await ch.exit(0);
        };
      },
    },
    {
      password: "x",
      onX11: (_info, stream) => {
        reached = true;
        void echoUpper(stream);
      },
    },
    async (ssh) => {
      const res = await ssh.exec("xterm", { x11: true });
      assert.equal(utf8Decode(res.stdout), "reply=");
      assert.equal(reached, false);
    },
  );
});

void test("hostkeys-00 announces every host key and hostkeys-prove-00 signs them", async () => {
  const ed = await generateEd25519();
  const ec = await generateEcdsa("P-384");
  const announced = deferred<Array<Uint8Array>>();
  await withServer(
    { ...passwordAuth, hostKeys: [ed, ec] },
    { password: "x", onHostKeys: (keys) => announced.resolve(keys) },
    async (ssh) => {
      const keys = await announced.promise;
      assert.equal(keys.length, 2);
      assert.ok(equalBytes(keys[0], ed.publicBlob));
      assert.ok(equalBytes(keys[1], ec.publicBlob));

      assert.equal(await ssh.proveHostKeys(keys), true);
      assert.equal(await ssh.proveHostKeys([ec.publicBlob]), true);
      const unknown = await generateEd25519();
      assert.equal(await ssh.proveHostKeys([ed.publicBlob, unknown.publicBlob]), false);
    },
  );

  // announceHostKeys: false suppresses the announcement.
  let called = false;
  await withServer(
    { ...passwordAuth, announceHostKeys: false },
    { password: "x", onHostKeys: () => (called = true) },
    async (ssh) => {
      await ssh.noMoreSessions();
      assert.equal(called, false);
    },
  );
});

void test("password change (PASSWD_CHANGEREQ) round-trips through server and client", async () => {
  const contexts: Array<string> = [];
  await withServer(
    {
      onAuth: (ctx) => {
        if (ctx.method !== "password") {
          return { ok: false, methodsLeft: ["password"] };
        }
        contexts.push(`${ctx.password}->${ctx.newPassword ?? ""}`);
        if (ctx.newPassword === undefined) {
          return { ok: false, changePassword: { prompt: "Password expired" } };
        }
        return { ok: ctx.password === "old" && ctx.newPassword === "new" };
      },
      onSession: (s) => {
        s.onExec = async (_c, ch) => {
          await ch.writeStdout("changed");
          await ch.exit(0);
        };
      },
    },
    {
      password: "old",
      onChangePassword: (prompt, lang) => {
        assert.equal(prompt, "Password expired");
        assert.equal(lang, "en");
        return "new";
      },
    },
    async (ssh) => {
      assert.equal(utf8Decode((await ssh.exec("x")).stdout), "changed");
      assert.deepEqual(contexts, ["old->", "old->new"]);
    },
  );
});

void test("publickey: multiple identities, PK_OK precheck, and custom authHandler", async () => {
  const wrong = await generateEd25519();
  const right = await generateEcdsa("P-256");
  const probes: Array<string> = [];
  const authorize = async (ctx: Parameters<SshServerOptions["onAuth"]>[0]) => {
    if (ctx.method !== "publickey") {
      return { ok: false as const, methodsLeft: ["publickey"] };
    }
    probes.push(`${ctx.algo}:${ctx.hasSignature}`);
    return { ok: await ctx.verify(right.publicBlob) };
  };

  await withServer(
    { onAuth: authorize, onSession: execIn },
    { identities: [wrong, right], publicKeyPrecheck: true },
    async (ssh) => {
      assert.equal(utf8Decode((await ssh.exec("x")).stdout), "in");
    },
  );
  // Wrong key is only probed (never signed); right key is probed then signed.
  assert.deepEqual(probes, [
    "ssh-ed25519:false",
    "ecdsa-sha2-nistp256:false",
    "ecdsa-sha2-nistp256:true",
  ]);

  const steps: Array<string> = [];
  await withServer(
    {
      onAuth: async (ctx) => {
        if (ctx.method === "password") {
          return ctx.password === "pw"
            ? { ok: false, methodsLeft: ["publickey"], partialSuccess: true }
            : { ok: false, methodsLeft: ["password"] };
        }
        return authorize(ctx);
      },
      onSession: execIn,
    },
    {
      authHandler: (ctx) => {
        steps.push(`${ctx.methodsLeft?.join(",") ?? "null"}:${ctx.partialSuccess}`);
        if (ctx.methodsLeft === null) {
          return { type: "password", password: "pw" };
        }
        if (ctx.partialSuccess && ctx.methodsLeft.includes("publickey")) {
          return { type: "publickey", identity: right };
        }
        return null;
      },
    },
    async (ssh) => {
      assert.equal(utf8Decode((await ssh.exec("x")).stdout), "in");
    },
  );
  assert.deepEqual(steps, ["null:false", "publickey:true"]);
});

void test("directTcp forwards originHost/originPort to the server", async () => {
  await withServer(
    {
      ...passwordAuth,
      onDirectTcp: async (info, ch) => {
        await ch.writeStdout(
          `${info.host}:${info.port} from ${info.originHost}:${info.originPort}`,
        );
        await ch.close();
      },
    },
    { password: "x" },
    async (ssh) => {
      const s = await ssh.directTcp("db.internal", 5432, {
        originHost: "198.51.100.7",
        originPort: 61_000,
      });
      await s.writable.close();
      assert.equal(await readText(s.readable), "db.internal:5432 from 198.51.100.7:61000");
    },
  );
});

void test("rekeyAfterMs triggers a time-based rekey", async () => {
  const handshakes: Array<string> = [];
  await withServer(
    {
      ...passwordAuth,
      onSession: (s) => {
        s.onExec = async (cmd, ch) => {
          await ch.writeStdout(cmd);
          await ch.exit(0);
        };
      },
    },
    { password: "x", rekeyAfterMs: 20, onHandshake: (n) => handshakes.push(n.kex) },
    async (ssh) => {
      assert.equal(handshakes.length, 1);
      await sleep(40);
      assert.equal(utf8Decode((await ssh.exec("a")).stdout), "a");
      await sleep(40);
      assert.equal(utf8Decode((await ssh.exec("b")).stdout), "b");
      assert.ok(handshakes.length >= 2, `expected a rekey, saw ${handshakes.length} handshakes`);
    },
  );
});

void test("manual rekey never interleaves channel traffic between KEXINIT and NEWKEYS", async () => {
  const inbound: Array<number> = [];
  await withServer(
    {
      ...passwordAuth,
      trace: (e) => {
        if (e.dir === "in") {
          inbound.push(e.msg);
        }
      },
      onSession: (s) => {
        s.onShell = async (ch) => {
          for await (const chunk of ch.stdin) {
            await ch.writeStdout(chunk);
          }
          await ch.exit(0);
        };
      },
    },
    { password: "x" },
    async (ssh) => {
      for (let round = 0; round < 5; round++) {
        const sh = await ssh.shell({ pty: false });
        const w = sh.stdin.getWriter();
        const writes = (async () => {
          for (let i = 0; i < 20; i++) {
            await w.write(utf8(`r${round}-${i};`));
          }
          await w.close();
        })();
        await Promise.all([ssh.rekey(), writes]);
        assert.match(await readText(sh.stdout), new RegExp(`^(r${round}-\\d+;){20}$`));
      }
    },
  );
  // Within each client KEXINIT (20) … NEWKEYS (21) window, only transport/kex messages arrive.
  let inKex = false;
  let kexCount = 0;
  for (const msg of inbound) {
    if (msg === 20) {
      inKex = true;
      kexCount += 1;
    } else if (msg === 21) {
      inKex = false;
    } else if (inKex) {
      assert.ok(msg >= 30 && msg <= 49, `message ${msg} sent during key exchange`);
    }
  }
  assert.equal(kexCount, 6);
});

void test("server keepalive keeps idle sessions alive and drops unresponsive peers", async () => {
  // 1. Responsive client: keepalives are answered and the idle session survives.
  const inbound: Array<number> = [];
  await withServer(
    {
      ...passwordAuth,
      keepaliveIntervalMs: 20,
      keepaliveCountMax: 2,
      trace: (e) => {
        if (e.dir === "in") {
          inbound.push(e.msg);
        }
      },
      onSession: execIn,
    },
    { password: "x" },
    async (ssh) => {
      await sleep(200);
      assert.equal(utf8Decode((await ssh.exec("x")).stdout), "in");
    },
  );
  const replies = inbound.filter((m) => m === 81 || m === 82).length;
  assert.ok(replies >= 3, `expected keepalive replies, saw ${replies}`);

  // 2. Peer goes silent (writes blackholed): server disconnects after countMax misses.
  const hostKey = await generateEd25519();
  const server = new SshServer({
    hostKeys: [hostKey],
    ...passwordAuth,
    keepaliveIntervalMs: 20,
    keepaliveCountMax: 2,
  });
  const { client, server: srvSock } = createSocketPair();
  let blackhole = false;
  const inner = client.writable.getWriter();
  const gated = {
    ...client,
    writable: new WritableStream<Uint8Array>({
      write: (chunk) => (blackhole ? undefined : inner.write(chunk)),
      close: () => inner.close(),
    }),
  };
  const served = server.handle(srvSock);
  const ssh = await Client.connect(gated, { username: "ada", password: "x", hostKey: () => true });
  const started = Date.now();
  blackhole = true;
  await served;
  const elapsed = Date.now() - started;
  assert.ok(elapsed >= 40 && elapsed < 1000, `server gave up after ${elapsed} ms`);
  await ssh.closed;
});

void test("mlkem768x25519-sha256 hybrid kex: negotiated by default when Web Crypto has ML-KEM", async () => {
  assert.equal(await mlKemAvailable(), true, "Node ≥ 24.7 ships ML-KEM-768 in Web Crypto");
  const kexes: Array<string> = [];
  await withServer(
    { ...passwordAuth, onSession: execIn },
    { password: "x", onHandshake: (n) => kexes.push(n.kex) },
    async (ssh) => {
      assert.equal(utf8Decode((await ssh.exec("x")).stdout), "in");
      await ssh.rekey();
      assert.equal(utf8Decode((await ssh.exec("y")).stdout), "in");
    },
  );
  assert.deepEqual(kexes, [MLKEM768_X25519, MLKEM768_X25519]);

  // A peer that does not offer it falls back to curve25519.
  const fallback: Array<string> = [];
  await withServer(
    {
      ...passwordAuth,
      onSession: execIn,
      proposals: { ...PEER_DEFAULTS, kex: PEER_DEFAULTS.kex.filter((k) => k !== MLKEM768_X25519) },
    },
    { password: "x", onHandshake: (n) => fallback.push(n.kex) },
    async (ssh) => {
      assert.equal(utf8Decode((await ssh.exec("x")).stdout), "in");
    },
  );
  assert.deepEqual(fallback, ["curve25519-sha256"]);

  // Wire sizes: C_INIT = ML-KEM-768 public key ‖ X25519; S_REPLY = ciphertext ‖ X25519.
  const client = await clientKexStart(MLKEM768_X25519);
  assert.equal(client.publicRaw.length, 1184 + 32);
  const server = await serverKexRespond(MLKEM768_X25519, client.publicRaw);
  assert.equal(server.publicRaw.length, 1088 + 32);
  const k = await client.finish(server.publicRaw);
  assert.deepEqual(k, server.sharedK);
  assert.equal(k.length, 4 + 32, "K is an SSH string of SHA-256(K_PQ ‖ K_CL), not an mpint");
  await assert.rejects(() => client.finish(server.publicRaw.subarray(1)), /reply length/);
});

void test("server-initiated rekey: conn.rekey(), rekeyAfterMs, and rekeyAfter bytes", async () => {
  // 1. On demand, while the client is streaming: no channel traffic inside the server's KEX window.
  const outbound: Array<number> = [];
  const handshakes: Array<string> = [];
  let serverConn: ServerConnection | undefined;
  await withServer(
    {
      ...passwordAuth,
      trace: (e) => {
        if (e.dir === "out") {
          outbound.push(e.msg);
        }
      },
      onSession: (s, conn) => {
        serverConn = conn;
        s.onShell = async (ch) => {
          for await (const chunk of ch.stdin) {
            await ch.writeStdout(chunk);
          }
          await ch.exit(0);
        };
      },
    },
    { password: "x", onHandshake: (n) => handshakes.push(n.kex) },
    async (ssh) => {
      const sh = await ssh.shell({ pty: false });
      const w = sh.stdin.getWriter();
      const reading = readText(sh.stdout);
      const writes = (async () => {
        for (let i = 0; i < 50; i++) {
          await w.write(utf8(`${i};`));
        }
      })();
      assert.ok(serverConn);
      await Promise.all([serverConn.rekey(), serverConn.rekey(), writes]);
      await w.close();
      assert.equal(await reading, Array.from({ length: 50 }, (_, i) => `${i};`).join(""));
    },
  );
  assert.equal(handshakes.length, 2, "one initial + one coalesced server rekey");
  let inKex = false;
  for (const msg of outbound.slice(outbound.indexOf(21) + 1)) {
    if (msg === 20) {
      inKex = true;
    } else if (msg === 21) {
      inKex = false;
    } else if (inKex) {
      assert.ok(msg >= 30 && msg <= 49, `server sent message ${msg} during its key exchange`);
    }
  }

  // 2. Time-based.
  const timed: Array<string> = [];
  await withServer(
    { ...passwordAuth, onSession: execIn, rekeyAfterMs: 30 },
    { password: "x", onHandshake: (n) => timed.push(n.kex) },
    async (ssh) => {
      await sleep(150);
      assert.equal(utf8Decode((await ssh.exec("x")).stdout), "in");
    },
  );
  assert.ok(timed.length >= 3, `expected repeated time-based rekeys, saw ${timed.length}`);

  // 3. Byte-based: a 256 KiB download crosses a 64 KiB limit several times.
  const counted: Array<string> = [];
  await withServer(
    {
      ...passwordAuth,
      rekeyAfter: 64 * 1024,
      onSession: (s) => {
        s.onExec = async (_c, ch) => {
          await ch.writeStdout(new Uint8Array(256 * 1024).fill(0x61));
          await ch.exit(0);
        };
      },
    },
    { password: "x", onHandshake: (n) => counted.push(n.kex) },
    async (ssh) => {
      assert.equal((await ssh.exec("big")).stdout.length, 256 * 1024);
    },
  );
  assert.ok(counted.length >= 3, `expected byte-based rekeys, saw ${counted.length}`);
});
