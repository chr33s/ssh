import assert from "node:assert/strict";
import { createHash, createHmac, generateKeyPairSync } from "node:crypto";
import { Duplex } from "node:stream";
import { test } from "node:test";
import ssh2 from "ssh2";
import { AGENT, MemoryAgent, serveAgentChannel } from "../src/agent.ts";
import { Reader, utf8, utf8Decode, Writer } from "../src/bytes.ts";
import { Client } from "../src/client.ts";
import {
  formatPublicKey,
  generateEcdsa,
  generateEd25519,
  generateRsa,
  parsePrivateKey,
  signWithIdentity,
  verifyHostSignature,
} from "../src/keys.ts";
import { createSocketPair } from "../src/memory.ts";
import { CLIENT_DEFAULTS, PEER_DEFAULTS, proposalsWith } from "../src/negotiate.ts";
import { SshServer } from "../src/server.ts";
import type { SshSocket } from "../src/socket.ts";

const { Client: Ssh2Client } = ssh2;

async function readStreamText(stream: ReadableStream<Uint8Array>): Promise<string> {
  const r = stream.getReader();
  const chunks: Array<Uint8Array> = [];
  while (true) {
    const { done, value } = await r.read();
    if (done) {
      break;
    }
    chunks.push(value);
  }
  r.releaseLock();
  let total = 0;
  for (const c of chunks) {
    total += c.length;
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.length;
  }
  return utf8Decode(out);
}

void test("ECDH (P-256/384/521), ECDSA host/user keys, and asymmetric C2S/S2C ciphers", async () => {
  for (const [kex, curve] of [
    ["ecdh-sha2-nistp256", "P-256"],
    ["ecdh-sha2-nistp384", "P-384"],
    ["ecdh-sha2-nistp521", "P-521"],
  ] as const) {
    const hostKey = await generateEcdsa(curve);
    const userKey = await generateEcdsa(curve);
    const server = new SshServer({
      hostKeys: [hostKey],
      proposals: proposalsWith(
        {
          kex: [kex, "kex-strict-s-v00@openssh.com"],
          hostKey: [hostKey.type ?? "ssh-ed25519"],
          cipherC2S: ["aes128-gcm@openssh.com"],
          cipherS2C: ["aes256-ctr"],
          macS2C: ["hmac-sha2-512-etm@openssh.com"],
        },
        PEER_DEFAULTS,
      ),
      onAuth: async (ctx) => {
        if (ctx.method === "publickey") {
          return { ok: await ctx.verify(userKey.publicBlob) };
        }
        return { ok: false, methodsLeft: ["publickey"] };
      },
      onSession: (session) => {
        session.onExec = async (cmd, ch) => {
          await ch.writeStdout(`${kex}:${cmd}`);
          await ch.exit(0);
        };
      },
    });

    const { client, server: srvSock } = createSocketPair();
    const served = server.handle(srvSock);
    const handshakes: Array<string> = [];
    const ssh = await Client.connect(client, {
      username: "ada",
      identity: userKey,
      publicKeyPrecheck: true,
      proposals: proposalsWith(
        {
          kex: [kex, "ext-info-c", "kex-strict-c-v00@openssh.com"],
          cipherC2S: ["aes128-gcm@openssh.com"],
          cipherS2C: ["aes256-ctr"],
          macS2C: ["hmac-sha2-512-etm@openssh.com"],
        },
        CLIENT_DEFAULTS,
      ),
      hostKey: (info) => info.algo === hostKey.type,
      onHandshake: (neg) => handshakes.push(`${neg.kex}:${neg.cipherC2S}/${neg.cipherS2C}`),
    });
    try {
      assert.equal(handshakes[0], `${kex}:aes128-gcm@openssh.com/aes256-ctr`);
      assert.ok(ssh.serverExtensions.get("server-sig-algs")?.includes("ecdsa-sha2-nistp256"));
      const res = await ssh.exec("ok");
      assert.equal(utf8Decode(res.stdout), `${kex}:ok`);
      assert.equal(res.code, 0);
      await ssh.rekey();
      assert.equal(handshakes.length, 2);
      const res2 = await ssh.exec("after-rekey");
      assert.equal(utf8Decode(res2.stdout), `${kex}:after-rekey`);
    } finally {
      await ssh.close();
      await served;
    }
  }
});

void test("parsePrivateKey parses PKCS#8, PKCS#1, SEC1, and PuTTY PPK formats + keygen/formatPublicKey", async () => {
  // PKCS#8 Ed25519
  const ed = generateKeyPairSync("ed25519");
  const edPem = ed.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const edId = await parsePrivateKey(edPem);
  assert.equal(edId.type, "ssh-ed25519");
  assert.ok(formatPublicKey(edId, "ada@host").startsWith("ssh-ed25519 "));
  const edSig = await signWithIdentity(edId, "ssh-ed25519", utf8("msg"));
  assert.equal(await verifyHostSignature("ssh-ed25519", edId.publicBlob, edSig, utf8("msg")), true);

  // PKCS#1 RSA
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const rsaPkcs1 = rsa.privateKey.export({ type: "pkcs1", format: "pem" }).toString();
  const rsaId = await parsePrivateKey(rsaPkcs1);
  assert.equal(rsaId.type, "ssh-rsa");
  const rsaSig = await signWithIdentity(rsaId, "rsa-sha2-512", utf8("msg"));
  assert.equal(
    await verifyHostSignature("rsa-sha2-512", rsaId.publicBlob, rsaSig, utf8("msg")),
    true,
  );

  // SEC1 ECDSA P-256
  const ec = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const ecSec1 = ec.privateKey.export({ type: "sec1", format: "pem" }).toString();
  const ecId = await parsePrivateKey(ecSec1);
  assert.equal(ecId.type, "ecdsa-sha2-nistp256");
  const ecSig = await signWithIdentity(ecId, "ecdsa-sha2-nistp256", utf8("msg"));
  assert.equal(
    await verifyHostSignature("ecdsa-sha2-nistp256", ecId.publicBlob, ecSig, utf8("msg")),
    true,
  );

  // PuTTY PPK v2 Ed25519
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const pkcs8Ed = Uint8Array.from([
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
  const privKey = await crypto.subtle.importKey("pkcs8", pkcs8Ed, { name: "Ed25519" }, true, [
    "sign",
  ]);
  const jwk = await crypto.subtle.exportKey("jwk", privKey);
  assert.ok(jwk.x);
  const pubRaw = Buffer.from(jwk.x, "base64url");
  const pubBlob = new Writer(64).str("ssh-ed25519").str(pubRaw).bytes();
  const privBody = new Writer(40).str(seed).bytes();
  const ppkMac = createHmac(
    "sha1",
    createHash("sha1").update("putty-private-key-file-mac-key").digest(),
  )
    .update(
      new Writer(256).str("ssh-ed25519").str("none").str("test").str(pubBlob).str(privBody).bytes(),
    )
    .digest("hex");
  const ppk = [
    "PuTTY-User-Key-File-2: ssh-ed25519",
    "Encryption: none",
    "Comment: test",
    "Public-Lines: 1",
    Buffer.from(pubBlob).toString("base64"),
    "Private-Lines: 1",
    Buffer.from(privBody).toString("base64"),
    `Private-MAC: ${ppkMac}`,
  ].join("\n");
  const ppkId = await parsePrivateKey(ppk);
  assert.deepEqual(ppkId.publicBlob, pubBlob);

  // generateRsa
  const genRsa = await generateRsa(2048);
  assert.equal(genRsa.type, "ssh-rsa");
  const genSig = await signWithIdentity(genRsa, "rsa-sha2-256", utf8("hello"));
  assert.equal(
    await verifyHostSignature("rsa-sha2-256", genRsa.publicBlob, genSig, utf8("hello")),
    true,
  );
});

void test("auth: keyboard-interactive, MFA partial-success, none, hostbased, MemoryAgent + agent protocol", async () => {
  const hostKey = await generateEd25519();
  const userKey = await generateEd25519();
  const greetings: Array<string> = [];
  const banners: Array<string> = [];

  // 1. MFA: publickey (partialSuccess) -> keyboard-interactive. Per-connection progress comes
  // from ctx.partialMethods, never from state shared across connections.
  const server = new SshServer({
    hostKeys: [hostKey],
    greeting: "Hello before SSH",
    banner: "Authorized users only\n",
    onAuth: async (ctx) => {
      if (ctx.method === "publickey") {
        const ok = await ctx.verify(userKey.publicBlob);
        if (!ok) {
          return { ok: false, methodsLeft: ["publickey"] };
        }
        if (!ctx.hasSignature) {
          return { ok: true };
        }
        return { ok: false, methodsLeft: ["keyboard-interactive"], partialSuccess: true };
      }
      if (ctx.method === "keyboard-interactive" && ctx.partialMethods.includes("publickey")) {
        const [otp] = await ctx.prompt([{ prompt: "OTP: ", echo: false }], "2FA", "Enter code");
        return { ok: otp === "123456" };
      }
      return { ok: false, methodsLeft: ["publickey"] };
    },
    onSession: (s) => {
      s.onExec = async (_cmd, ch) => {
        await ch.writeStdout("mfa-ok");
        await ch.exit(0);
      };
    },
  });

  const { client, server: srvSock } = createSocketPair();
  const served = server.handle(srvSock);
  const ssh = await Client.connect(client, {
    username: "ada",
    agent: new MemoryAgent([{ identity: userKey, comment: "ada-key" }]),
    onKeyboardInteractive: (req) => {
      assert.equal(req.name, "2FA");
      assert.equal(req.prompts[0].prompt, "OTP: ");
      return ["123456"];
    },
    onGreeting: (g) => greetings.push(g),
    onBanner: (b) => banners.push(b),
    hostKey: () => true,
  });
  try {
    const res = await ssh.exec("test");
    assert.equal(utf8Decode(res.stdout), "mfa-ok");
    assert.deepEqual(greetings, ["Hello before SSH"]);
    assert.deepEqual(banners, ["Authorized users only\n"]);
  } finally {
    await ssh.close();
    await served;
  }

  // 2. none & hostbased auth
  for (const mode of ["none", "hostbased"] as const) {
    const srv = new SshServer({
      hostKeys: [hostKey],
      onAuth: async (ctx) => {
        if (mode === "none" && ctx.method === "none") {
          return { ok: true };
        }
        if (mode === "hostbased" && ctx.method === "hostbased") {
          assert.equal(ctx.localHostname, "worker.example");
          assert.equal(ctx.localUsername, "root");
          return { ok: await ctx.verify(userKey.publicBlob) };
        }
        return { ok: false, methodsLeft: [mode] };
      },
      onSession: (s) => {
        s.onExec = async (_cmd, ch) => {
          await ch.writeStdout(mode);
          await ch.exit(0);
        };
      },
    });
    const pair = createSocketPair();
    const run = srv.handle(pair.server);
    const c = await Client.connect(pair.client, {
      username: "ada",
      authNone: mode === "none",
      hostbased:
        mode === "hostbased"
          ? { identity: userKey, localHostname: "worker.example", localUsername: "root" }
          : undefined,
      hostKey: () => true,
    });
    assert.equal(utf8Decode((await c.exec("x")).stdout), mode);
    await c.close();
    await run;
  }

  // 3. serveAgentChannel wire protocol test
  const agent = new MemoryAgent([{ identity: userKey, comment: "key1" }]);
  const pair = createSocketPair();
  const serving = serveAgentChannel(agent, pair.server);
  const w = pair.client.writable.getWriter();
  const r = pair.client.readable.getReader();
  const writeMsg = async (body: Uint8Array) => {
    const out = new Uint8Array(4 + body.length);
    new DataView(out.buffer).setUint32(0, body.length);
    out.set(body, 4);
    await w.write(out);
  };
  await writeMsg(Uint8Array.of(AGENT.REQUEST_IDENTITIES));
  const idReply = (await r.read()).value;
  assert.ok(idReply);
  const ir = new Reader(idReply.subarray(4));
  assert.equal(ir.u8(), AGENT.IDENTITIES_ANSWER);
  assert.equal(ir.u32(), 1);
  assert.deepEqual(ir.str(), userKey.publicBlob);
  assert.equal(ir.text(), "key1");

  const signReq = new Writer(128)
    .u8(AGENT.SIGN_REQUEST)
    .str(userKey.publicBlob)
    .str(utf8("sign-me"))
    .u32(0)
    .bytes();
  await writeMsg(signReq);
  const signReply = (await r.read()).value;
  assert.ok(signReply);
  const sr = new Reader(signReply.subarray(4));
  assert.equal(sr.u8(), AGENT.SIGN_RESPONSE);
  const sig = sr.str();
  assert.equal(
    await verifyHostSignature("ssh-ed25519", userKey.publicBlob, sig, utf8("sign-me")),
    true,
  );
  await w.close();
  await serving;
});

void test("session requests (env, pty on exec, non-pty shell, signal, exitSignal, subsys, noMoreSessions, streamlocal, keepalive)", async () => {
  const hostKey = await generateEd25519();
  const signalsSeen: Array<string> = [];
  let sawPtyOnExec = false;
  let sawNonPtyShell = false;

  const server = new SshServer({
    hostKeys: [hostKey],
    onAuth: (ctx) => ({ ok: ctx.method === "password" && ctx.password === "pw" }),
    onSession: (session) => {
      session.onSignal = (sig) => signalsSeen.push(sig);
      session.onExec = async (cmd, ch) => {
        if (cmd === "pty-check") {
          sawPtyOnExec = session.pty !== null && session.pty.columns === 120;
          await ch.writeStdout(`env=${session.env.get("APP_ENV")}`);
          await ch.exit(0);
        } else if (cmd === "kill-me") {
          await ch.writeStdout("started");
          await new Promise<void>((resolve) => {
            setTimeout(resolve, 20);
          });
          await ch.exitSignal("TERM", false, "terminated");
        }
      };
      session.onShell = async (ch) => {
        sawNonPtyShell = session.pty === null;
        await ch.writeStdout("raw-shell");
        await ch.exit(0);
      };
      session.onSubsystem = async (name, ch) => {
        await ch.writeStdout(`subsys:${name}`);
        await ch.exit(0);
      };
    },
    onDirectStreamLocal: async (info, ch) => {
      const incoming = await readStreamText(ch.stdin);
      await ch.writeStdout(`${info.socketPath}:${incoming}`);
      await ch.close();
    },
  });

  const { client, server: srvSock } = createSocketPair();
  const served = server.handle(srvSock);
  const ssh = await Client.connect(client, {
    username: "ada",
    password: "pw",
    keepaliveIntervalMs: 25,
    keepaliveCountMax: 3,
    hostKey: () => true,
  });
  try {
    // PTY + env on exec
    const r1 = await ssh.exec("pty-check", {
      env: { APP_ENV: "prod" },
      pty: { term: "xterm", columns: 120, rows: 40, modes: { ECHO: 1 } },
    });
    assert.equal(utf8Decode(r1.stdout), "env=prod");
    assert.equal(sawPtyOnExec, true);

    // signal + exitSignal
    const s2 = await ssh.execStream("kill-me");
    await s2.signal("SIGTERM");
    const out2 = await readStreamText(s2.stdout);
    const sig2 = await s2.exitSignal;
    assert.equal(out2, "started");
    assert.equal(sig2?.signal, "TERM");
    assert.equal(sig2?.message, "terminated");
    assert.deepEqual(signalsSeen, ["TERM"]);

    // Non-PTY shell
    const sh = await ssh.shell({ pty: false });
    assert.equal(await readStreamText(sh.stdout), "raw-shell");
    assert.equal(sawNonPtyShell, true);

    // Arbitrary subsystem
    const sub = await ssh.subsys("netconf");
    assert.equal(await readStreamText(sub.stdout), "subsys:netconf");

    // directStreamLocal
    const unix = await ssh.directStreamLocal("/var/run/docker.sock");
    const uw = unix.writable.getWriter();
    await uw.write(utf8("GET /_ping"));
    await uw.close();
    assert.equal(await readStreamText(unix.readable), "/var/run/docker.sock:GET /_ping");

    // noMoreSessions rejects subsequent session opens
    await ssh.noMoreSessions();
    await assert.rejects(() => ssh.exec("blocked"), /channel open failed/);
  } finally {
    await ssh.close();
    await served;
  }
});

void test("ssh2 Client interoperates with SshServer", async () => {
  const hostKey = await generateEd25519();
  const server = new SshServer({
    hostKeys: [hostKey],
    onAuth: (ctx) => ({ ok: ctx.method === "password" && ctx.password === "secret" }),
    onSession: (session) => {
      session.onExec = async (cmd, ch) => {
        await ch.writeStdout(`srv:${cmd}`);
        await ch.exit(0);
      };
    },
  });

  const { client: clientSock, server: serverSock } = createSocketPair();
  const served = server.handle(serverSock);
  const duplex = socketToDuplex(clientSock);
  const ssh2Client = new Ssh2Client();

  const output = await new Promise<string>((resolve, reject) => {
    ssh2Client.on("error", reject);
    ssh2Client.on("ready", () => {
      ssh2Client.exec("hello-workers", (err, stream) => {
        if (err) {
          reject(err);
          return;
        }
        let buf = "";
        stream.on("data", (d: Buffer) => {
          buf += d.toString();
        });
        stream.on("close", () => {
          ssh2Client.end();
          resolve(buf);
        });
      });
    });
    ssh2Client.connect({ sock: duplex, username: "ada", password: "secret" });
  });
  await served;
  assert.equal(output, "srv:hello-workers");
});

function socketToDuplex(sock: SshSocket): Duplex {
  const reader = sock.readable.getReader();
  const writer = sock.writable.getWriter();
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
        } catch {
          this.push(null);
        }
      })();
    },
    write(chunk: Buffer, _enc, cb) {
      void writer
        .write(new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength))
        .then(() => cb(), cb);
    },
    final(cb) {
      void writer.close().then(
        () => cb(),
        () => cb(),
      );
    },
  });
}
