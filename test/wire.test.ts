import assert from "node:assert/strict";
import { test } from "node:test";
import { AesGcmCipher, importAesGcmKey, incrementIv } from "../src/aead.ts";
import { bcryptPbkdf } from "../src/bcrypt.ts";
import { ByteBuf, Reader, Writer, copyBytes, utf8 } from "../src/bytes.ts";
import { CHANNEL_WINDOW, channelOpenDirectTcp, fxpInit } from "../src/channels.ts";
import { Client } from "../src/client.ts";
import { AesCtrCipher, ctrMac, importAesCtr, importHmac, importHmacSha256 } from "../src/ctr.ts";
import { SshError } from "../src/errors.ts";
import { decodeClearPacket, encodeClearPacket, packetPadding } from "../src/frame.ts";
import { deriveKey, generateX25519, x25519Shared } from "../src/kex.ts";
import {
  fingerprint,
  generateEd25519,
  parseOpenSshPrivate,
  signEd25519,
  verifyEd25519,
  verifyHostSignature,
} from "../src/keys.ts";
import { createSocketPair } from "../src/memory.ts";
import { buildKexInit, MSG, parseKexInit } from "../src/messages.ts";
import {
  CLIENT_DEFAULTS,
  negotiate,
  OPENSSH_99,
  PEER_DEFAULTS,
  proposalsWith,
  STRICT_CLIENT,
  STRICT_SERVER,
  assertWired,
  wrongKexGuess,
} from "../src/negotiate.ts";
import { Conn } from "../src/conn.ts";
import { serveOnce } from "../src/peer.ts";
import { createShellBridge, execOnSocket, sftpGetOnSocket } from "../src/recipes.ts";
import {
  flagsToString,
  FX,
  FXF,
  parseFxp,
  SFTP_CHUNK,
  SFTP_PIPELINE,
  SftpClient,
  SftpFileStats,
  stringToFlags,
} from "../src/sftp.ts";
import type { TraceEvent } from "../src/trace.ts";

void test("mpint sets the sign bit and strips leading zeros", () => {
  const high = new Writer().mpint(Uint8Array.of(0x80)).bytes();
  assert.deepEqual([...high], [0, 0, 0, 2, 0, 0x80]);
  const stripped = new Writer().mpint(Uint8Array.of(0x00, 0x01)).bytes();
  assert.deepEqual([...stripped], [0, 0, 0, 1, 0x01]);
  const zero = new Writer().mpint(Uint8Array.of(0, 0)).bytes();
  assert.deepEqual([...zero], [0, 0, 0, 0]);
});

void test("clear packets align and survive a split buffer", () => {
  assert.equal(packetPadding(1, 8), 10);
  const payload = Uint8Array.of(20, 1, 2, 3);
  const wire = encodeClearPacket(payload, 8, (n) => new Uint8Array(n).fill(0xab));
  assert.equal(wire.length % 8, 0);
  assert.equal(decodeClearPacket(wire.subarray(0, 3), 8), null);
  const decoded = decodeClearPacket(wire, 8);
  assert.ok(decoded);
  assert.deepEqual(decoded.payload, payload);
});

void test("negotiation prefers the client and notices strict kex", () => {
  const neg = negotiate(CLIENT_DEFAULTS, OPENSSH_99);
  assert.equal(neg.kex, "curve25519-sha256");
  assert.equal(neg.hostKey, "ssh-ed25519");
  assert.equal(neg.cipherC2S, "aes128-gcm@openssh.com");
  assert.equal(neg.macC2S, "hmac-sha2-256-etm@openssh.com");
  assert.equal(neg.compC2S, "none");
  assert.equal(neg.strictKex, true);

  const round = parseKexInit(buildKexInit(new Uint8Array(16), CLIENT_DEFAULTS));
  assert.deepEqual(round.kex, CLIENT_DEFAULTS.kex);

  const loose = negotiate(
    proposalsWith({ kex: ["curve25519-sha256"] }),
    proposalsWith({ kex: ["curve25519-sha256", STRICT_SERVER] }, OPENSSH_99),
  );
  assert.equal(loose.strictKex, false);
  assert.equal(STRICT_CLIENT.includes("openssh.com"), true);
});

void test("key derivation extends past one hash block", async () => {
  const k = new Writer().mpint(Uint8Array.of(1, 2, 3)).bytes();
  const h = new Uint8Array(32).fill(7);
  const a = await deriveKey(k, h, "A", h, 40);
  const b = await deriveKey(k, h, "A", h, 40);
  assert.equal(a.length, 40);
  assert.deepEqual(a, b);
  const other = await deriveKey(k, h, "B", h, 40);
  assert.notDeepEqual(a, other);
});

void test("aes-gcm seals the length as additional data", async () => {
  const raw = new Uint8Array(16).fill(4);
  const iv = new Uint8Array(12).fill(9);
  const key = await importAesGcmKey(raw);
  const enc = new AesGcmCipher(key, iv.slice());
  const dec = new AesGcmCipher(await importAesGcmKey(raw), iv.slice());
  const first = await enc.seal(Uint8Array.of(1, 2, 3));
  const opened = await dec.open(first);
  assert.ok(opened);
  assert.deepEqual(opened.payload, Uint8Array.of(1, 2, 3));
  const second = await enc.seal(Uint8Array.of(9));
  const openedSecond = await dec.open(second);
  assert.deepEqual(openedSecond?.payload, Uint8Array.of(9));

  const tampered = first.slice();
  tampered[8] ^= 0xff;
  const fresh = new AesGcmCipher(await importAesGcmKey(raw), iv.slice());
  await assert.rejects(() => fresh.open(tampered), /gcm tag failed/);
  const ivCopy = iv.slice();
  incrementIv(ivCopy);
  assert.notEqual(ivCopy[11], iv[11]);
});

void test("openssh private key parser round-trips an ed25519 seed", async () => {
  const id = await generateEd25519();
  const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", id.privateKey));
  let seed: Uint8Array | null = null;
  for (let i = 0; i <= pkcs8.length - 34; i++) {
    if (pkcs8[i] === 0x04 && pkcs8[i + 1] === 0x20) {
      seed = pkcs8.slice(i + 2, i + 34);
      break;
    }
  }
  assert.ok(seed);
  const secret = new Writer()
    .u32(0x01_02_03_04)
    .u32(0x01_02_03_04)
    .str("ssh-ed25519")
    .str(id.publicRaw)
    .str(new Uint8Array([...seed, ...id.publicRaw]))
    .str("sketch")
    .bytes();
  const blob = new Uint8Array([
    ...new TextEncoder().encode("openssh-key-v1\0"),
    ...new Writer()
      .str("none")
      .str("none")
      .str(new Uint8Array())
      .u32(1)
      .str(id.publicBlob)
      .str(secret)
      .bytes(),
  ]);
  const pemBody = btoa(String.fromCharCode(...blob));
  const parsed = await parseOpenSshPrivate(
    `-----BEGIN OPENSSH PRIVATE KEY-----\n${pemBody}\n-----END OPENSSH PRIVATE KEY-----`,
  );
  assert.deepEqual(parsed.publicRaw, id.publicRaw);
  const message = new TextEncoder().encode("session");
  const a = await signEd25519(id.privateKey, message);
  const b = await signEd25519(parsed.privateKey, message);
  assert.deepEqual(a, b);
  assert.equal(await verifyEd25519(id.publicRaw, a, message), true);
});

void test("direct-tcpip and sftp init encode the wire layout", () => {
  const open = new Reader(
    channelOpenDirectTcp({ host: "db.internal", port: 5432, originPort: 4000 }),
  );
  assert.equal(open.u8(), 90);
  assert.equal(open.text(), "direct-tcpip");
  open.u32();
  open.u32();
  open.u32();
  assert.equal(open.text(), "db.internal");
  assert.equal(open.u32(), 5432);
  assert.equal(open.text(), "127.0.0.1");
  assert.equal(open.u32(), 4000);
  const fxp = new Reader(fxpInit());
  assert.equal(fxp.u32(), 5);
  assert.equal(fxp.u8(), 1);
  assert.equal(fxp.u32(), 3);
});

void test("loopback exec speaks kex, password auth, and a sealed channel", async () => {
  const host = await generateEd25519();
  const trace: Array<TraceEvent> = [];
  const { client, server } = createSocketPair();
  const served = serveOnce(server, {
    username: "ada",
    password: "analyzer",
    host,
    trace: (event) => trace.push(event),
    exec: (command) => ({ stdout: `ran:${command}\n`, stderr: "warn\n", code: 3 }),
  });
  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
    trace: (event) => trace.push(event),
  });
  const result = await ssh.exec("uname -sm");
  await ssh.close();
  const done = await served;
  assert.equal(done.ok, true);
  assert.equal(new TextDecoder().decode(result.stdout), "ran:uname -sm\n");
  assert.equal(new TextDecoder().decode(result.stderr), "warn\n");
  assert.equal(result.code, 3);
  const service = trace.find(
    (event) => event.role === "client" && event.dir === "out" && event.msg === 5,
  );
  assert.ok(service);
  assert.equal(service.encrypted, true);
  assert.equal(service.seq, 0);
});

void test("strict kex off keeps the sequence number moving", async () => {
  const host = await generateEd25519();
  const trace: Array<TraceEvent> = [];
  const { client, server } = createSocketPair();
  const proposals = proposalsWith({ kex: ["curve25519-sha256"] });
  const serverProposals = proposalsWith({ kex: ["curve25519-sha256"] }, OPENSSH_99);
  const served = serveOnce(server, {
    username: "ada",
    password: "analyzer",
    host,
    proposals: serverProposals,
    exec: () => ({ stdout: "ok", code: 0 }),
  });
  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
    proposals,
    trace: (event) => trace.push(event),
  });
  await ssh.exec("true");
  await ssh.close();
  await served;
  const service = trace.find(
    (event) => event.role === "client" && event.dir === "out" && event.msg === 5,
  );
  assert.equal(service?.seq, 3);
  assert.equal(service?.encrypted, true);
});

void test("rsa identity signs rsa-sha2-512, falls back to rsa-sha2-256, and is refused as ssh-rsa", async () => {
  const { generateKeyPairSync } = await import("node:crypto");
  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const user = await parseOpenSshPrivate(openSshRsa(privateKey.export({ format: "jwk" })));
  assert.equal(user.type, "ssh-rsa");
  const host = await generateEd25519();

  const run = async (publicKeyAlgorithms?: Array<string>) => {
    const { client, server } = createSocketPair();
    const served = serveOnce(server, {
      username: "ada",
      host,
      authorizedKeys: [user.publicBlob],
      publicKeyAlgorithms,
      exec: () => ({ stdout: "rsa", code: 0 }),
    });
    const trace: Array<TraceEvent> = [];
    const outcome = await Client.connect(client, {
      username: "ada",
      identity: user,
      hostKey: () => true,
      trace: (event) => trace.push(event),
    }).then(async (ssh) => {
      const result = await ssh.exec("id");
      await ssh.close();
      return new TextDecoder().decode(result.stdout);
    }, String);
    const attempts = trace.filter(
      (event) =>
        event.role === "client" && event.dir === "out" && event.msg === MSG.USERAUTH_REQUEST,
    ).length;
    return { outcome, attempts, ok: (await served).ok };
  };

  assert.deepEqual(await run(), { outcome: "rsa", attempts: 1, ok: true });
  assert.deepEqual(await run(["rsa-sha2-256"]), { outcome: "rsa", attempts: 2, ok: true });
  const refused = await run(["ssh-ed25519", "ssh-rsa"]);
  assert.match(refused.outcome, /authentication failed/);
  assert.equal(refused.attempts, 2);
  assert.equal(refused.ok, false);
});

void test("rsa private keys below 2048 bits or with a mismatched public blob are refused", async () => {
  const { generateKeyPairSync } = await import("node:crypto");
  const small = generateKeyPairSync("rsa", { modulusLength: 1024 }).privateKey;
  await assert.rejects(
    parseOpenSshPrivate(openSshRsa(small.export({ format: "jwk" }))),
    /rsa key size not accepted: 1024 bits/,
  );
  const key = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
  const other = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey;
  await assert.rejects(
    parseOpenSshPrivate(openSshRsa(key.export({ format: "jwk" }), other.export({ format: "jwk" }))),
    /rsa public key mismatch/,
  );
});

function base64UrlBytes(value: string | undefined): Uint8Array {
  return Uint8Array.from(Buffer.from(value ?? "", "base64url"));
}

function rsaPublicBlob(k: JsonWebKey): Uint8Array {
  return new Writer().str("ssh-rsa").mpint(base64UrlBytes(k.e)).mpint(base64UrlBytes(k.n)).bytes();
}

/** An unencrypted openssh-key-v1 `ssh-rsa` key built from a Node JWK; `outer` overrides the public half. */
function openSshRsa(jwk: JsonWebKey, outer: JsonWebKey = jwk): string {
  const secret = new Writer()
    .u32(7)
    .u32(7)
    .str("ssh-rsa")
    .mpint(base64UrlBytes(jwk.n))
    .mpint(base64UrlBytes(jwk.e))
    .mpint(base64UrlBytes(jwk.d))
    .mpint(base64UrlBytes(jwk.qi))
    .mpint(base64UrlBytes(jwk.p))
    .mpint(base64UrlBytes(jwk.q))
    .str("comment");
  for (let i = 1; secret.bytes().length % 8 !== 0; i++) {
    secret.u8(i);
  }
  const body = new Writer()
    .raw(utf8("openssh-key-v1\0"))
    .str("none")
    .str("none")
    .str(new Uint8Array(0))
    .u32(1)
    .str(rsaPublicBlob(outer))
    .str(secret.bytes())
    .bytes();
  return `-----BEGIN OPENSSH PRIVATE KEY-----\n${Buffer.from(body).toString("base64")}\n-----END OPENSSH PRIVATE KEY-----\n`;
}

void test("public key auth and a rejected password", async () => {
  const host = await generateEd25519();
  const user = await generateEd25519();
  const { client, server } = createSocketPair();
  const served = serveOnce(server, {
    username: "ada",
    host,
    authorizedKeys: [user.publicBlob],
    exec: () => ({ stdout: "key", code: 0 }),
  });
  const ssh = await Client.connect(client, {
    username: "ada",
    identity: user,
    hostKey: async (info) => info.fingerprint.startsWith("SHA256:"),
  });
  const result = await ssh.exec("id");
  await ssh.close();
  assert.equal((await served).ok, true);
  assert.equal(new TextDecoder().decode(result.stdout), "key");

  const again = createSocketPair();
  const rejected = serveOnce(again.server, { username: "ada", password: "analyzer", host });
  await assert.rejects(
    Client.connect(again.client, { username: "ada", password: "nope", hostKey: () => true }),
    /authentication failed/,
  );
  assert.equal((await rejected).ok, false);

  const stranger = await generateEd25519();
  const denied = createSocketPair();
  const refused = serveOnce(denied.server, {
    username: "ada",
    host,
    authorizedKeys: [user.publicBlob],
  });
  await assert.rejects(
    Client.connect(denied.client, { username: "ada", identity: stranger, hostKey: () => true }),
    /authentication failed/,
  );
  assert.equal((await refused).ok, false);
});

void test("execStream pauses after one chunk", async () => {
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  const body = "abcdefghijklmnopqrstuvwxyz";
  const served = serveOnce(server, {
    username: "ada",
    password: "analyzer",
    host,
    chunkSize: 4,
    exec: () => ({ stdout: body, stderr: "xy", code: 7 }),
  });
  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
  });
  const streamed = await ssh.execStream("cat");
  const stdin = streamed.stdin.getWriter();
  await stdin.write(new TextEncoder().encode("hi"));
  await stdin.close();
  const stdout = streamed.stdout.getReader();
  const stderr = streamed.stderr.getReader();
  const errTask = readAll(stderr);
  const first = await stdout.read();
  assert.equal(first.done, false);
  assert.equal(first.value?.length, 4);
  await new Promise<void>((resolve) => {
    setTimeout(resolve, 20);
  });
  const rest = [first.value];
  while (true) {
    const next = await stdout.read();
    if (next.done) {
      break;
    }
    rest.push(next.value);
    assert.ok(next.value.length > 0 && next.value.length <= 4);
  }
  assert.equal(new TextDecoder().decode(concatBytes(rest)), body);
  assert.equal(new TextDecoder().decode(await errTask), "xy");
  assert.equal(await streamed.code, 7);
  await ssh.close();
  assert.equal((await served).ok, true);
});

void test("sftp put and get stream one chunk at a time", async () => {
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  const files: Record<string, Uint8Array> = {};
  const payload = new Uint8Array(110 * 1024);
  for (let i = 0; i < payload.length; i++) {
    payload[i] = i & 0xff;
  }
  const served = serveOnce(server, {
    username: "ada",
    password: "analyzer",
    host,
    files,
  });
  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
  });
  try {
    const sftp = await ssh.sftp();
    await sftp.put("/tmp/page.bin", fromBytes(payload, 8 * 1024));
    const stream = await sftp.get("/tmp/page.bin");
    const reader = stream.getReader();
    const first = await reader.read();
    assert.equal(first.done, false);
    assert.equal(first.value?.length, SFTP_CHUNK);
    assert.ok(sftp.stats.peakReady <= 2);
    assert.ok(sftp.stats.maxInFlight <= SFTP_PIPELINE);
    assert.ok(sftp.stats.peakReady * SFTP_CHUNK < payload.length);
    const parts = [first.value];
    while (true) {
      const next = await reader.read();
      if (next.done) {
        break;
      }
      parts.push(next.value);
    }
    assert.deepEqual(concatBytes(parts), payload);
    assert.equal(sftp.stats.chunks, 4);
  } finally {
    await ssh.close().catch(() => undefined);
    await served.catch(() => undefined);
  }
  assert.deepEqual(files["/tmp/page.bin"], payload);

  const missing = createSocketPair();
  const denied = serveOnce(missing.server, {
    username: "ada",
    password: "analyzer",
    host,
    files: {},
  });
  const again = await Client.connect(missing.client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
  });
  try {
    const empty = await again.sftp();
    await assert.rejects(empty.get("/nope"), /no such file/);
  } finally {
    await again.close().catch(() => undefined);
    await denied.catch(() => undefined);
  }
});

function fxpFrame(body: Uint8Array): Uint8Array {
  return new Writer()
    .u8(MSG.CHANNEL_DATA)
    .u32(0)
    .str(new Writer().u32(body.length).raw(body).bytes())
    .bytes();
}

function fromBytes(bytes: Uint8Array, size: number): ReadableStream<Uint8Array> {
  let offset = 0;
  return new ReadableStream({
    pull(controller) {
      if (offset >= bytes.length) {
        controller.close();
        return;
      }
      const next = Math.min(bytes.length, offset + size);
      controller.enqueue(bytes.slice(offset, next));
      offset = next;
    },
  });
}

async function readAll(reader: ReadableStreamDefaultReader<Uint8Array>): Promise<Uint8Array> {
  const parts: Array<Uint8Array> = [];
  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      return concatBytes(parts);
    }
    parts.push(value);
  }
}

function concatBytes(parts: Array<Uint8Array>): Uint8Array {
  let n = 0;
  for (const part of parts) {
    n += part.length;
  }
  const out = new Uint8Array(n);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

void test("bcrypt_pbkdf matches the OpenSSH vector and unwraps a key", async () => {
  const derived = await bcryptPbkdf(utf8("password"), utf8("salt"), 4, 32);
  assert.equal(
    [...derived].map((b) => b.toString(16).padStart(2, "0")).join(""),
    "5bbf0cc293587f1c3635555c27796598d47e579071bf427e9d8fbe842aba34d9",
  );
  const id = await generateEd25519();
  const check = 0x11_22_33_44;
  const secret = new Writer()
    .u32(check)
    .u32(check)
    .str("ssh-ed25519")
    .str(id.publicRaw)
    .str(new Uint8Array([...new Uint8Array(32).map((_, i) => i + 1), ...id.publicRaw]))
    .str("")
    .raw(Uint8Array.of(1, 2, 3, 4, 5, 6))
    .bytes();
  const salt = utf8("sodium");
  const material = await bcryptPbkdf(utf8("s3cret"), salt, 4, 48);
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    copyBytes(material.subarray(0, 32)),
    { name: "AES-CTR" },
    false,
    ["encrypt"],
  );
  const enc = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-CTR", counter: copyBytes(material.subarray(32)), length: 128 },
      cryptoKey,
      copyBytes(secret),
    ),
  );
  const blob = new Uint8Array([
    ...utf8("openssh-key-v1\0"),
    ...new Writer()
      .str("aes256-ctr")
      .str("bcrypt")
      .str(new Writer().str(salt).u32(4).bytes())
      .u32(1)
      .str(id.publicBlob)
      .str(enc)
      .bytes(),
  ]);
  const pem = `-----BEGIN OPENSSH PRIVATE KEY-----\n${btoa(String.fromCharCode(...blob))}\n-----END OPENSSH PRIVATE KEY-----`;
  const parsed = await parseOpenSshPrivate(pem, "s3cret");
  assert.deepEqual(parsed.publicRaw, id.publicRaw);
  await assert.rejects(parseOpenSshPrivate(pem), /passphrase/);
});

void test("aes-ctr etm is refused without strict kex and works with it", async () => {
  const loose = negotiate(
    proposalsWith({
      kex: ["curve25519-sha256"],
      cipherC2S: ["aes128-ctr"],
      cipherS2C: ["aes128-ctr"],
    }),
    proposalsWith(
      { kex: ["curve25519-sha256"], cipherC2S: ["aes128-ctr"], cipherS2C: ["aes128-ctr"] },
      OPENSSH_99,
    ),
  );
  assert.throws(() => assertWired(loose), /strict kex/);

  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  const proposals = proposalsWith({
    kex: ["curve25519-sha256", STRICT_CLIENT],
    cipherC2S: ["aes128-ctr"],
    cipherS2C: ["aes128-ctr"],
  });
  const serverProposals = proposalsWith(
    {
      kex: ["curve25519-sha256", STRICT_SERVER],
      cipherC2S: ["aes128-ctr"],
      cipherS2C: ["aes128-ctr"],
    },
    OPENSSH_99,
  );
  const served = serveOnce(server, {
    username: "ada",
    password: "analyzer",
    host,
    proposals: serverProposals,
    exec: () => ({ stdout: "ctr", code: 0 }),
  });
  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
    proposals,
  });
  const result = await ssh.exec("true");
  await ssh.close();
  assert.equal((await served).ok, true);
  assert.equal(new TextDecoder().decode(result.stdout), "ctr");
});

void test("shell echoes and direct-tcpip splices", async () => {
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  const served = serveOnce(server, { username: "ada", password: "analyzer", host });
  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
  });
  const sh = await ssh.shell({ columns: 80, rows: 24 });
  void sh.stderr.getReader().read();
  const stdout = sh.stdout.getReader();
  const writer = sh.stdin.getWriter();
  await writer.write(utf8("hi\n"));
  await writer.close();
  assert.equal(new TextDecoder().decode(await readAll(stdout)), "ssh2-cf shell\nhi\n");
  assert.equal(await sh.code, 0);
  await ssh.close();
  assert.equal((await served).ok, true);

  const jump = createSocketPair();
  const again = createSocketPair();
  const forwarded = serveOnce(again.server, {
    username: "ada",
    password: "analyzer",
    host,
    dial: () => jump.server,
  });
  const ssh2 = await Client.connect(again.client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
  });
  const tcp = await ssh2.directTcp("db.internal", 5432);
  const farIn = jump.client.readable.getReader();
  const farOut = jump.client.writable.getWriter();
  const tcpOut = tcp.readable.getReader();
  const tcpIn = tcp.writable.getWriter();
  await tcpIn.write(utf8("ping"));
  const seen = await farIn.read();
  assert.equal(new TextDecoder().decode(seen.value), "ping");
  await farOut.write(utf8("pong"));
  const back = await tcpOut.read();
  assert.equal(new TextDecoder().decode(back.value), "pong");
  await tcpIn.close();
  await tcpOut.cancel();
  await tcp.closed;
  await ssh2.close();
  await forwarded;
});

void test("rekey installs new keys without resetting sequence numbers", async () => {
  const host = await generateEd25519();
  const trace: Array<TraceEvent> = [];
  const { client, server } = createSocketPair();
  const body = "x".repeat(3000);
  const served = serveOnce(server, {
    username: "ada",
    password: "analyzer",
    host,
    exec: () => ({ stdout: body, code: 0 }),
  });
  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
    rekeyAfter: 1024,
    trace: (event) => trace.push(event),
  });
  const result = await ssh.exec("cat");
  await ssh.close();
  assert.equal((await served).ok, true);
  assert.equal(new TextDecoder().decode(result.stdout), body);
  const sealedNewkeys = trace.filter(
    (event) =>
      event.role === "client" && event.dir === "out" && event.msg === 21 && event.encrypted,
  );
  assert.equal(sealedNewkeys.length, 1);
  assert.ok((sealedNewkeys[0]?.seq ?? 0) > 0);
});

void test("stdin written during a rekey is not mixed into the key exchange", async () => {
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  const body = "x".repeat(8000);
  const served = serveOnce(server, {
    username: "ada",
    password: "analyzer",
    host,
    exec: () => ({ stdout: body, code: 0 }),
  });
  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
    rekeyAfter: 1024,
  });
  const streamed = await ssh.execStream("cat");
  const writer = streamed.stdin.getWriter();
  const wrote = writer.write(utf8("hello"));
  const reader = streamed.stdout.getReader();
  let text = "";
  while (true) {
    const next = await reader.read();
    if (next.done) {
      break;
    }
    text += new TextDecoder().decode(next.value);
  }
  await wrote;
  await writer.close();
  assert.equal(await streamed.code, 0);
  await ssh.close();
  assert.equal((await served).ok, true);
  assert.equal(text, body);
});

void test("sftp put preserves trailing bytes when chunks exceed SFTP_CHUNK", async () => {
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  const files: Record<string, Uint8Array> = {};
  const payload = new Uint8Array(SFTP_CHUNK + 4000);
  for (let i = 0; i < payload.length; i++) {
    payload[i] = (i * 7) & 0xff;
  }
  const served = serveOnce(server, {
    username: "ada",
    password: "analyzer",
    host,
    files,
  });
  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
  });
  try {
    const sftp = await ssh.sftp();
    await sftp.put("/tmp/odd.bin", fromBytes(payload, payload.length));
    await sftp.close();
  } finally {
    await ssh.close().catch(() => undefined);
    await served.catch(() => undefined);
  }
  assert.equal(files["/tmp/odd.bin"]?.length, payload.length);
  assert.deepEqual(files["/tmp/odd.bin"], payload);
});

void test("sftp get cancel drains in-flight reads so subsequent requests succeed", async () => {
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  const big = new Uint8Array(256 * 1024).fill(0x5a);
  const small = utf8("after-cancel");
  const files = { "/big": big, "/small": small };
  const served = serveOnce(server, {
    username: "ada",
    password: "analyzer",
    host,
    files,
  });
  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
  });
  try {
    const sftp = await ssh.sftp();
    const stream = await sftp.get("/big");
    const reader = stream.getReader();
    const first = await reader.read();
    assert.equal(first.done, false);
    await reader.cancel();
    const second = await sftp.get("/small");
    const got = await readAll(second.getReader());
    assert.deepEqual(got, small);
    await sftp.close();
  } finally {
    await ssh.close().catch(() => undefined);
    await served.catch(() => undefined);
  }
});

void test("strict kex rejects IGNORE injected before KEXINIT", async () => {
  const { client, server } = createSocketPair();
  const peer = (async () => {
    const conn = new Conn(server, "server");
    try {
      await conn.writeIdent("SSH-2.0-test-peer");
      await conn.readIdent();
      await conn.recv();
      await conn.send(new Writer().u8(MSG.IGNORE).str("injected").bytes());
      await conn.send(buildKexInit(new Uint8Array(16), PEER_DEFAULTS));
    } catch {
      /* client rejected */
    } finally {
      await conn.close();
    }
  })();
  await assert.rejects(
    Client.connect(client, { username: "ada", password: "analyzer", hostKey: () => true }),
    /strict kex/,
  );
  await peer;
});

void test("rekey with aes128-ctr succeeds when strict kex is omitted on rekey", async () => {
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  const body = "r".repeat(4000);
  const proposals = proposalsWith({
    kex: ["curve25519-sha256", STRICT_CLIENT],
    cipherC2S: ["aes128-ctr"],
    cipherS2C: ["aes128-ctr"],
  });
  const serverProposals = proposalsWith(
    {
      kex: ["curve25519-sha256", STRICT_SERVER],
      cipherC2S: ["aes128-ctr"],
      cipherS2C: ["aes128-ctr"],
    },
    OPENSSH_99,
  );
  const served = serveOnce(server, {
    username: "ada",
    password: "analyzer",
    host,
    proposals: serverProposals,
    exec: () => ({ stdout: body, code: 0 }),
  });
  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
    proposals,
    rekeyAfter: 1024,
  });
  const result = await ssh.exec("cat");
  await ssh.close();
  assert.equal((await served).ok, true);
  assert.equal(new TextDecoder().decode(result.stdout), body);
});

void test("aes-gcm negotiation succeeds without MAC overlap and allows directional ciphers", () => {
  const neg = negotiate(
    CLIENT_DEFAULTS,
    proposalsWith(
      { macC2S: ["umac-128-etm@openssh.com"], macS2C: ["umac-128-etm@openssh.com"] },
      OPENSSH_99,
    ),
  );
  assert.equal(neg.cipherC2S, "aes128-gcm@openssh.com");
  assert.equal(neg.macC2S, "");
  assert.doesNotThrow(() => assertWired(neg));

  const directional = negotiate(
    proposalsWith({ cipherC2S: ["aes128-gcm@openssh.com"], cipherS2C: ["aes256-gcm@openssh.com"] }),
    OPENSSH_99,
  );
  assert.doesNotThrow(() => assertWired(directional));
  assert.equal(directional.cipherC2S, "aes128-gcm@openssh.com");
  assert.equal(directional.cipherS2C, "aes256-gcm@openssh.com");
});

void test("key parser and u64 reader reject malformed inputs", async () => {
  await assert.rejects(parseOpenSshPrivate("not!!!base64"), /invalid base64/);
  await assert.rejects(bcryptPbkdf(utf8("pass"), utf8("salt"), 5000, 32), /rounds out of range/);
  const maxUnsafe = new Uint8Array([0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
  assert.throws(() => new Reader(maxUnsafe).u64(), /offset out of range/);
});

void test("readIdent accepts SSH-1.99- banners and createSocketPair.closed waits for close", async () => {
  const { client, server } = createSocketPair();
  let closed = false;
  void client.closed.then(() => {
    closed = true;
  });
  await Promise.resolve();
  assert.equal(closed, false);

  const clientConn = new Conn(client, "client");
  const serverConn = new Conn(server, "server");
  await serverConn.writeIdent("SSH-1.99-OpenSSH_legacy");
  assert.equal(await clientConn.readIdent(), "SSH-1.99-OpenSSH_legacy");
  await clientConn.close();
  await serverConn.close();
  await client.closed;
  assert.equal(closed, true);
});

void test("parseKexInit parses firstKexPacketFollows and wrongKexGuess detects mismatch", () => {
  const raw = new Writer()
    .u8(MSG.KEXINIT)
    .raw(new Uint8Array(16))
    .names(["diffie-hellman-group14-sha256", "curve25519-sha256"])
    .names(["ssh-ed25519"])
    .names(["aes128-gcm@openssh.com"])
    .names(["aes128-gcm@openssh.com"])
    .names(["hmac-sha2-256-etm@openssh.com"])
    .names(["hmac-sha2-256-etm@openssh.com"])
    .names(["none"])
    .names(["none"])
    .names([])
    .names([])
    .bool(true)
    .u32(0)
    .bytes();
  const parsed = parseKexInit(raw);
  assert.equal(parsed.firstKexPacketFollows, true);
  const neg = negotiate(CLIENT_DEFAULTS, parsed);
  assert.equal(wrongKexGuess(parsed, neg), true);
});

void test("public key auth falls back to password when both are provided", async () => {
  const host = await generateEd25519();
  const stranger = await generateEd25519();
  const { client, server } = createSocketPair();
  const served = serveOnce(server, {
    username: "ada",
    password: "analyzer",
    host,
    authorizedKeys: [],
    exec: () => ({ stdout: "fallback-ok", code: 0 }),
  });
  const ssh = await Client.connect(client, {
    username: "ada",
    identity: stranger,
    password: "analyzer",
    hostKey: () => true,
  });
  const result = await ssh.exec("id");
  await ssh.close();
  assert.equal((await served).ok, true);
  assert.equal(new TextDecoder().decode(result.stdout), "fallback-ok");
});

void test("sftp put handles uploads larger than 1 MiB against loopback peer", async () => {
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  const files: Record<string, Uint8Array> = {};
  const payload = new Uint8Array(1200 * 1024);
  for (let i = 0; i < payload.length; i++) {
    payload[i] = (i * 13) & 0xff;
  }
  const served = serveOnce(server, {
    username: "ada",
    password: "analyzer",
    host,
    files,
  });
  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
  });
  try {
    const sftp = await ssh.sftp();
    await sftp.put("/tmp/large.bin", fromBytes(payload, 32 * 1024));
    await sftp.close();
  } finally {
    await ssh.close().catch(() => undefined);
    await served.catch(() => undefined);
  }
  assert.equal(files["/tmp/large.bin"]?.length, payload.length);
  assert.deepEqual(files["/tmp/large.bin"], payload);
});

void test("createShellBridge.close resets state even if socket.close throws", async () => {
  const bridge = createShellBridge();
  bridge.socket = {
    readable: new ReadableStream(),
    writable: new WritableStream(),
    closed: Promise.resolve(),
    close: async () => {
      throw new Error("boom");
    },
  };
  await bridge.close();
  assert.equal(bridge.socket, null);
  assert.equal(bridge.client, null);
});

void test("aes-ctr etm rejects tampered packets and x25519 rejects all-zero point", async () => {
  const key = new Uint8Array(32).fill(5);
  const mac = new Uint8Array(32).fill(6);
  const iv = new Uint8Array(16).fill(7);
  const enc = new AesCtrCipher(await importAesCtr(key), await importHmacSha256(mac), iv);
  const dec = new AesCtrCipher(await importAesCtr(key), await importHmacSha256(mac), iv);
  const wire = await enc.seal(new Uint8Array(64).fill(0x2a), 0);
  const opened = await dec.open(wire, 0);
  assert.ok(opened);
  assert.equal(opened.payload.length, 64);

  const tampered = wire.slice();
  tampered[10] ^= 0xff;
  const fresh = new AesCtrCipher(await importAesCtr(key), await importHmacSha256(mac), iv);
  await assert.rejects(() => fresh.open(tampered, 0), /mac failed/);

  const eph = await generateX25519();
  await assert.rejects(() => x25519Shared(eph.privateKey, new Uint8Array(32)), /x25519/);
});

void test("aes256-gcm and aes256-ctr work end-to-end", async () => {
  const host = await generateEd25519();
  for (const cipher of ["aes256-gcm@openssh.com", "aes256-ctr"]) {
    const { client, server } = createSocketPair();
    const proposals = proposalsWith({ cipherC2S: [cipher], cipherS2C: [cipher] });
    const serverProposals = proposalsWith(
      { cipherC2S: [cipher], cipherS2C: [cipher] },
      PEER_DEFAULTS,
    );
    const served = serveOnce(server, {
      username: "ada",
      password: "analyzer",
      host,
      proposals: serverProposals,
      exec: () => ({ stdout: cipher, code: 0 }),
    });
    const ssh = await Client.connect(client, {
      username: "ada",
      password: "analyzer",
      hostKey: () => true,
      proposals,
    });
    const result = await ssh.exec("true");
    await ssh.close();
    assert.equal((await served).ok, true);
    assert.equal(new TextDecoder().decode(result.stdout), cipher);
  }
});

void test("readIdent skips pre-banner lines and Client rejects rejected host keys", async () => {
  const { client, server } = createSocketPair();
  const clientConn = new Conn(client, "client");
  const serverConn = new Conn(server, "server");
  await serverConn.writeIdent("Welcome to bastion");
  await serverConn.writeIdent("Authorized users only");
  await serverConn.writeIdent("SSH-2.0-OpenSSH_9.9");
  assert.equal(await clientConn.readIdent(), "SSH-2.0-OpenSSH_9.9");
  await clientConn.close();
  await serverConn.close();

  const host = await generateEd25519();
  const pair = createSocketPair();
  const served = serveOnce(pair.server, { username: "ada", password: "analyzer", host });
  await assert.rejects(
    Client.connect(pair.client, { username: "ada", password: "analyzer", hostKey: () => false }),
    /host key rejected/,
  );
  assert.equal((await served).ok, false);
});

void test("rekey rejects a changed host key even when hostKey callback returns true", async () => {
  const hostA = await generateEd25519();
  const hostB = await generateEd25519();
  const { client, server } = createSocketPair();
  const mutableHost = {
    get privateKey() {
      return switched ? hostB.privateKey : hostA.privateKey;
    },
    get publicRaw() {
      return switched ? hostB.publicRaw : hostA.publicRaw;
    },
    get publicBlob() {
      return switched ? hostB.publicBlob : hostA.publicBlob;
    },
  };
  let switched = false;
  const served = serveOnce(server, {
    username: "ada",
    password: "analyzer",
    host: mutableHost,
    exec: () => {
      switched = true;
      return { stdout: "x".repeat(4000), code: 0 };
    },
  });
  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
    rekeyAfter: 1024,
  });
  await assert.rejects(ssh.exec("cat"), /host key changed during rekey/);
  await ssh.close();
  await served.catch(() => undefined);
});

void test("client rejects concurrent channels and handles exec output larger than 64 KiB window", async () => {
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  const big = "A".repeat(160 * 1024);
  const served = serveOnce(server, {
    username: "ada",
    password: "analyzer",
    host,
    chunkSize: 16 * 1024,
    exec: () => ({ stdout: big, code: 0 }),
  });
  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
    maxChannels: 1,
  });
  const stream = await ssh.execStream("big");
  await assert.rejects(ssh.exec("second"), /another channel is open/);
  const out = await readAll(stream.stdout.getReader());
  await stream.stderr.cancel();
  assert.equal(await stream.code, 0);
  assert.equal(out.length, big.length);
  assert.equal(new TextDecoder().decode(out), big);
  await ssh.close();
  assert.equal((await served).ok, true);
});

void test("SftpClient.get handles short reads, bounds pipeline, and cleans up after read error", async () => {
  const fileData = new Uint8Array(40 * 1024);
  for (let i = 0; i < fileData.length; i++) {
    fileData[i] = (i * 3) & 0xff;
  }
  const toClient: Array<Uint8Array> = [];
  let failAtOffset = -1;
  let closedHandles = 0;

  const wire = {
    localId: 0,
    remoteId: 7,
    remoteWindow: 1024 * 1024,
    remotePacket: 32 * 1024,
    async send(payload: Uint8Array) {
      const r = new Reader(payload);
      const msg = r.u8();
      if (msg !== MSG.CHANNEL_DATA) {
        return;
      }
      r.u32();
      const inner = new Reader(r.str());
      const fxpLen = inner.u32();
      const fxp = new Reader(inner.take(fxpLen));
      const type = fxp.u8();
      if (type === 1) {
        toClient.push(fxpFrame(new Writer().u8(2).u32(3).bytes()));
        return;
      }
      const id = fxp.u32();
      if (type === 3) {
        toClient.push(
          fxpFrame(
            new Writer()
              .u8(102)
              .u32(id)
              .str(Uint8Array.of(0, 0, 0, 1))
              .bytes(),
          ),
        );
      } else if (type === 5) {
        fxp.str();
        const offset = fxp.u64();
        const len = fxp.u32();
        if (failAtOffset >= 0 && offset >= failAtOffset) {
          toClient.push(
            fxpFrame(new Writer().u8(101).u32(id).u32(4).str("io error").str("en").bytes()),
          );
        } else if (offset >= fileData.length) {
          toClient.push(fxpFrame(new Writer().u8(101).u32(id).u32(1).str("eof").str("en").bytes()));
        } else {
          // Always cap reads to 4 KiB to force short-read retries.
          const n = Math.min(len, 4096, fileData.length - offset);
          toClient.push(
            fxpFrame(
              new Writer()
                .u8(103)
                .u32(id)
                .str(fileData.subarray(offset, offset + n))
                .bytes(),
            ),
          );
        }
      } else if (type === 4) {
        closedHandles += 1;
        toClient.push(fxpFrame(new Writer().u8(101).u32(id).u32(0).str("").str("en").bytes()));
      }
    },
    async recv() {
      const next = toClient.shift();
      if (!next) {
        throw new Error("unexpected empty queue");
      }
      return next;
    },
  };

  const sftp = await SftpClient.start(wire, () => undefined);
  // Inject stderr extended data and a channel request with wantReply to ensure recvChannel handles them.
  toClient.push(
    new Writer().u8(MSG.CHANNEL_EXTENDED_DATA).u32(0).u32(1).str(utf8("sftp warning")).bytes(),
    new Writer().u8(MSG.CHANNEL_REQUEST).u32(0).str("keepalive@openssh.com").bool(true).bytes(),
  );

  const stream = await sftp.get("/short");
  const got = await readAll(stream.getReader());
  assert.deepEqual(got, fileData);
  assert.ok(sftp.stats.maxInFlight <= SFTP_PIPELINE + 1);
  assert.equal(closedHandles, 1);

  // Mid-stream read error should close the handle and leave the client usable.
  failAtOffset = 16 * 1024;
  const failing = await sftp.get("/broken");
  await assert.rejects(() => readAll(failing.getReader()), /sftp read failed/);
  assert.equal(closedHandles, 2);

  failAtOffset = -1;
  const recovered = await sftp.get("/short");
  assert.deepEqual(await readAll(recovered.getReader()), fileData);
  assert.equal(closedHandles, 3);
});

void test("SftpClient.put cancels upstream source and closes handle on write failure", async () => {
  const toClient: Array<Uint8Array> = [];
  let sourceCancelled = false;
  let handleClosed = false;

  const wire = {
    localId: 0,
    remoteId: 3,
    remoteWindow: 1024 * 1024,
    remotePacket: 32 * 1024,
    async send(payload: Uint8Array) {
      const r = new Reader(payload);
      if (r.u8() !== MSG.CHANNEL_DATA) {
        return;
      }
      r.u32();
      const inner = new Reader(r.str());
      const fxp = new Reader(inner.take(inner.u32()));
      const type = fxp.u8();
      if (type === 1) {
        toClient.push(fxpFrame(new Writer().u8(2).u32(3).bytes()));
        return;
      }
      const id = fxp.u32();
      if (type === 3) {
        toClient.push(
          fxpFrame(
            new Writer()
              .u8(102)
              .u32(id)
              .str(Uint8Array.of(0, 0, 0, 1))
              .bytes(),
          ),
        );
      } else if (type === 6) {
        toClient.push(
          fxpFrame(new Writer().u8(101).u32(id).u32(4).str("disk full").str("en").bytes()),
        );
      } else if (type === 4) {
        handleClosed = true;
        toClient.push(fxpFrame(new Writer().u8(101).u32(id).u32(0).str("").str("en").bytes()));
      }
    },
    async recv() {
      const next = toClient.shift();
      if (!next) {
        throw new Error("unexpected empty queue");
      }
      return next;
    },
  };

  const sftp = await SftpClient.start(wire, () => undefined);
  const infinite = new ReadableStream<Uint8Array>({
    pull(controller) {
      controller.enqueue(new Uint8Array(SFTP_CHUNK));
    },
    cancel() {
      sourceCancelled = true;
    },
  });
  await assert.rejects(() => sftp.put("/full", infinite), /sftp write failed/);
  assert.equal(sourceCancelled, true);
  assert.equal(handleClosed, true);
});

void test("parseOpenSshPrivate unwraps aes128-ctr encrypted ed25519 key", async () => {
  const id = await generateEd25519();
  const check = 0x55_66_77_88;
  const secret = new Writer()
    .u32(check)
    .u32(check)
    .str("ssh-ed25519")
    .str(id.publicRaw)
    .str(new Uint8Array([...new Uint8Array(32).map((_, i) => 255 - i), ...id.publicRaw]))
    .str("aes128")
    .raw(Uint8Array.of(1, 2, 3, 4))
    .bytes();
  const salt = utf8("salt128");
  const material = await bcryptPbkdf(utf8("pass128"), salt, 4, 32);
  const cryptoKey = await crypto.subtle.importKey(
    "raw",
    copyBytes(material.subarray(0, 16)),
    { name: "AES-CTR" },
    false,
    ["encrypt"],
  );
  const enc = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-CTR", counter: copyBytes(material.subarray(16)), length: 128 },
      cryptoKey,
      copyBytes(secret),
    ),
  );
  const blob = new Uint8Array([
    ...utf8("openssh-key-v1\0"),
    ...new Writer()
      .str("aes128-ctr")
      .str("bcrypt")
      .str(new Writer().str(salt).u32(4).bytes())
      .u32(1)
      .str(id.publicBlob)
      .str(enc)
      .bytes(),
  ]);
  const pem = `-----BEGIN OPENSSH PRIVATE KEY-----\n${btoa(String.fromCharCode(...blob))}\n-----END OPENSSH PRIVATE KEY-----`;
  const parsed = await parseOpenSshPrivate(pem, "pass128");
  assert.deepEqual(parsed.publicRaw, id.publicRaw);
});

void test("first_kex_packet_follows skips wrong guessed packet on the wire", async () => {
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  const served = serveOnce(server, {
    username: "ada",
    password: "analyzer",
    host,
    exec: () => ({ stdout: "guessed-ok", code: 0 }),
  });
  // Craft a custom client KEXINIT with first_kex_packet_follows = true and a wrong first kex algo,
  // followed by a bogus guessed KEXDH_INIT that serveOnce must skip.
  const conn = new Conn(client, "client");
  await conn.writeIdent("SSH-2.0-guess-test");
  const serverIdent = await conn.readIdent();
  assert.ok(serverIdent.startsWith("SSH-2.0-"));
  const clientKex = new Writer()
    .u8(MSG.KEXINIT)
    .raw(new Uint8Array(16))
    .names(["diffie-hellman-group14-sha256", "curve25519-sha256", STRICT_CLIENT])
    .names(["ssh-ed25519"])
    .names(["aes128-gcm@openssh.com"])
    .names(["aes128-gcm@openssh.com"])
    .names(["hmac-sha2-256-etm@openssh.com"])
    .names(["hmac-sha2-256-etm@openssh.com"])
    .names(["none"])
    .names(["none"])
    .names([])
    .names([])
    .bool(true)
    .u32(0)
    .bytes();
  await conn.send(clientKex);
  await conn.send(new Writer().u8(MSG.KEXDH_INIT).str(new Uint8Array(16).fill(0xee)).bytes());
  const serverKex = await conn.recv();
  assert.equal(serverKex[0], MSG.KEXINIT);
  const eph = await generateX25519();
  await conn.send(new Writer().u8(MSG.KEXDH_INIT).str(eph.publicRaw).bytes());
  const reply = await conn.recv();
  assert.equal(reply[0], MSG.KEXDH_REPLY);
  await conn.close();
  await served;
});

void test("client handles GLOBAL_REQUEST, CHANNEL_OPEN_FAILURE, and releases busy lock after rejected request", async () => {
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  let sawRequestFailure = false;
  let sawChannelClose = false;

  const peer = (async () => {
    const conn = new Conn(server, "server");
    try {
      await conn.writeIdent("SSH-2.0-custom-peer");
      const clientIdent = await conn.readIdent();
      const clientKex = await conn.recv();
      // This hand-rolled peer speaks X25519 only, so it must not advertise the ML-KEM hybrid.
      const serverKex = buildKexInit(new Uint8Array(16), {
        ...PEER_DEFAULTS,
        kex: PEER_DEFAULTS.kex.filter((k) => k !== "mlkem768x25519-sha256"),
      });
      await conn.send(serverKex);
      const init = new Reader(await conn.recv());
      init.u8();
      const clientPublic = init.str();
      const eph = await generateX25519();
      const { cipherPair, exchangeHash, sharedSecretMpint } = await import("../src/kex.ts");
      const shared = sharedSecretMpint(await x25519Shared(eph.privateKey, clientPublic));
      const hash = await exchangeHash({
        clientIdent,
        serverIdent: "SSH-2.0-custom-peer",
        clientKexInit: clientKex,
        serverKexInit: serverKex,
        hostKey: host.publicBlob,
        clientPublic,
        serverPublic: eph.publicRaw,
        sharedMpint: shared,
      });
      const sig = await signEd25519(host.privateKey, hash);
      await conn.send(
        new Writer().u8(MSG.KEXDH_REPLY).str(host.publicBlob).str(eph.publicRaw).str(sig).bytes(),
      );
      await conn.send(Uint8Array.of(MSG.NEWKEYS));
      await conn.recv();
      conn.resetSeq();
      conn.install(await cipherPair("server", shared, hash, hash, "aes128-gcm@openssh.com", ""));
      await conn.recv(); // SERVICE_REQUEST
      await conn.send(new Writer().u8(MSG.SERVICE_ACCEPT).str("ssh-userauth").bytes());
      await conn.recv(); // USERAUTH_REQUEST
      await conn.send(Uint8Array.of(MSG.USERAUTH_SUCCESS));

      // 1. Send a GLOBAL_REQUEST with wantReply = true before first channel open
      await conn.send(
        new Writer().u8(MSG.GLOBAL_REQUEST).str("keepalive@openssh.com").bool(true).bytes(),
      );
      let next = await conn.recv();
      if (next[0] === MSG.REQUEST_FAILURE) {
        sawRequestFailure = true;
        next = await conn.recv();
      }
      assert.equal(next[0], MSG.CHANNEL_OPEN);
      {
        const r = new Reader(next);
        r.u8();
        r.text();
        const localId = r.u32();
        await conn.send(
          new Writer()
            .u8(MSG.CHANNEL_OPEN_FAILURE)
            .u32(localId)
            .u32(1)
            .str("admin prohibited")
            .str("")
            .bytes(),
        );
        next = await conn.recv();
      }
      if (next[0] === MSG.REQUEST_FAILURE) {
        sawRequestFailure = true;
        next = await conn.recv();
      }
      // 2. Open session #2, reject pty-req so Client must send CHANNEL_CLOSE and release busy lock
      const open2 = new Reader(next);
      assert.equal(open2.u8(), MSG.CHANNEL_OPEN);
      open2.text();
      const localId2 = open2.u32();
      await conn.send(
        new Writer()
          .u8(MSG.CHANNEL_OPEN_CONFIRMATION)
          .u32(localId2)
          .u32(10)
          .u32(65_536)
          .u32(32_768)
          .bytes(),
      );
      const ptyReq = await conn.recv();
      assert.equal(ptyReq[0], MSG.CHANNEL_REQUEST);
      await conn.send(new Writer().u8(MSG.CHANNEL_FAILURE).u32(localId2).bytes());
      const closeMsg = await conn.recv();
      if (closeMsg[0] === MSG.CHANNEL_CLOSE) {
        sawChannelClose = true;
      }

      // 3. Open session #3 and complete an exec cleanly
      const open3 = new Reader(await conn.recv());
      assert.equal(open3.u8(), MSG.CHANNEL_OPEN);
      open3.text();
      const localId3 = open3.u32();
      await conn.send(
        new Writer()
          .u8(MSG.CHANNEL_OPEN_CONFIRMATION)
          .u32(localId3)
          .u32(11)
          .u32(65_536)
          .u32(32_768)
          .bytes(),
      );
      await conn.recv(); // exec request
      await conn.send(new Writer().u8(MSG.CHANNEL_SUCCESS).u32(localId3).bytes());
      await conn.send(
        new Writer().u8(MSG.CHANNEL_DATA).u32(localId3).str(utf8("recovered")).bytes(),
      );
      await conn.send(
        new Writer()
          .u8(MSG.CHANNEL_REQUEST)
          .u32(localId3)
          .str("exit-status")
          .bool(false)
          .u32(0)
          .bytes(),
      );
      await conn.send(new Writer().u8(MSG.CHANNEL_EOF).u32(localId3).bytes());
      await conn.send(new Writer().u8(MSG.CHANNEL_CLOSE).u32(localId3).bytes());
      while (true) {
        const pkt = await conn.recv().catch(() => null);
        if (!pkt || pkt[0] === MSG.DISCONNECT) {
          break;
        }
      }
    } finally {
      await conn.close();
    }
  })();

  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
  });
  await assert.rejects(ssh.directTcp("blocked.internal", 80), /admin prohibited/);
  await assert.rejects(ssh.shell(), /pty-req rejected/);
  const res = await ssh.exec("ok");
  assert.equal(new TextDecoder().decode(res.stdout), "recovered");
  assert.equal(res.code, 0);
  await ssh.close();
  await peer;
  assert.equal(sawRequestFailure, true);
  assert.equal(sawChannelClose, true);
});

void test("execOnSocket connects, runs command, and closes cleanly", async () => {
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  const served = serveOnce(server, {
    username: "ada",
    password: "analyzer",
    host,
    exec: (cmd) => ({ stdout: `echo:${cmd}`, stderr: "e", code: 2 }),
  });
  const res = await execOnSocket(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
    command: "hello",
  });
  assert.deepEqual(res, { stdout: "echo:hello", stderr: "e", code: 2 });
  assert.equal((await served).ok, true);
});

void test("Conn.requeue and requeueAll prepend in order ahead of already-parked packets", async () => {
  const { client, server } = createSocketPair();
  const conn = new Conn(client, "client");
  try {
    conn.requeue(Uint8Array.of(3));
    conn.requeueAll([Uint8Array.of(1), Uint8Array.of(2)]);
    conn.requeue(Uint8Array.of(0));
    assert.deepEqual([...(await conn.recv())], [0]);
    assert.deepEqual([...(await conn.recv())], [1]);
    assert.deepEqual([...(await conn.recv())], [2]);
    assert.deepEqual([...(await conn.recv())], [3]);
  } finally {
    await conn.close();
    await server.close();
  }
});

void test("ByteBuf shrinks after burst drain and clears cleanly", () => {
  const buf = new ByteBuf(4096);
  buf.push(new Uint8Array(64 * 1024));
  assert.ok(buf.capacity >= 64 * 1024);
  buf.consume(64 * 1024);
  assert.equal(buf.length, 0);
  assert.equal(buf.capacity, 0);

  // Trickled appends near capacity still preserve bytes accurately.
  const expected = new Uint8Array(5000);
  for (let i = 0; i < expected.length; i++) {
    expected[i] = i & 0xff;
    buf.push(expected.subarray(i, i + 1));
  }
  assert.deepEqual(buf.peek(), expected);
  buf.clear();
  assert.equal(buf.capacity, 0);
});

void test("pull-driven backpressure holds window until read and allows unread stderr without deadlock", async () => {
  const host = await generateEd25519();
  const trace: Array<TraceEvent> = [];
  const { client, server } = createSocketPair();
  const chunk = 16 * 1024;
  const totalOut = 128 * 1024;
  const served = serveOnce(server, {
    username: "ada",
    password: "analyzer",
    host,
    chunkSize: chunk,
    exec: () => ({ stdout: "O".repeat(totalOut), stderr: "E".repeat(64), code: 0 }),
  });
  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
    trace: (e) => trace.push(e),
  });
  const stream = await ssh.execStream("burst");
  // Wait long enough for the server to fill the initial 64 KiB window.
  await new Promise<void>((resolve) => {
    setTimeout(resolve, 25);
  });
  const adjustsBeforeRead = trace.filter(
    (e) => e.role === "client" && e.dir === "out" && e.msg === MSG.CHANNEL_WINDOW_ADJUST,
  );
  assert.equal(adjustsBeforeRead.length, 0, "must not refill window before consumer pulls");

  // Drain stdout completely WITHOUT reading or cancelling stderr first (stderr < window).
  const out = await readAll(stream.stdout.getReader());
  assert.equal(out.length, totalOut);
  const adjustsAfterRead = trace.filter(
    (e) => e.role === "client" && e.dir === "out" && e.msg === MSG.CHANNEL_WINDOW_ADJUST,
  );
  assert.ok(adjustsAfterRead.length > 0, "must refill window as consumer pulls");
  const err = await readAll(stream.stderr.getReader());
  assert.equal(err.length, 64);
  assert.equal(await stream.code, 0);
  await ssh.close();
  assert.equal((await served).ok, true);
});

void test("full-duplex stdin does not deadlock when stdout is unread, and half-close CHANNEL_EOF works", async () => {
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  let sawStdinEof = false;
  let receivedStdin = 0;

  const peer = (async () => {
    const conn = new Conn(server, "server");
    const { serverInitialKex } = await import("../src/server-rekey.ts");
    try {
      await conn.writeIdent("SSH-2.0-duplex-peer");
      const clientIdent = await conn.readIdent();
      await serverInitialKex({
        conn,
        proposals: PEER_DEFAULTS,
        clientIdent,
        serverIdent: "SSH-2.0-duplex-peer",
        host,
      });
      await conn.recv(); // SERVICE_REQUEST
      await conn.send(new Writer().u8(MSG.SERVICE_ACCEPT).str("ssh-userauth").bytes());
      await conn.recv(); // USERAUTH_REQUEST
      await conn.send(Uint8Array.of(MSG.USERAUTH_SUCCESS));

      const open = new Reader(await conn.recv());
      open.u8();
      open.text();
      const localId = open.u32();
      // Give client a tiny 16-byte remote window so stdin MUST receive CHANNEL_WINDOW_ADJUST.
      await conn.send(
        new Writer()
          .u8(MSG.CHANNEL_OPEN_CONFIRMATION)
          .u32(localId)
          .u32(5)
          .u32(16)
          .u32(32_768)
          .bytes(),
      );
      await conn.recv(); // exec request
      await conn.send(new Writer().u8(MSG.CHANNEL_SUCCESS).u32(localId).bytes());
      // Fill client's entire 64 KiB stdout window immediately (client hasn't read stdout yet).
      await conn.send(
        new Writer()
          .u8(MSG.CHANNEL_DATA)
          .u32(localId)
          .str(new Uint8Array(32 * 1024).fill(1))
          .bytes(),
      );
      await conn.send(
        new Writer()
          .u8(MSG.CHANNEL_DATA)
          .u32(localId)
          .str(new Uint8Array(32 * 1024).fill(2))
          .bytes(),
      );
      // Half-close stdout via CHANNEL_EOF before client finishes writing stdin.
      await conn.send(new Writer().u8(MSG.CHANNEL_EOF).u32(localId).bytes());

      // Now read 64 bytes of stdin by sending CHANNEL_WINDOW_ADJUST chunks.
      while (!sawStdinEof) {
        const pkt = await conn.recv();
        const r = new Reader(pkt);
        const type = r.u8();
        if (type === MSG.CHANNEL_DATA) {
          r.u32();
          const data = r.str();
          receivedStdin += data.length;
          await conn.send(
            new Writer().u8(MSG.CHANNEL_WINDOW_ADJUST).u32(localId).u32(data.length).bytes(),
          );
        } else if (type === MSG.CHANNEL_EOF) {
          sawStdinEof = true;
        }
      }
      await conn.send(
        new Writer()
          .u8(MSG.CHANNEL_REQUEST)
          .u32(localId)
          .str("exit-status")
          .bool(false)
          .u32(9)
          .bytes(),
      );
      await conn.send(new Writer().u8(MSG.CHANNEL_CLOSE).u32(localId).bytes());
      await conn.recv().catch(() => undefined);
    } finally {
      await conn.close();
    }
  })();

  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
  });
  const stream = await ssh.execStream("duplex");
  // Write 64 bytes into stdin (4x larger than remoteWindow=16) BEFORE touching stdout!
  const writer = stream.stdin.getWriter();
  await writer.write(new Uint8Array(64).fill(0x41));
  // Drain stdout — must reach EOF via CHANNEL_EOF even before we close stdin!
  const out = await readAll(stream.stdout.getReader());
  assert.equal(out.length, CHANNEL_WINDOW);
  // Aborting stdin sends CHANNEL_EOF so peer finishes cleanly.
  await writer.abort(new Error("done"));
  assert.equal(await stream.code, 9);
  assert.equal(receivedStdin, 64);
  assert.equal(sawStdinEof, true);
  await ssh.close();
  await peer;
});

void test("channel rejects peer exceeding advertised local window", async () => {
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  const peer = (async () => {
    const conn = new Conn(server, "server");
    const { serverInitialKex } = await import("../src/server-rekey.ts");
    try {
      await conn.writeIdent("SSH-2.0-overrun-peer");
      const clientIdent = await conn.readIdent();
      await serverInitialKex({
        conn,
        proposals: PEER_DEFAULTS,
        clientIdent,
        serverIdent: "SSH-2.0-overrun-peer",
        host,
      });
      await conn.recv();
      await conn.send(new Writer().u8(MSG.SERVICE_ACCEPT).str("ssh-userauth").bytes());
      await conn.recv();
      await conn.send(Uint8Array.of(MSG.USERAUTH_SUCCESS));
      const open = new Reader(await conn.recv());
      open.u8();
      open.text();
      const localId = open.u32();
      await conn.send(
        new Writer()
          .u8(MSG.CHANNEL_OPEN_CONFIRMATION)
          .u32(localId)
          .u32(1)
          .u32(65_536)
          .u32(32_768)
          .bytes(),
      );
      await conn.recv(); // exec
      // Client requested a 1024-byte initialWindow; send 2048 bytes to violate it.
      await conn.send(
        new Writer().u8(MSG.CHANNEL_DATA).u32(localId).str(new Uint8Array(2048)).bytes(),
      );
    } catch {
      /* client disconnected */
    } finally {
      await conn.close();
    }
  })();

  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
  });
  await assert.rejects(ssh.exec("boom", { initialWindow: 1024 }), /channel window exceeded/);
  await ssh.close();
  await peer;
});

void test("cancelling idle execStream sends CHANNEL_CLOSE immediately", async () => {
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  let sawClose = false;
  const peer = (async () => {
    const conn = new Conn(server, "server");
    const { serverInitialKex } = await import("../src/server-rekey.ts");
    try {
      await conn.writeIdent("SSH-2.0-idle-peer");
      const clientIdent = await conn.readIdent();
      await serverInitialKex({
        conn,
        proposals: PEER_DEFAULTS,
        clientIdent,
        serverIdent: "SSH-2.0-idle-peer",
        host,
      });
      await conn.recv();
      await conn.send(new Writer().u8(MSG.SERVICE_ACCEPT).str("ssh-userauth").bytes());
      await conn.recv();
      await conn.send(Uint8Array.of(MSG.USERAUTH_SUCCESS));
      const open = new Reader(await conn.recv());
      open.u8();
      open.text();
      const localId = open.u32();
      await conn.send(
        new Writer()
          .u8(MSG.CHANNEL_OPEN_CONFIRMATION)
          .u32(localId)
          .u32(1)
          .u32(65_536)
          .u32(32_768)
          .bytes(),
      );
      await conn.recv(); // exec request
      await conn.send(new Writer().u8(MSG.CHANNEL_SUCCESS).u32(localId).bytes());
      // Stay silent until client cancels and sends CHANNEL_CLOSE.
      while (true) {
        const pkt = await conn.recv();
        if (pkt[0] === MSG.CHANNEL_CLOSE) {
          sawClose = true;
          await conn.send(new Writer().u8(MSG.CHANNEL_CLOSE).u32(localId).bytes());
          break;
        }
      }
    } finally {
      await conn.close();
    }
  })();

  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
  });
  const stream = await ssh.execStream("tail -f /dev/null");
  await Promise.all([stream.stdout.cancel(), stream.stderr.cancel()]);
  await stream.code;
  assert.equal(sawClose, true);
  await ssh.close();
  await peer;
});

void test("directTcp returns SshSocket usable for ProxyJump (SSH inside SSH)", async () => {
  const bastionHost = await generateEd25519();
  const targetHost = await generateEd25519();
  const outerPair = createSocketPair();
  const innerPair = createSocketPair();

  const targetServed = serveOnce(innerPair.server, {
    username: "bob",
    password: "secret",
    host: targetHost,
    exec: (cmd) => ({ stdout: `target:${cmd}`, code: 0 }),
  });
  const bastionServed = serveOnce(outerPair.server, {
    username: "ada",
    password: "analyzer",
    host: bastionHost,
    dial: () => innerPair.client,
  });

  const bastion = await Client.connect(outerPair.client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
  });
  const tunnel = await bastion.directTcp("internal.example", 22);
  const target = await Client.connect(tunnel, {
    username: "bob",
    password: "secret",
    hostKey: () => true,
  });
  const res = await target.exec("hostname");
  assert.equal(new TextDecoder().decode(res.stdout), "target:hostname");
  assert.equal(res.code, 0);
  await target.close();
  await bastion.close();
  assert.equal((await targetServed).ok, true);
  assert.equal((await bastionServed).ok, true);
});

void test("shell.resize sends window-change channel request", async () => {
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  const resizes: Array<{ columns: number; rows: number }> = [];
  const served = serveOnce(server, {
    username: "ada",
    password: "analyzer",
    host,
    onResize: (size) => resizes.push(size),
  });
  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
  });
  const sh = await ssh.shell({ columns: 80, rows: 24 });
  await sh.resize(132, 43);
  const writer = sh.stdin.getWriter();
  await writer.close();
  await readAll(sh.stdout.getReader());
  await sh.stderr.cancel();
  assert.equal(await sh.code, 0);
  await ssh.close();
  assert.equal((await served).ok, true);
  assert.deepEqual(resizes, [{ columns: 132, rows: 43 }]);
});

void test("exec and execOnSocket enforce maxOutputBytes", async () => {
  const host = await generateEd25519();
  const pair1 = createSocketPair();
  const served1 = serveOnce(pair1.server, {
    username: "ada",
    password: "analyzer",
    host,
    exec: () => ({ stdout: "x".repeat(4096), code: 0 }),
  });
  const ssh = await Client.connect(pair1.client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
  });
  await assert.rejects(ssh.exec("big", { maxOutputBytes: 1024 }), /exceeded limit/);
  await ssh.close();
  await served1.catch(() => undefined);

  const pair2 = createSocketPair();
  const served2 = serveOnce(pair2.server, {
    username: "ada",
    password: "analyzer",
    host,
    exec: () => ({ stdout: "y".repeat(4096), code: 0 }),
  });
  await assert.rejects(
    execOnSocket(pair2.client, {
      username: "ada",
      password: "analyzer",
      hostKey: () => true,
      command: "big",
      maxOutputBytes: 1024,
    }),
    /exceeded limit/,
  );
  await served2.catch(() => undefined);
});

void test("Client.connect supports timeoutMs and empty string password, and handles rejected socket.closed", async () => {
  let rejectClosed!: (err: Error) => void;
  const closed = new Promise<void>((_, reject) => {
    rejectClosed = reject;
  });
  const stalledSocket = {
    readable: new ReadableStream<Uint8Array>(),
    writable: new WritableStream<Uint8Array>(),
    closed,
    close: () => {
      rejectClosed(new Error("tcp reset"));
    },
  };
  await assert.rejects(
    Client.connect(stalledSocket, {
      username: "ada",
      password: "analyzer",
      hostKey: () => true,
      timeoutMs: 25,
    }),
    /timed out/,
  );

  // Empty string password should be allowed when explicitly provided.
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  const served = serveOnce(server, {
    username: "ada",
    password: "",
    host,
    exec: () => ({ stdout: "empty-ok", code: 0 }),
  });
  const ssh = await Client.connect(client, {
    username: "ada",
    password: "",
    hostKey: () => true,
  });
  const res = await ssh.exec("id");
  assert.equal(new TextDecoder().decode(res.stdout), "empty-ok");
  await ssh.close();
  assert.equal((await served).ok, true);
});

void test("Client.close does not hang when underlying socket write is stalled", async () => {
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  let stallWrites = false;
  let closedCalled = false;
  const rawWriter = client.writable.getWriter();
  const wrappedClient = {
    readable: client.readable,
    writable: new WritableStream<Uint8Array>({
      write(chunk) {
        if (stallWrites) {
          return new Promise<void>(() => {
            /* intentionally stalled */
          });
        }
        return rawWriter.write(chunk);
      },
      close() {
        return rawWriter.close();
      },
      abort(reason) {
        return rawWriter.abort(reason).catch(() => undefined);
      },
    }),
    closed: client.closed,
    close: () => {
      closedCalled = true;
      return client.close();
    },
  };
  const served = serveOnce(server, { username: "ada", password: "analyzer", host });
  const ssh = await Client.connect(wrappedClient, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
  });
  const sh = await ssh.shell();
  stallWrites = true;
  const writer = sh.stdin.getWriter();
  const stuckWrite = writer.write(utf8("blocked"));
  void stuckWrite.catch(() => undefined);
  const t0 = performance.now();
  await ssh.close({ timeoutMs: 30 });
  assert.ok(performance.now() - t0 < 500, "close must not hang on stalled write");
  assert.equal(closedCalled, true);
  await server.close();
  await served.catch(() => undefined);
});

void test("rekey skips redundant hostKey callback by default and calls it with verifyHostKeyOnRekey", async () => {
  const host = await generateEd25519();
  for (const verifyHostKeyOnRekey of [false, true]) {
    const { client, server } = createSocketPair();
    let calls = 0;
    const served = serveOnce(server, {
      username: "ada",
      password: "analyzer",
      host,
      exec: () => ({ stdout: "x".repeat(4000), code: 0 }),
    });
    const ssh = await Client.connect(client, {
      username: "ada",
      password: "analyzer",
      rekeyAfter: 1024,
      verifyHostKeyOnRekey,
      hostKey: () => {
        calls += 1;
        return true;
      },
    });
    await ssh.exec("cat");
    await ssh.close();
    await served;
    assert.equal(calls, verifyHostKeyOnRekey ? 2 : 1);
  }
});

void test("SftpClient supports concurrent ops, coalesces tiny writes, slow-starts tiny reads, and handles zero initial window", async () => {
  const toClient: Array<Uint8Array> = [];
  let writePackets = 0;
  let readPackets = 0;
  const stored = new Map<string, Uint8Array>();

  const wire = {
    localId: 0,
    remoteId: 1,
    remoteWindow: 0, // Zero initial window — legal per RFC 4254!
    remotePacket: 32 * 1024,
    async send(pkt: Uint8Array) {
      const r = new Reader(pkt);
      if (r.u8() !== MSG.CHANNEL_DATA) {
        return;
      }
      r.u32();
      const inner = new Reader(r.str());
      const fxp = new Reader(inner.take(inner.u32()));
      const type = fxp.u8();
      if (type === 1) {
        toClient.push(fxpFrame(new Writer().u8(2).u32(3).bytes()));
        return;
      }
      const id = fxp.u32();
      if (type === 3) {
        toClient.push(
          fxpFrame(
            new Writer()
              .u8(102)
              .u32(id)
              .str(Uint8Array.of(0, 0, 0, 1))
              .bytes(),
          ),
        );
      } else if (type === 6) {
        writePackets += 1;
        fxp.str();
        const off = fxp.u64();
        const data = fxp.str();
        const cur = stored.get("/f") ?? new Uint8Array(0);
        const next = new Uint8Array(Math.max(cur.length, off + data.length));
        next.set(cur);
        next.set(data, off);
        stored.set("/f", next);
        toClient.push(fxpFrame(new Writer().u8(101).u32(id).u32(0).str("").str("en").bytes()));
      } else if (type === 5) {
        readPackets += 1;
        fxp.str();
        const off = fxp.u64();
        const file = utf8("tiny");
        if (off >= file.length) {
          toClient.push(fxpFrame(new Writer().u8(101).u32(id).u32(1).str("eof").str("en").bytes()));
        } else {
          toClient.push(fxpFrame(new Writer().u8(103).u32(id).str(file.subarray(off)).bytes()));
        }
      } else if (type === 4) {
        toClient.push(fxpFrame(new Writer().u8(101).u32(id).u32(0).str("").str("en").bytes()));
      }
    },
    async recv() {
      const next = toClient.shift();
      if (!next) {
        throw new Error("unexpected empty queue");
      }
      return next;
    },
  };
  // Push CHANNEL_WINDOW_ADJUST so start() proceeds after seeing remoteWindow=0.
  toClient.push(
    new Writer()
      .u8(MSG.CHANNEL_WINDOW_ADJUST)
      .u32(0)
      .u32(1024 * 1024)
      .bytes(),
  );
  const sftp = await SftpClient.start(wire, () => undefined);

  // Coalesce 64 x 1 KiB chunks into 2 FXP_WRITE packets (64 KiB / 32,512 B = 3).
  const payload = new Uint8Array(64 * 1024).fill(0x55);
  await sftp.put("/f", fromBytes(payload, 1024));
  assert.deepEqual(stored.get("/f"), payload);
  assert.equal(writePackets, Math.ceil(payload.length / SFTP_CHUNK));

  // Slow-start: tiny 4-byte file only sends 2 FXP_READ requests (initial + EOF probe), not 9.
  const stream = await sftp.get("/tiny");
  // Concurrent op while stream is active succeeds without blocking or rejecting.
  const other = await sftp.get("/other");
  const [data, otherData] = await Promise.all([
    readAll(stream.getReader()),
    readAll(other.getReader()),
  ]);
  assert.deepEqual(data, utf8("tiny"));
  assert.deepEqual(otherData, utf8("tiny"));
  assert.equal(readPackets, 4);
});

void test("sftpGetOnSocket shuts down before closing stream and skips draining on cancel", async () => {
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  let socketClosed = false;
  const wrapped = {
    ...client,
    close: async () => {
      socketClosed = true;
      await client.close();
    },
  };
  const body = new Uint8Array(40 * 1024).fill(0x3c);
  const served = serveOnce(server, {
    username: "ada",
    password: "analyzer",
    host,
    files: { "/data.bin": body },
  });
  const stream = await sftpGetOnSocket(wrapped, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
    path: "/data.bin",
  });
  const reader = stream.getReader();
  const parts: Array<Uint8Array> = [];
  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      // Shutdown must have completed BEFORE done: true is observed!
      assert.equal(socketClosed, true);
      break;
    }
    parts.push(value);
  }
  assert.deepEqual(concatBytes(parts), body);
  await served;

  // Cancel mid-stream closes socket promptly without draining remaining reads.
  const pair2 = createSocketPair();
  let closed2 = false;
  const wrapped2 = {
    ...pair2.client,
    close: async () => {
      closed2 = true;
      await pair2.client.close();
    },
  };
  const served2 = serveOnce(pair2.server, {
    username: "ada",
    password: "analyzer",
    host,
    files: { "/big.bin": new Uint8Array(256 * 1024).fill(0x77) },
  });
  const stream2 = await sftpGetOnSocket(wrapped2, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
    path: "/big.bin",
  });
  const reader2 = stream2.getReader();
  const first = await reader2.read();
  assert.equal(first.done, false);
  await reader2.cancel();
  assert.equal(closed2, true);
  await served2;
});

void test("createShellBridge resets automatically when socket closes, and createSocketPair enforces backpressure", async () => {
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  const served = serveOnce(server, { username: "ada", password: "analyzer", host });
  const bridge = createShellBridge();
  await bridge.attachSocket(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
  });
  assert.ok(bridge.client);
  await server.close();
  await bridge.client.closed;
  await Promise.resolve();
  assert.equal(bridge.client, null);
  assert.equal(bridge.socket, null);
  await served.catch(() => undefined);

  // Backpressure test on createSocketPair with highWaterMark = 1.
  const tight = createSocketPair({ highWaterMark: 1 });
  const w = tight.client.writable.getWriter();
  const r = tight.server.readable.getReader();
  await w.write(Uint8Array.of(1));
  let secondDone = false;
  const p2 = w.write(Uint8Array.of(2)).then(() => {
    secondDone = true;
  });
  await new Promise<void>((resolve) => {
    setTimeout(resolve, 10);
  });
  assert.equal(secondDone, false, "write must wait when readable queue hits highWaterMark");
  assert.deepEqual((await r.read()).value, Uint8Array.of(1));
  await p2;
  assert.equal(secondDone, true);
  assert.deepEqual((await r.read()).value, Uint8Array.of(2));
  w.releaseLock();
  r.releaseLock();
  await tight.client.close();
  await tight.server.close();
});

void test("package entrypoints separate testing helpers, respect bcrypt maxRounds, and load cloudflare:sockets on first dial", async () => {
  const prod = await import("../src/index.ts");
  assert.equal("serveOnce" in prod, false);
  assert.equal("createSocketPair" in prod, false);
  assert.equal("OPENSSH_99" in prod, false);
  assert.equal(typeof prod.Client, "function");
  assert.equal(typeof prod.openTcp, "function");

  const cf = await import("../src/cloudflare.ts");
  assert.equal(typeof cf.openTcp, "function");
  await assert.rejects(cf.openTcp("example.com"), /unavailable/);

  const testing = await import("../src/testing.ts");
  assert.equal(typeof testing.serveOnce, "function");
  assert.equal(typeof testing.createSocketPair, "function");

  // Default maxRounds cap is 128; custom lower cap is enforced.
  await assert.rejects(bcryptPbkdf(utf8("p"), utf8("s"), 200, 32), /rounds out of range/);
  await assert.rejects(
    bcryptPbkdf(utf8("p"), utf8("s"), 8, 32, { maxRounds: 4 }),
    /rounds out of range/,
  );

  // socket.ts dynamically imports cloudflare:sockets (no static import or export condition), and keys.ts lazy-loads bcrypt.
  const { readFileSync } = await import("node:fs");
  const { join } = await import("node:path");
  const socketSrc = readFileSync(join(import.meta.dirname, "../src/socket.ts"), "utf8");
  assert.equal(/^import (?!type ).*cloudflare:sockets/m.test(socketSrc), false);
  assert.match(socketSrc, /import\("cloudflare:sockets"\)/);
  await assert.rejects(
    () => prod.openTcp("example.com"),
    /cloudflare:sockets connect is unavailable/,
  );
  const keysSrc = readFileSync(join(import.meta.dirname, "../src/keys.ts"), "utf8");
  assert.equal(/^import .*bcrypt/m.test(keysSrc), false);
  assert.match(keysSrc, /await import\("\.\/bcrypt\.ts"\)/);
});

void test("rekey enforces maxRekeyHeldBytes and Response streams pull-driven execStream stdout", async () => {
  const host = await generateEd25519();
  // Verify Response() works smoothly with highWaterMark: 0 WindowStream.
  const pair1 = createSocketPair();
  const served1 = serveOnce(pair1.server, {
    username: "ada",
    password: "analyzer",
    host,
    chunkSize: 1024,
    exec: () => ({ stdout: "R".repeat(80 * 1024), code: 0 }),
  });
  const ssh1 = await Client.connect(pair1.client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
  });
  const stream = await ssh1.execStream("resp");
  const text = await new Response(stream.stdout).text();
  await stream.stderr.cancel();
  assert.equal(text.length, 80 * 1024);
  assert.equal(await stream.code, 0);
  await ssh1.close();
  assert.equal((await served1).ok, true);

  // Verify maxRekeyHeldBytes rejects excessive queued packets during client-initiated rekey.
  const pair2 = createSocketPair();
  const peer = (async () => {
    const conn = new Conn(pair2.server, "server");
    const { serverInitialKex } = await import("../src/server-rekey.ts");
    try {
      await conn.writeIdent("SSH-2.0-flood-peer");
      const clientIdent = await conn.readIdent();
      await serverInitialKex({
        conn,
        proposals: PEER_DEFAULTS,
        clientIdent,
        serverIdent: "SSH-2.0-flood-peer",
        host,
      });
      await conn.recv();
      await conn.send(new Writer().u8(MSG.SERVICE_ACCEPT).str("ssh-userauth").bytes());
      await conn.recv();
      await conn.send(Uint8Array.of(MSG.USERAUTH_SUCCESS));
      const open = new Reader(await conn.recv());
      open.u8();
      open.text();
      const localId = open.u32();
      await conn.send(
        new Writer()
          .u8(MSG.CHANNEL_OPEN_CONFIRMATION)
          .u32(localId)
          .u32(1)
          .u32(65_536)
          .u32(32_768)
          .bytes(),
      );
      await conn.recv(); // exec
      // First chunk triggers rekeyAfter (512 bytes); next two exceed maxRekeyHeldBytes (1024 bytes).
      await conn.send(
        new Writer().u8(MSG.CHANNEL_DATA).u32(localId).str(new Uint8Array(600)).bytes(),
      );
      await conn.send(
        new Writer().u8(MSG.CHANNEL_DATA).u32(localId).str(new Uint8Array(800)).bytes(),
      );
      await conn.send(
        new Writer().u8(MSG.CHANNEL_DATA).u32(localId).str(new Uint8Array(800)).bytes(),
      );
    } catch {
      /* client disconnected */
    } finally {
      await conn.close();
    }
  })();

  const ssh2 = await Client.connect(pair2.client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
    rekeyAfter: 512,
    maxRekeyHeldBytes: 1024,
  });
  await assert.rejects(ssh2.exec("flood"), /too many queued bytes during rekey/);
  await ssh2.close();
  await peer;
});

/** An offer like CIPO's SFTP server: RSA host key only, aes-ctr only, plain hmac-sha2, strict kex. */
const RSA_CTR_SERVER = proposalsWith(
  {
    hostKey: ["rsa-sha2-512", "rsa-sha2-256"],
    cipherC2S: ["aes128-ctr", "aes192-ctr", "aes256-ctr"],
    cipherS2C: ["aes128-ctr", "aes192-ctr", "aes256-ctr"],
    macC2S: ["hmac-sha2-256", "hmac-sha2-512"],
    macS2C: ["hmac-sha2-256", "hmac-sha2-512"],
  },
  OPENSSH_99,
);

void test("negotiation reaches an RSA-only, aes-ctr, plain hmac-sha2 server", () => {
  const neg = negotiate(CLIENT_DEFAULTS, RSA_CTR_SERVER);
  assert.equal(neg.hostKey, "rsa-sha2-512");
  assert.equal(neg.cipherC2S, "aes128-ctr");
  assert.equal(neg.macC2S, "hmac-sha2-256");
  assert.equal(neg.strictKex, true);
  assert.doesNotThrow(() => assertWired(neg));
  const loose = negotiate(proposalsWith({ kex: ["curve25519-sha256"] }), RSA_CTR_SERVER);
  assert.throws(() => assertWired(loose), /strict kex/);
  const etm = negotiate(
    CLIENT_DEFAULTS,
    proposalsWith({ cipherC2S: ["aes128-ctr"], cipherS2C: ["aes128-ctr"] }, OPENSSH_99),
  );
  assert.equal(etm.macC2S, "hmac-sha2-256-etm@openssh.com");
});

void test("aes-ctr round-trips and rejects tampering under every wired MAC", async () => {
  const iv = new Uint8Array(16).fill(7);
  for (const name of [
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com",
    "hmac-sha2-256",
    "hmac-sha2-512",
  ]) {
    const spec = ctrMac(name);
    assert.ok(spec, name);
    const make = async () =>
      new AesCtrCipher(
        await importAesCtr(new Uint8Array(16).fill(5)),
        await importHmac(new Uint8Array(spec.size).fill(6), spec.hash),
        iv,
        spec,
      );
    const enc = await make();
    const dec = await make();
    // Several packets of varied length keep both counters in step.
    for (const [seq, len] of [0, 1, 15, 16, 17, 4000].entries()) {
      const payload = new Uint8Array(len).map((_, i) => (i * 31 + seq) & 0xff);
      const wire = await enc.seal(payload, seq);
      assert.equal(await dec.open(wire.subarray(0, dec.headLen - 1), seq), null, name);
      assert.equal(await dec.frameTotal(wire), wire.length, name);
      assert.equal(await dec.open(wire.subarray(0, wire.length - 1), seq), null, name);
      const opened = await dec.open(wire, seq);
      assert.deepEqual(opened?.payload, payload, name);
      assert.equal(opened?.total, wire.length, name);
    }
    const wire = await enc.seal(new Uint8Array(64).fill(0x2a), 9);
    const tampered = wire.slice();
    tampered[20] ^= 0xff;
    await assert.rejects(() => dec.open(tampered, 9), /mac failed/, name);
    await assert.rejects(() => dec.open(wire, 10), /mac failed/, name);
    // Tampering in the first block (after caching the original head) must also fail.
    const headTampered = wire.slice();
    headTampered[8] ^= 0xff;
    await assert.rejects(() => dec.open(headTampered, 9), /mac failed/, name);
  }
});

function fromBase64Url(value: string | undefined): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob((value ?? "").replaceAll("-", "+").replaceAll("_", "/")), (c) =>
    c.charCodeAt(0),
  );
}

async function rsaHost(bits: number, hash: "SHA-256" | "SHA-512") {
  const pair = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: bits,
      publicExponent: Uint8Array.of(1, 0, 1),
      hash,
    },
    true,
    ["sign", "verify"],
  );
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const blob = new Writer()
    .str("ssh-rsa")
    .mpint(fromBase64Url(jwk.e))
    .mpint(fromBase64Url(jwk.n))
    .bytes();
  const sign = async (algo: string, data: Uint8Array<ArrayBuffer>) =>
    new Writer()
      .str(algo)
      .str(new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", pair.privateKey, data)))
      .bytes();
  return { blob, sign };
}

void test("rsa-sha2 host signatures verify and refuse SHA-1, mismatched names and small keys", async () => {
  const data = utf8("exchange hash");
  const h512 = await rsaHost(2048, "SHA-512");
  assert.equal(
    await verifyHostSignature(
      "rsa-sha2-512",
      h512.blob,
      await h512.sign("rsa-sha2-512", data),
      data,
    ),
    true,
  );
  assert.equal(
    await verifyHostSignature(
      "rsa-sha2-512",
      h512.blob,
      await h512.sign("rsa-sha2-512", data),
      utf8("other"),
    ),
    false,
  );
  // The signature names a different algorithm than the one negotiated.
  assert.equal(
    await verifyHostSignature(
      "rsa-sha2-512",
      h512.blob,
      await h512.sign("rsa-sha2-256", data),
      data,
    ),
    false,
  );
  assert.equal(
    await verifyHostSignature("rsa-sha2-512", h512.blob, await h512.sign("ssh-rsa", data), data),
    false,
  );
  await assert.rejects(
    verifyHostSignature("ssh-rsa", h512.blob, new Uint8Array(0), data),
    /not wired/,
  );

  const h256 = await rsaHost(2048, "SHA-256");
  assert.equal(
    await verifyHostSignature(
      "rsa-sha2-256",
      h256.blob,
      await h256.sign("rsa-sha2-256", data),
      data,
    ),
    true,
  );

  const small = await rsaHost(1024, "SHA-512");
  await assert.rejects(
    verifyHostSignature("rsa-sha2-512", small.blob, await small.sign("rsa-sha2-512", data), data),
    /1024 bits/,
  );

  const badExp = new Writer()
    .str("ssh-rsa")
    .mpint(Uint8Array.of(1))
    .mpint(new Uint8Array(256).fill(0xff))
    .bytes();
  await assert.rejects(
    verifyHostSignature("rsa-sha2-512", badExp, new Uint8Array(0), data),
    /bad rsa public key/,
  );

  const ed = await generateEd25519();
  await assert.rejects(
    verifyHostSignature("rsa-sha2-512", ed.publicBlob, new Uint8Array(0), data),
    /does not match/,
  );
  assert.match(await fingerprint(h512.blob), /^SHA256:[A-Za-z0-9+/]{43}$/);
});

void test("sftp list reads a directory with attributes and closes its handle", async () => {
  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  const files = {
    "/data/a.zip": new Uint8Array(7),
    "/data/b.zip": new Uint8Array(70_000),
    "/data/sub/c.zip": new Uint8Array(1),
    "/other.txt": new Uint8Array(3),
  } satisfies Record<string, Uint8Array>;
  const served = serveOnce(server, { username: "ada", password: "analyzer", host, files });
  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
  });
  let listed: Array<unknown> = [];
  let root: Array<string> = [];
  let afterList = 0;
  try {
    const sftp = await ssh.sftp();
    listed = await sftp.list("/data/");
    root = (await sftp.list("/")).map((entry) => entry.filename);
    await assert.rejects(() => sftp.list("/data/", { maxEntries: 1 }), /exceeded 1 entries/);
    // The handle is closed and the client is free for the next operation.
    const reader = (await sftp.get("/data/a.zip")).getReader();
    while (!(await reader.read()).done) {
      afterList += 1;
    }
  } finally {
    await ssh.close().catch(() => undefined);
    await served.catch(() => undefined);
  }
  assert.deepEqual(listed, [
    { filename: "a.zip", longname: "a.zip", attrs: { size: 7, permissions: 0o10_0644 } },
    { filename: "b.zip", longname: "b.zip", attrs: { size: 70_000, permissions: 0o10_0644 } },
  ]);
  assert.deepEqual(root, ["other.txt"]);
  assert.equal(afterList, 1);
});

void test("sftp NAME parsing reads every ATTRS field and refuses impossible counts", () => {
  const w = new Writer().u8(104).u32(5).u32(1).str("f").str("-rw f");
  w.u32(0x80_00_00_0f)
    .u64(2 ** 40)
    .u32(1)
    .u32(2)
    .u32(0o10_0600)
    .u32(3)
    .u32(4);
  w.u32(1).str("ext@x").str("v");
  assert.deepEqual(parseFxp(w.bytes()).entries, [
    {
      filename: "f",
      longname: "-rw f",
      attrs: { size: 2 ** 40, uid: 1, gid: 2, permissions: 0o10_0600, atime: 3, mtime: 4 },
    },
  ]);
  assert.throws(() => parseFxp(new Writer().u8(104).u32(5).u32(1_000_000).bytes()), /name count/);
});

void test("sftp metadata, path, handle I/O, ranges, helpers, extensions, and concurrency", async () => {
  // stringToFlags / flagsToString / SftpFileStats predicates
  assert.equal(stringToFlags("r"), FXF.READ);
  assert.equal(stringToFlags("w"), FXF.WRITE | FXF.CREAT | FXF.TRUNC);
  assert.equal(stringToFlags("wx"), FXF.WRITE | FXF.CREAT | FXF.TRUNC | FXF.EXCL);
  assert.equal(stringToFlags("a+"), FXF.READ | FXF.WRITE | FXF.CREAT | FXF.APPEND);
  assert.equal(stringToFlags("bogus"), null);
  assert.equal(flagsToString(FXF.READ | FXF.WRITE), "r+");
  assert.equal(flagsToString(0x99_99), null);

  assert.equal(new SftpFileStats({ permissions: 0o10_0644 }).isFile(), true);
  assert.equal(new SftpFileStats({ permissions: 0o04_0755 }).isDirectory(), true);
  assert.equal(new SftpFileStats({ permissions: 0o12_0777 }).isSymbolicLink(), true);
  assert.equal(new SftpFileStats({ permissions: 0o06_0600 }).isBlockDevice(), true);
  assert.equal(new SftpFileStats({ permissions: 0o02_0600 }).isCharacterDevice(), true);
  assert.equal(new SftpFileStats({ permissions: 0o01_0644 }).isFIFO(), true);
  assert.equal(new SftpFileStats({ permissions: 0o14_0755 }).isSocket(), true);

  const host = await generateEd25519();
  const { client, server } = createSocketPair();
  const files = {
    "/hello.txt": utf8("0123456789abcdef"),
  } satisfies Record<string, Uint8Array>;
  const served = serveOnce(server, { username: "ada", password: "analyzer", host, files });
  const ssh = await Client.connect(client, {
    username: "ada",
    password: "analyzer",
    hostKey: () => true,
  });
  try {
    const sftp = await ssh.sftp();
    assert.equal(sftp.version, 3);
    assert.equal(sftp.extensions.get("posix-rename@openssh.com"), "1");
    assert.equal(sftp.extensions.get("statvfs@openssh.com"), "2");

    // stat, exists, chmod, chown, utimes
    assert.equal(await sftp.exists("/hello.txt"), true);
    assert.equal(await sftp.exists("/missing.txt"), false);
    const st = await sftp.stat("/hello.txt");
    assert.equal(st.isFile(), true);
    assert.equal(st.size, 16);

    await sftp.chmod("/hello.txt", "0600");
    await sftp.chown("/hello.txt", 1000, 1001);
    await sftp.utimes("/hello.txt", new Date(1_700_000_000_000), 1_700_000_500);
    const st2 = await sftp.stat("/hello.txt");
    assert.equal((st2.permissions ?? 0) & 0o777, 0o600);
    assert.equal(st2.uid, 1000);
    assert.equal(st2.gid, 1001);
    assert.equal(st2.atime, 1_700_000_000);
    assert.equal(st2.mtime, 1_700_000_500);

    // range get, readFile + maxBytes, writeFile, appendFile
    const sliceStream = await sftp.get("/hello.txt", { start: 4, end: 9 });
    assert.deepEqual(await readAll(sliceStream.getReader()), utf8("456789"));
    const emptyRange = await sftp.get("/hello.txt", { start: 10, end: 5 });
    assert.deepEqual(await readAll(emptyRange.getReader()), new Uint8Array(0));
    assert.deepEqual(await sftp.readFile("/hello.txt", { start: 2, end: 5 }), utf8("2345"));
    await assert.rejects(() => sftp.readFile("/hello.txt", { maxBytes: 4 }), /exceeded limit/);

    await sftp.writeFile("/note.txt", "hello", { attrs: { mode: 0o640 } });
    await sftp.appendFile("/note.txt", " world");
    assert.deepEqual(await sftp.readFile("/note.txt"), utf8("hello world"));
    const noteStat = await sftp.stat("/note.txt");
    assert.equal((noteStat.permissions ?? 0) & 0o777, 0o640);

    // Low-level handle I/O + fstat/fchmod/fchown/futimes + fsync + fstatvfs
    const handle = await sftp.open("/note.txt", "r+");
    try {
      const part = await sftp.read(handle, 6, 5);
      assert.deepEqual(part, utf8("world"));
      assert.equal(await sftp.read(handle, 100, 5), null);
      await sftp.write(handle, utf8("W"), 6);
      await sftp.fchmod(handle, 0o644);
      await sftp.fchown(handle, 500, 501);
      await sftp.futimes(handle, 100, 200);
      await sftp.fsync(handle);
      const fst = await sftp.fstat(handle);
      assert.equal(fst.uid, 500);
      assert.equal(fst.gid, 501);
      assert.equal(fst.atime, 100);
      assert.equal(fst.mtime, 200);
      const fv = await sftp.fstatvfs(handle);
      assert.equal(fv.bsize, 4096n);
      assert.equal(fv.fsid, 0x12_34_56_78_9a_bc_de_f0n);
    } finally {
      await sftp.closeHandle(handle);
    }
    assert.deepEqual(await sftp.readFile("/note.txt"), utf8("hello World"));

    // Exclusive create fails when file exists
    await assert.rejects(
      () => sftp.open("/note.txt", "wx"),
      (err: unknown) => err instanceof SshError && err.code === FX.FAILURE,
    );

    // mkdir, rmdir, opendir/readdir, rename, posixRename, unlink
    await sftp.mkdir("/dir", { attrs: { mode: 0o700 } });
    const dirStat = await sftp.stat("/dir");
    assert.equal(dirStat.isDirectory(), true);
    assert.equal((dirStat.permissions ?? 0) & 0o777, 0o700);
    await sftp.rmdir("/dir");
    assert.equal(await sftp.exists("/dir"), false);

    const dh = await sftp.opendir("/");
    const batch = await sftp.readdir(dh);
    assert.ok(batch && batch.some((e) => e.filename === "note.txt"));
    assert.equal(await sftp.readdir(dh), null);
    await sftp.closeHandle(dh);

    await sftp.rename("/note.txt", "/note2.txt");
    assert.equal(await sftp.exists("/note.txt"), false);
    assert.equal(await sftp.exists("/note2.txt"), true);

    // symlink, readlink, lstat, lsetstat, realpath
    await sftp.symlink("/note2.txt", "/link.txt");
    assert.equal(await sftp.readlink("/link.txt"), "/note2.txt");
    const lst = await sftp.lstat("/link.txt");
    assert.equal(lst.isSymbolicLink(), true);
    await sftp.lsetstat("/link.txt", { uid: 42, gid: 43 });
    assert.equal((await sftp.lstat("/link.txt")).uid, 42);
    assert.equal(await sftp.realpath("/sub/../link.txt"), "/note2.txt");
    await sftp.unlink("/link.txt");
    assert.equal(await sftp.exists("/link.txt"), false);

    // OpenSSH extensions: posixRename (overwrites), hardlink, statvfs, expandPath, copyData, limits
    await sftp.writeFile("/dst.txt", "old");
    await sftp.posixRename("/note2.txt", "/dst.txt");
    assert.deepEqual(await sftp.readFile("/dst.txt"), utf8("hello World"));

    await sftp.hardlink("/dst.txt", "/hard.txt");
    assert.deepEqual(await sftp.readFile("/hard.txt"), utf8("hello World"));

    const sv = await sftp.statvfs("/");
    assert.equal(sv.namemax, 255n);
    assert.equal(await sftp.expandPath("~/docs/../file.txt"), "/home/ada/file.txt");

    const srcH = await sftp.open("/dst.txt", "r");
    const dstH = await sftp.open("/copied.txt", "w");
    try {
      await sftp.copyData(srcH, 6, 5, dstH, 0);
    } finally {
      await sftp.closeHandle(srcH);
      await sftp.closeHandle(dstH);
    }
    assert.deepEqual(await sftp.readFile("/copied.txt"), utf8("World"));

    const lim = await sftp.limits();
    assert.equal(lim.maxPacketLength, 262_144n);
    assert.equal(lim.maxOpenHandles, 1024n);

    // Concurrent multiplexed SFTP operations on one SftpClient
    const [r1, r2, r3, r4] = await Promise.all([
      sftp.readFile("/hello.txt"),
      sftp.stat("/dst.txt"),
      sftp.list("/"),
      sftp.readFile("/copied.txt"),
    ]);
    assert.deepEqual(r1, utf8("0123456789abcdef"));
    assert.equal(r2.size, 11);
    assert.ok(r3.length >= 3);
    assert.deepEqual(r4, utf8("World"));

    // Input validation guards
    await assert.rejects(() => sftp.chmod("/hello.txt", "0644xyz"), /invalid file mode/);
    await assert.rejects(() => sftp.chmod("/hello.txt", -1), /invalid file mode/);
    await assert.rejects(() => sftp.read(Uint8Array.of(0, 0, 0, 1), 0, -1), /invalid read length/);
    assert.throws(
      () => parseFxp(new Writer().u8(105).u32(1).u32(0x80_00_00_00).u32(1_000_000).bytes()),
      /extended attr count/,
    );

    await sftp.close();
  } finally {
    await ssh.close().catch(() => undefined);
    await served.catch(() => undefined);
  }
});
