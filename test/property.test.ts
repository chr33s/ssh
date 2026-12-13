import assert from "node:assert/strict";
import { test } from "node:test";
import { AesGcmCipher, importAesGcmKey } from "../src/aead.ts";
import { Reader, Writer } from "../src/bytes.ts";
import { Conn } from "../src/conn.ts";
import { AesCtrCipher, importAesCtr, importHmacSha256 } from "../src/ctr.ts";
import { SshError } from "../src/errors.ts";
import { decodeClearPacket, encodeClearPacket } from "../src/frame.ts";
import { parseEd25519PublicBlob, parseOpenSshPrivate } from "../src/keys.ts";
import { MSG, parseKexInit } from "../src/messages.ts";
import {
  assertWired,
  isAeadCipher,
  negotiate,
  STRICT_CLIENT,
  STRICT_SERVER,
} from "../src/negotiate.ts";
import type { Proposals } from "../src/negotiate.ts";
import { SFTP_PIPELINE, SftpClient } from "../src/sftp.ts";
import type { SshSocket } from "../src/socket.ts";

/** Deterministic xorshift32 PRNG so failures are reproducible from the seed. */
class Rng {
  private state: number;

  constructor(seed: number) {
    this.state = seed >>> 0 || 1;
  }

  u32(): number {
    let x = this.state;
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    this.state = x >>> 0;
    return this.state;
  }

  int(min: number, max: number): number {
    return min + (this.u32() % (max - min + 1));
  }

  bool(): boolean {
    return (this.u32() & 1) === 1;
  }

  bytes(len: number): Uint8Array {
    const out = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
      out[i] = this.u32() & 0xff;
    }
    return out;
  }

  shuffle<T>(items: ReadonlyArray<T>): Array<T> {
    const out = [...items];
    for (let i = out.length - 1; i > 0; i--) {
      const j = this.int(0, i);
      const tmp = out[i];
      out[i] = out[j]!;
      out[j] = tmp;
    }
    return out;
  }

  subset<T>(items: ReadonlyArray<T>, minLen = 1): Array<T> {
    const shuffled = this.shuffle(items);
    return shuffled.slice(0, this.int(Math.min(minLen, shuffled.length), shuffled.length));
  }
}

function fxpFrame(body: Uint8Array): Uint8Array {
  return new Writer()
    .u8(MSG.CHANNEL_DATA)
    .u32(0)
    .str(new Writer().u32(body.length).raw(body).bytes())
    .bytes();
}

function makeChunkedSocket(wire: Uint8Array, chunkSizes: ReadonlyArray<number>): SshSocket {
  let offset = 0;
  let step = 0;
  const readable = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (offset >= wire.length) {
        controller.close();
        return;
      }
      const size = chunkSizes[step % chunkSizes.length] ?? 1;
      step += 1;
      const end = Math.min(wire.length, offset + Math.max(1, size));
      controller.enqueue(wire.slice(offset, end));
      offset = end;
    },
  });
  return {
    readable,
    writable: new WritableStream(),
    closed: Promise.resolve(),
    close: () => undefined,
  };
}

void test("property: Reader/Writer round-trip for u8, u32, u64, str, names, and mpint", () => {
  const rng = new Rng(0x12_34_56_78);
  for (let trial = 0; trial < 200; trial++) {
    const u8Val = rng.int(0, 255);
    const u32Val = rng.u32();
    // Safe integer uint64 up to Number.MAX_SAFE_INTEGER (2^53 - 1)
    const hi = rng.int(0, 0x1f_ff_ff);
    const lo = rng.u32();
    const u64Val = hi * 2 ** 32 + lo;
    const strVal = rng.bytes(rng.int(0, 256));
    const nameCount = rng.int(0, 8);
    const namesVal = Array.from({ length: nameCount }, (_, i) => `alg-${i}-${rng.int(0, 99)}`);
    const mpintRaw = rng.bytes(rng.int(0, 64));

    const buf = new Writer()
      .u8(u8Val)
      .u32(u32Val)
      .u64(u64Val)
      .str(strVal)
      .names(namesVal)
      .mpint(mpintRaw)
      .bytes();

    const r = new Reader(buf);
    assert.equal(r.u8(), u8Val);
    assert.equal(r.u32(), u32Val);
    assert.equal(r.u64(), u64Val);
    assert.deepEqual(r.str(), strVal);
    assert.deepEqual(r.names(), namesVal);

    const mpintEncoded = r.str();
    assert.equal(r.remaining(), 0);
    // Verify canonical mpint properties: no unnecessary leading 0x00, non-negative high bit
    if (mpintEncoded.length > 0) {
      assert.equal(mpintEncoded[0] & 0x80, 0, "mpint must stay positive");
      if (mpintEncoded[0] === 0) {
        assert.ok(
          mpintEncoded.length > 1 && (mpintEncoded[1] & 0x80) !== 0,
          "leading 0x00 only allowed for sign bit",
        );
      }
    }
    let strip = 0;
    while (strip < mpintRaw.length && mpintRaw[strip] === 0) {
      strip++;
    }
    const expectedMag = mpintRaw.subarray(strip);
    const actualMag = mpintEncoded[0] === 0 ? mpintEncoded.subarray(1) : mpintEncoded;
    assert.deepEqual(actualMag, expectedMag);
  }
});

void test("property: clear, AES-GCM, and AES-CTR-EtM framing survive arbitrary payloads, chunking, and detect bit flips", async () => {
  const rng = new Rng(0x24_68_ac_e1);
  const boundaryLengths = [
    0, 1, 2, 3, 4, 7, 8, 11, 12, 15, 16, 17, 31, 32, 63, 64, 255, 1024, 4097,
  ];

  // Clear packet round-trip + alignment invariant across boundary and random lengths
  for (let i = 0; i < 80; i++) {
    const len = i < boundaryLengths.length ? boundaryLengths[i] : rng.int(0, 2048);
    const payload = rng.bytes(len);
    const wire = encodeClearPacket(payload, 8);
    assert.equal(wire.length % 8, 0);
    const splitAt = rng.int(0, wire.length - 1);
    assert.equal(decodeClearPacket(wire.subarray(0, splitAt), 8), null);
    const decoded = decodeClearPacket(wire, 8);
    assert.ok(decoded);
    assert.equal(decoded.total, wire.length);
    assert.deepEqual(decoded.payload, payload);
  }

  // Sealed Conn round-trip with random coalesced / trickled TCP chunking for both GCM and CTR-EtM
  for (const mode of ["gcm128", "gcm256", "ctr128", "ctr256"] as const) {
    const keyLen = mode.endsWith("256") ? 32 : 16;
    const keyRaw = rng.bytes(keyLen);
    const macRaw = rng.bytes(32);
    const ivRaw = rng.bytes(mode.startsWith("gcm") ? 12 : 16);

    const makeCipher = async () =>
      mode.startsWith("gcm")
        ? new AesGcmCipher(await importAesGcmKey(keyRaw), ivRaw)
        : new AesCtrCipher(await importAesCtr(keyRaw), await importHmacSha256(macRaw), ivRaw);

    const enc = await makeCipher();
    const dec = await makeCipher();
    const payloads = Array.from({ length: 24 }, (_, idx) =>
      rng.bytes(idx < boundaryLengths.length ? boundaryLengths[idx] : rng.int(0, 1500)),
    );
    const sealedParts: Array<Uint8Array> = [];
    for (let seq = 0; seq < payloads.length; seq++) {
      const wire = await enc.seal(payloads[seq], seq);
      sealedParts.push(wire);
      // Verify single-bit flip anywhere in the sealed packet fails open()
      const freshDec = await makeCipher();
      // Advance freshDec to matching seq by only testing seq === 0 directly
      if (seq === 0) {
        for (let flipTrial = 0; flipTrial < 8; flipTrial++) {
          const bad = wire.slice();
          const pos = rng.int(0, bad.length - 1);
          bad[pos] = bad[pos] ^ (1 << rng.int(0, 7));
          const verifier = await makeCipher();
          await assert.rejects(() => verifier.open(bad, 0), SshError);
        }
      }
      void freshDec;
    }

    const totalLen = sealedParts.reduce((s, p) => s + p.length, 0);
    const combined = new Uint8Array(totalLen);
    let off = 0;
    for (const p of sealedParts) {
      combined.set(p, off);
      off += p.length;
    }

    // Feed through Conn with erratic TCP segmentation (1-byte, 3-byte, 7-byte, 513-byte chunks)
    const chunkSizes = Array.from({ length: 32 }, () => rng.int(1, 64));
    chunkSizes[0] = 1;
    chunkSizes[1] = 2;
    const conn = new Conn(makeChunkedSocket(combined, chunkSizes), "client");
    conn.install({ out: enc, inn: dec });
    for (const expected of payloads) {
      const got = await conn.recv();
      assert.deepEqual(got, expected);
    }
    await conn.close();
  }
});

void test("property: parsers only throw SshError on arbitrary malformed/truncated inputs", async () => {
  const rng = new Rng(0x9e_37_79_b9);
  for (let trial = 0; trial < 250; trial++) {
    const raw = rng.bytes(rng.int(0, 128));

    for (const fn of [
      () => decodeClearPacket(raw, 8),
      () => parseKexInit(raw),
      () => parseEd25519PublicBlob(raw),
    ]) {
      try {
        fn();
      } catch (error) {
        assert.ok(error instanceof SshError, `expected SshError, got ${String(error)}`);
      }
    }

    // Also fuzz parseOpenSshPrivate with random base64 bodies
    const b64 = btoa(String.fromCharCode(...raw));
    try {
      await parseOpenSshPrivate(
        `-----BEGIN OPENSSH PRIVATE KEY-----\n${b64}\n-----END OPENSSH PRIVATE KEY-----`,
        "pw",
      );
    } catch (error) {
      assert.ok(
        error instanceof SshError,
        `expected SshError from parseOpenSshPrivate, got ${String(error)}`,
      );
    }
  }
});

void test("property: negotiate + assertWired enforce client preference, strict-kex for CTR, and cipher symmetry", () => {
  const rng = new Rng(0xde_ad_be_ef);
  const kexPool = [
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "diffie-hellman-group14-sha256",
    "ecdh-sha2-nistp256",
  ];
  const hostPool = ["ssh-ed25519", "rsa-sha2-256", "ecdsa-sha2-nistp256"];
  const cipherPool = [
    "aes128-gcm@openssh.com",
    "aes256-gcm@openssh.com",
    "aes128-ctr",
    "aes256-ctr",
    "chacha20-poly1305@openssh.com",
    "aes128-cbc",
  ];
  const macPool = [
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com",
    "hmac-sha2-256",
    "umac-128-etm@openssh.com",
  ];
  const compPool = ["none", "zlib@openssh.com"];

  for (let trial = 0; trial < 300; trial++) {
    const clientStrict = rng.bool();
    const serverStrict = rng.bool();
    const client: Proposals = {
      kex: [...rng.subset(kexPool, 1), ...(clientStrict ? [STRICT_CLIENT] : [])],
      hostKey: rng.subset(hostPool, 1),
      cipherC2S: rng.subset(cipherPool, 1),
      cipherS2C: rng.subset(cipherPool, 1),
      macC2S: rng.subset(macPool, 1),
      macS2C: rng.subset(macPool, 1),
      compC2S: rng.subset(compPool, 1),
      compS2C: rng.subset(compPool, 1),
    };
    const server: Proposals = {
      kex: [...rng.subset(kexPool, 1), ...(serverStrict ? [STRICT_SERVER] : [])],
      hostKey: rng.subset(hostPool, 1),
      cipherC2S: rng.subset(cipherPool, 1),
      cipherS2C: rng.subset(cipherPool, 1),
      macC2S: rng.subset(macPool, 1),
      macS2C: rng.subset(macPool, 1),
      compC2S: rng.subset(compPool, 1),
      compS2C: rng.subset(compPool, 1),
    };

    let neg;
    try {
      neg = negotiate(client, server);
    } catch (error) {
      assert.ok(error instanceof SshError);
      continue;
    }

    // RFC 4253: client's first overlapping choice must win
    assert.equal(neg.strictKex, clientStrict && serverStrict);
    assert.equal(
      neg.kex,
      client.kex.find((x) => x !== STRICT_CLIENT && x !== STRICT_SERVER && server.kex.includes(x)),
    );
    assert.equal(
      neg.hostKey,
      client.hostKey.find((x) => server.hostKey.includes(x)),
    );
    assert.equal(
      neg.cipherC2S,
      client.cipherC2S.find((x) => server.cipherC2S.includes(x)),
    );
    assert.equal(
      neg.cipherS2C,
      client.cipherS2C.find((x) => server.cipherS2C.includes(x)),
    );

    let wired = true;
    try {
      assertWired(neg);
    } catch (error) {
      assert.ok(error instanceof SshError);
      wired = false;
    }

    if (wired) {
      assert.equal(neg.compC2S, "none");
      assert.equal(neg.compS2C, "none");
      if (!isAeadCipher(neg.cipherC2S) || !isAeadCipher(neg.cipherS2C)) {
        assert.equal(neg.strictKex, true, "CTR must require strictKex");
      }
      if (!isAeadCipher(neg.cipherC2S)) {
        assert.ok(neg.macC2S.startsWith("hmac-sha2-"));
      }
      if (!isAeadCipher(neg.cipherS2C)) {
        assert.ok(neg.macS2C.startsWith("hmac-sha2-"));
      }
    }
  }
});

void test("property: SftpClient put/get reconstructs arbitrary file sizes under random chunking, short reads, and reordering", async () => {
  const rng = new Rng(0xc0_ff_ee_01);
  const sizes = [0, 1, 7, 16_383, 16_384, 16_385, 32_768, 50_001, 70_000];

  for (let trial = 0; trial < 20; trial++) {
    const size = trial < sizes.length ? sizes[trial] : rng.int(0, 80_000);
    const payload = rng.bytes(size);
    const writeChunk = rng.int(1, 24_000);
    const readCap = rng.int(512, 20_000);
    const files = new Map<string, Uint8Array>();
    const handles = new Map<number, string>();
    let nextHandle = 1;
    const pendingReplies: Array<Uint8Array> = [];
    const toClient: Array<Uint8Array> = [];

    const flushReplies = () => {
      // Randomly shuffle queued replies to exercise out-of-order SFTP responses
      const shuffled = rng.shuffle(pendingReplies);
      pendingReplies.length = 0;
      toClient.push(...shuffled);
    };

    const wire = {
      localId: 0,
      remoteId: 1,
      remoteWindow: 1024 * 1024,
      remotePacket: 32 * 1024,
      async send(pkt: Uint8Array) {
        const r = new Reader(pkt);
        if (r.u8() !== MSG.CHANNEL_DATA) {
          return;
        }
        r.u32();
        const inner = new Reader(r.str());
        while (inner.remaining() >= 4) {
          const fxp = new Reader(inner.take(inner.u32()));
          const type = fxp.u8();
          if (type === 1) {
            toClient.push(fxpFrame(new Writer().u8(2).u32(3).bytes()));
            continue;
          }
          const id = fxp.u32();
          if (type === 3) {
            const path = fxp.text();
            const flags = fxp.u32();
            if ((flags & 2) !== 0) {
              files.set(path, new Uint8Array(0));
            }
            const h = nextHandle++;
            handles.set(h, path);
            const hb = new Uint8Array(4);
            new DataView(hb.buffer).setUint32(0, h);
            toClient.push(fxpFrame(new Writer().u8(102).u32(id).str(hb).bytes()));
          } else if (type === 6) {
            const h = new DataView(fxp.str().buffer).getUint32(0);
            const offset = fxp.u64();
            const data = fxp.str();
            const path = handles.get(h)!;
            const cur = files.get(path) ?? new Uint8Array(0);
            const next = new Uint8Array(Math.max(cur.length, offset + data.length));
            next.set(cur, 0);
            next.set(data, offset);
            files.set(path, next);
            pendingReplies.push(
              fxpFrame(new Writer().u8(101).u32(id).u32(0).str("").str("en").bytes()),
            );
          } else if (type === 5) {
            const h = new DataView(fxp.str().buffer).getUint32(0);
            const offset = fxp.u64();
            const len = fxp.u32();
            const file = files.get(handles.get(h)!) ?? new Uint8Array(0);
            if (offset >= file.length) {
              pendingReplies.push(
                fxpFrame(new Writer().u8(101).u32(id).u32(1).str("eof").str("en").bytes()),
              );
            } else {
              const n = Math.min(len, readCap, file.length - offset);
              pendingReplies.push(
                fxpFrame(
                  new Writer()
                    .u8(103)
                    .u32(id)
                    .str(file.subarray(offset, offset + n))
                    .bytes(),
                ),
              );
            }
          } else if (type === 4) {
            const h = new DataView(fxp.str().buffer).getUint32(0);
            handles.delete(h);
            toClient.push(fxpFrame(new Writer().u8(101).u32(id).u32(0).str("").str("en").bytes()));
          }
        }
      },
      async recv() {
        if (toClient.length === 0) {
          flushReplies();
        }
        const next = toClient.shift();
        if (!next) {
          throw new Error("empty sftp reply queue");
        }
        return next;
      },
    };

    const sftp = await SftpClient.start(wire, () => undefined);
    let off = 0;
    const source = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (off >= payload.length) {
          controller.close();
          return;
        }
        const end = Math.min(payload.length, off + writeChunk);
        controller.enqueue(payload.slice(off, end));
        off = end;
      },
    });
    await sftp.put("/prop.bin", source);
    assert.deepEqual(files.get("/prop.bin"), payload);

    const stream = await sftp.get("/prop.bin");
    const reader = stream.getReader();
    const chunks: Array<Uint8Array> = [];
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      chunks.push(value);
    }
    const got = new Uint8Array(chunks.reduce((s, c) => s + c.length, 0));
    let cursor = 0;
    for (const c of chunks) {
      got.set(c, cursor);
      cursor += c.length;
    }
    assert.deepEqual(got, payload);
    assert.ok(sftp.stats.maxInFlight <= SFTP_PIPELINE + 1);
    assert.equal(handles.size, 0, "all SFTP handles must be closed");
  }
});
