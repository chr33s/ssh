import { asBufferSource, zeroBytes } from "./bytes.ts";
import { SshError } from "./errors.ts";
import { BF_P, BF_S } from "./blowfish-pi.ts";

/**
 * OpenSSH bcrypt_pbkdf (OpenBSD). Passphrase-wrapped ed25519 keys need it.
 * WebCrypto has no bcrypt, so the Blowfish schedule stays in JS. It is only
 * lazy-loaded while unwrapping an encrypted key, never on the packet path.
 *
 * Workers note: 16 rounds (the OpenSSH default) performs ~34.5M serial Feistel
 * rounds (~160 ms CPU in V8). Cache the returned `Identity` across requests
 * inside the isolate or store unencrypted Ed25519 keys in Workers Secrets.
 */
export const DEFAULT_MAX_BCRYPT_ROUNDS = 128;
const ABSOLUTE_MAX_BCRYPT_ROUNDS = 1024;
const MAX_SALT_LEN = 64 * 1024;

export type BcryptOptions = {
  maxRounds?: number;
};

const BF_P_I32 = new Int32Array(BF_P.buffer, BF_P.byteOffset, BF_P.length);
const BF_S0_I32 = new Int32Array(BF_S[0].buffer, BF_S[0].byteOffset, BF_S[0].length);
const BF_S1_I32 = new Int32Array(BF_S[1].buffer, BF_S[1].byteOffset, BF_S[1].length);
const BF_S2_I32 = new Int32Array(BF_S[2].buffer, BF_S[2].byteOffset, BF_S[2].length);
const BF_S3_I32 = new Int32Array(BF_S[3].buffer, BF_S[3].byteOffset, BF_S[3].length);

const MAGIC_BYTES = new TextEncoder().encode("OxychromaticBlowfishSwatDynamite");
const MAGIC_WORDS = new Int32Array(8);
for (let i = 0; i < 8; i++) {
  const o = i * 4;
  MAGIC_WORDS[i] =
    (MAGIC_BYTES[o] << 24) |
    (MAGIC_BYTES[o + 1] << 16) |
    (MAGIC_BYTES[o + 2] << 8) |
    MAGIC_BYTES[o + 3];
}

export async function bcryptPbkdf(
  passphrase: Uint8Array,
  salt: Uint8Array,
  rounds: number,
  keyLen: number,
  opts?: BcryptOptions,
): Promise<Uint8Array<ArrayBuffer>> {
  const cap = Math.min(opts?.maxRounds ?? DEFAULT_MAX_BCRYPT_ROUNDS, ABSOLUTE_MAX_BCRYPT_ROUNDS);
  if (!Number.isInteger(rounds) || rounds < 1 || rounds > cap) {
    throw new SshError("ssh: bcrypt rounds out of range");
  }
  if (
    passphrase.length === 0 ||
    salt.length === 0 ||
    keyLen === 0 ||
    keyLen > 32 * 32 ||
    salt.length > MAX_SALT_LEN
  ) {
    throw new SshError("ssh: bcrypt parameters out of range");
  }
  const sha2pass = await sha512(passphrase);
  const stride = Math.floor((keyLen + 31) / 32);
  let amt = Math.floor((keyLen + stride - 1) / stride);
  const countsalt = new Uint8Array(salt.length + 4);
  countsalt.set(salt);
  const key = new Uint8Array(keyLen);
  const state = new Blowfish();
  const words = new Int32Array(8);
  const tmp = new Uint8Array(32);
  const out = new Uint8Array(32);
  let left = keyLen;
  try {
    for (let count = 1; left > 0; count++) {
      countsalt[salt.length] = (count >>> 24) & 0xff;
      countsalt[salt.length + 1] = (count >>> 16) & 0xff;
      countsalt[salt.length + 2] = (count >>> 8) & 0xff;
      countsalt[salt.length + 3] = count & 0xff;
      let sha2salt = await sha512(countsalt);
      bcryptHash(state, words, sha2pass, sha2salt, tmp);
      out.set(tmp);
      for (let i = 1; i < rounds; i++) {
        sha2salt = await sha512(tmp);
        bcryptHash(state, words, sha2pass, sha2salt, tmp);
        for (let j = 0; j < 32; j++) {
          out[j] ^= tmp[j];
        }
      }
      amt = Math.min(amt, left);
      let taken = 0;
      for (; taken < amt; taken++) {
        const dest = taken * stride + (count - 1);
        if (dest >= keyLen) {
          break;
        }
        key[dest] = out[taken];
      }
      left -= taken;
    }
    return key;
  } finally {
    state.clear();
    words.fill(0);
    zeroBytes(sha2pass, countsalt, tmp, out);
  }
}

function bcryptHash(
  state: Blowfish,
  words: Int32Array,
  sha2pass: Uint8Array,
  sha2salt: Uint8Array,
  out: Uint8Array,
): void {
  state.reset();
  state.expand(sha2salt, sha2pass);
  for (let i = 0; i < 64; i++) {
    state.expand0(sha2salt);
    state.expand0(sha2pass);
  }
  words.set(MAGIC_WORDS);
  state.encipherMagic(words);
  for (let i = 0; i < 8; i++) {
    const word = words[i];
    const o = i * 4;
    out[o] = word & 0xff;
    out[o + 1] = (word >>> 8) & 0xff;
    out[o + 2] = (word >>> 16) & 0xff;
    out[o + 3] = (word >>> 24) & 0xff;
  }
}

async function sha512(data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest("SHA-512", asBufferSource(data)));
}

/** Zero-allocation reusable Blowfish key-schedule state using Int32Array S-boxes. */
class Blowfish {
  private readonly p = new Int32Array(18);
  private readonly s0 = new Int32Array(256);
  private readonly s1 = new Int32Array(256);
  private readonly s2 = new Int32Array(256);
  private readonly s3 = new Int32Array(256);
  private readonly tables: ReadonlyArray<Int32Array>;
  private readonly block = new Int32Array(2);

  constructor() {
    this.tables = [this.p, this.s0, this.s1, this.s2, this.s3];
  }

  reset(): void {
    this.p.set(BF_P_I32);
    this.s0.set(BF_S0_I32);
    this.s1.set(BF_S1_I32);
    this.s2.set(BF_S2_I32);
    this.s3.set(BF_S3_I32);
  }

  clear(): void {
    this.p.fill(0);
    this.s0.fill(0);
    this.s1.fill(0);
    this.s2.fill(0);
    this.s3.fill(0);
    this.block.fill(0);
  }

  private xorKey(key: Uint8Array): void {
    const p = this.p;
    const keyLen = key.length;
    let ki = 0;
    for (let i = 0; i < 18; i++) {
      let word = 0;
      for (let n = 0; n < 4; n++) {
        if (ki >= keyLen) {
          ki = 0;
        }
        word = (word << 8) | key[ki++];
      }
      p[i] ^= word;
    }
  }

  private encipherBlock(lIn: number, rIn: number): void {
    const p = this.p;
    const s0 = this.s0;
    const s1 = this.s1;
    const s2 = this.s2;
    const s3 = this.s3;
    let l = lIn ^ p[0];
    let r = rIn;
    for (let j = 1; j < 16; j += 2) {
      r ^=
        ((((s0[l >>> 24] + s1[(l >>> 16) & 0xff]) | 0) ^ s2[(l >>> 8) & 0xff]) + s3[l & 0xff]) ^
        p[j];
      l ^=
        ((((s0[r >>> 24] + s1[(r >>> 16) & 0xff]) | 0) ^ s2[(r >>> 8) & 0xff]) + s3[r & 0xff]) ^
        p[j + 1];
    }
    this.block[0] = r ^ p[17];
    this.block[1] = l;
  }

  expand0(key: Uint8Array): void {
    this.xorKey(key);
    const block = this.block;
    block[0] = 0;
    block[1] = 0;
    for (const target of this.tables) {
      for (let i = 0; i < target.length; i += 2) {
        this.encipherBlock(block[0], block[1]);
        target[i] = block[0];
        target[i + 1] = block[1];
      }
    }
  }

  expand(data: Uint8Array, key: Uint8Array): void {
    this.xorKey(key);
    const block = this.block;
    block[0] = 0;
    block[1] = 0;
    const dataLen = data.length;
    let di = 0;
    for (const target of this.tables) {
      for (let i = 0; i < target.length; i += 2) {
        let w0 = 0;
        let w1 = 0;
        for (let n = 0; n < 4; n++) {
          if (di >= dataLen) {
            di = 0;
          }
          w0 = (w0 << 8) | data[di++];
        }
        for (let n = 0; n < 4; n++) {
          if (di >= dataLen) {
            di = 0;
          }
          w1 = (w1 << 8) | data[di++];
        }
        this.encipherBlock(block[0] ^ w0, block[1] ^ w1);
        target[i] = block[0];
        target[i + 1] = block[1];
      }
    }
  }

  encipherMagic(words: Int32Array): void {
    const block = this.block;
    for (let round = 0; round < 64; round++) {
      for (let i = 0; i < 8; i += 2) {
        this.encipherBlock(words[i], words[i + 1]);
        words[i] = block[0];
        words[i + 1] = block[1];
      }
    }
  }
}
