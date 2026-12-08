import { asBufferSource, readU32, writeU32 } from "./bytes.ts";
import type { PacketCipher } from "./cipher.ts";
import { SshError } from "./errors.ts";
import { bodyPadding16, MAX_PACKET } from "./frame.ts";

/**
 * aes*-ctr with hmac-sha2-256-etm@openssh.com.
 * The 4-byte length is plaintext. The rest of the packet is CTR ciphertext.
 * The MAC covers sequence || length || ciphertext and is appended.
 * This is the Terrapin-affected construction, so the handshake refuses it
 * unless strict kex was negotiated.
 */
export async function importAesCtr(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", asBufferSource(raw), { name: "AES-CTR" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

export async function importHmacSha256(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey(
    "raw",
    asBufferSource(raw),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

export class AesCtrEtmCipher implements PacketCipher {
  readonly tagLen = 32;
  private readonly key: CryptoKey;
  private readonly mac: CryptoKey;
  private readonly counter: Uint8Array<ArrayBuffer>;

  constructor(key: CryptoKey, mac: CryptoKey, iv: Uint8Array) {
    if (iv.length !== 16) {
      throw new SshError("ssh: ctr iv must be 16 bytes");
    }
    this.key = key;
    this.mac = mac;
    this.counter = new Uint8Array(16);
    this.counter.set(iv);
  }

  seal(payload: Uint8Array, seq: number): Promise<Uint8Array<ArrayBuffer>> {
    return this.sealParts([payload], payload.length, seq);
  }

  async sealParts(
    parts: ReadonlyArray<Uint8Array>,
    payloadLen: number,
    seq: number,
  ): Promise<Uint8Array<ArrayBuffer>> {
    const padLen = bodyPadding16(payloadLen);
    const packetLen = 1 + payloadLen + padLen;
    if (packetLen > MAX_PACKET) {
      throw new SshError("ssh: packet too large");
    }
    const plain = new Uint8Array(packetLen);
    plain[0] = padLen;
    let off = 1;
    for (const part of parts) {
      if (part.length > 0) {
        plain.set(part, off);
        off += part.length;
      }
    }
    crypto.getRandomValues(plain.subarray(off));
    const counter = this.counter.slice();
    addBlocks(this.counter, packetLen >>> 4);
    const cipherBuf = await crypto.subtle.encrypt(
      { name: "AES-CTR", counter, length: 128 },
      this.key,
      plain,
    );
    // Single buffer holding [seq (4) | length (4) | cipher (packetLen) | tag (32)].
    // Returning subarray(4) exposes [length | cipher | tag] with zero extra copy.
    const frame = new Uint8Array(4 + 4 + packetLen + this.tagLen);
    writeU32(frame, 0, seq);
    writeU32(frame, 4, packetLen);
    frame.set(new Uint8Array(cipherBuf), 8);
    const tagBuf = await crypto.subtle.sign("HMAC", this.mac, frame.subarray(0, 8 + packetLen));
    frame.set(new Uint8Array(tagBuf), 8 + packetLen);
    return frame.subarray(4);
  }

  async open(
    wire: Uint8Array,
    seq: number,
  ): Promise<{ payload: Uint8Array<ArrayBuffer>; total: number } | null> {
    if (wire.length < 4) {
      return null;
    }
    const packetLen = readU32(wire);
    if (packetLen < 16 || packetLen > MAX_PACKET || (packetLen & 15) !== 0) {
      throw new SshError("ssh: bad ctr packet length");
    }
    const total = 4 + packetLen + this.tagLen;
    if (wire.length < total) {
      return null;
    }
    const cipher = asBufferSource(wire.subarray(4, 4 + packetLen));
    const tag = asBufferSource(wire.subarray(4 + packetLen, total));
    const macInput = new Uint8Array(4 + 4 + packetLen);
    writeU32(macInput, 0, seq);
    macInput.set(wire.subarray(0, 4 + packetLen), 4);
    const ok = await crypto.subtle.verify("HMAC", this.mac, tag, macInput);
    if (!ok) {
      throw new SshError("ssh: mac failed");
    }
    const counter = this.counter.slice();
    addBlocks(this.counter, packetLen >>> 4);
    const plain = new Uint8Array(
      await crypto.subtle.decrypt({ name: "AES-CTR", counter, length: 128 }, this.key, cipher),
    );
    const padLen = plain[0];
    if (padLen < 4 || padLen > packetLen - 1) {
      throw new SshError("ssh: bad padding");
    }
    const payloadLen = packetLen - 1 - padLen;
    return { payload: plain.subarray(1, 1 + payloadLen), total };
  }
}

function addBlocks(counter: Uint8Array, blocks: number): void {
  let carry = blocks;
  for (let i = counter.length - 1; i >= 0 && carry > 0; i--) {
    const sum = counter[i] + (carry & 0xff);
    counter[i] = sum & 0xff;
    carry = (carry >>> 8) + (sum >>> 8);
  }
}
