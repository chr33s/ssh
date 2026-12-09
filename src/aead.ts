import { asBufferSource, readU32, writeU32 } from "./bytes.ts";
import type { PacketCipher } from "./cipher.ts";
import { SshError } from "./errors.ts";
import { bodyPadding16, MAX_PACKET } from "./frame.ts";

/**
 * OpenSSH aes*-gcm@openssh.com, matching ssh2:
 * the 4-byte packet length is plaintext and is the GCM additional data.
 * The encrypted body (pad length, payload, padding) is a multiple of 16.
 * A 16-byte tag is appended. The 12-byte IV's last 8 bytes count packets.
 */
export async function importAesGcmKey(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", asBufferSource(raw), { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

export function incrementIv(iv: Uint8Array): void {
  for (let i = iv.length - 1; i >= iv.length - 8 && i >= 0; i--) {
    iv[i] = (iv[i] + 1) & 0xff;
    if (iv[i] !== 0) {
      return;
    }
  }
}

export class AesGcmCipher implements PacketCipher {
  readonly tagLen = 16;
  readonly headLen = 4;
  private readonly key: CryptoKey;
  private readonly iv: Uint8Array<ArrayBuffer>;
  private readonly aad = new Uint8Array(4);

  constructor(key: CryptoKey, iv: Uint8Array) {
    if (iv.length !== 12) {
      throw new SshError("ssh: gcm iv must be 12 bytes");
    }
    this.key = key;
    this.iv = new Uint8Array(12);
    this.iv.set(iv);
  }

  seal(payload: Uint8Array, seq = 0): Promise<Uint8Array<ArrayBuffer>> {
    return this.sealParts([payload], payload.length, seq);
  }

  async sealParts(
    parts: ReadonlyArray<Uint8Array>,
    payloadLen: number,
    _seq = 0,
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
    writeU32(this.aad, 0, packetLen);
    const iv = this.iv.slice();
    incrementIv(this.iv);
    const sealed = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: this.aad, tagLength: 128 },
      this.key,
      plain,
    );
    const out = new Uint8Array(4 + sealed.byteLength);
    writeU32(out, 0, packetLen);
    out.set(new Uint8Array(sealed), 4);
    return out;
  }

  frameTotal(wire: Uint8Array): Promise<number> {
    const packetLen = readU32(wire);
    if (packetLen < 16 || packetLen > MAX_PACKET || (packetLen & 15) !== 0) {
      return Promise.reject(new SshError("ssh: bad packet length"));
    }
    return Promise.resolve(4 + packetLen + this.tagLen);
  }

  async open(
    wire: Uint8Array,
    _seq = 0,
  ): Promise<{ payload: Uint8Array<ArrayBuffer>; total: number } | null> {
    if (wire.length < 4) {
      return null;
    }
    const packetLen = readU32(wire);
    if (packetLen < 16 || packetLen > MAX_PACKET || (packetLen & 15) !== 0) {
      throw new SshError("ssh: bad packet length");
    }
    const total = 4 + packetLen + 16;
    if (wire.length < total) {
      return null;
    }
    const aad = asBufferSource(wire.subarray(0, 4));
    const sealed = asBufferSource(wire.subarray(4, total));
    const iv = this.iv.slice();
    incrementIv(this.iv);
    let body: Uint8Array<ArrayBuffer>;
    try {
      body = new Uint8Array(
        await crypto.subtle.decrypt(
          { name: "AES-GCM", iv, additionalData: aad, tagLength: 128 },
          this.key,
          sealed,
        ),
      );
    } catch {
      throw new SshError("ssh: gcm tag failed");
    }
    if (body.length !== packetLen) {
      throw new SshError("ssh: gcm length mismatch");
    }
    const padLen = body[0];
    if (padLen < 4 || padLen > packetLen - 1) {
      throw new SshError("ssh: bad padding");
    }
    return { payload: body.subarray(1, packetLen - padLen), total };
  }
}
