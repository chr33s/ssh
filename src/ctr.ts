import { asBufferSource, equalBytes, readU32, writeU32 } from "./bytes.ts";
import type { PacketCipher } from "./cipher.ts";
import { SshError } from "./errors.ts";
import { bodyPadding16, MAX_PACKET, packetPadding } from "./frame.ts";

/** The HMACs wired with aes*-ctr: hash, key and tag size, and whether the MAC is EtM. */
export type CtrMac = {
  hash: "SHA-256" | "SHA-512";
  /** Key and tag length in bytes. */
  size: 32 | 64;
  /** `-etm@openssh.com`: plaintext length, MAC over the ciphertext. Otherwise encrypt-and-MAC. */
  etm: boolean;
};

const CTR_MACS = new Map<string, CtrMac>([
  ["hmac-sha2-256-etm@openssh.com", { hash: "SHA-256", size: 32, etm: true }],
  ["hmac-sha2-512-etm@openssh.com", { hash: "SHA-512", size: 64, etm: true }],
  ["hmac-sha2-256", { hash: "SHA-256", size: 32, etm: false }],
  ["hmac-sha2-512", { hash: "SHA-512", size: 64, etm: false }],
]);

/** The MAC parameters of `name`, or `undefined` when it is not wired with aes*-ctr. */
export function ctrMac(name: string): CtrMac | undefined {
  return CTR_MACS.get(name);
}

/**
 * aes*-ctr with an hmac-sha2 MAC.
 * EtM: the 4-byte length is plaintext, the rest is CTR ciphertext, and the MAC covers
 * sequence || length || ciphertext. Encrypt-and-MAC (RFC 4253 §6.4): the whole packet,
 * length included, is CTR ciphertext and the MAC covers sequence || plaintext packet.
 * Both are Terrapin-affected, so the handshake refuses them unless strict kex was negotiated.
 */
export async function importAesCtr(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", asBufferSource(raw), { name: "AES-CTR" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

export async function importHmac(raw: Uint8Array, hash: CtrMac["hash"]): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", asBufferSource(raw), { name: "HMAC", hash }, false, [
    "sign",
    "verify",
  ]);
}

export async function importHmacSha256(raw: Uint8Array): Promise<CryptoKey> {
  return importHmac(raw, "SHA-256");
}

export class AesCtrCipher implements PacketCipher {
  readonly tagLen: number;
  readonly headLen: number;
  private readonly key: CryptoKey;
  private readonly mac: CryptoKey;
  private readonly etm: boolean;
  private readonly counter: Uint8Array<ArrayBuffer>;
  /** Cached first-block decrypt for encrypt-and-MAC so frameTotal + open never decrypt block 0 twice. */
  private peeked: {
    cipherHead: Uint8Array<ArrayBuffer>;
    plainHead: Uint8Array<ArrayBuffer>;
    total: number;
  } | null = null;

  /** `macSpec` defaults to hmac-sha2-256-etm@openssh.com. */
  constructor(
    key: CryptoKey,
    mac: CryptoKey,
    iv: Uint8Array,
    macSpec: CtrMac = { hash: "SHA-256", size: 32, etm: true },
  ) {
    if (iv.length !== 16) {
      throw new SshError("ssh: ctr iv must be 16 bytes");
    }
    this.key = key;
    this.mac = mac;
    this.etm = macSpec.etm;
    this.tagLen = macSpec.size;
    this.headLen = macSpec.etm ? 4 : 16;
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
    const padLen = this.etm ? bodyPadding16(payloadLen) : packetPadding(payloadLen, 16);
    const packetLen = 1 + payloadLen + padLen;
    if (packetLen > MAX_PACKET) {
      throw new SshError("ssh: packet too large");
    }
    // Single buffer holding [seq (4) | length (4) | packet (packetLen) | tag]. EtM encrypts
    // the packet body only; encrypt-and-MAC encrypts length and body together.
    const frame = new Uint8Array(4 + 4 + packetLen + this.tagLen);
    writeU32(frame, 0, seq);
    writeU32(frame, 4, packetLen);
    frame[8] = padLen;
    let off = 9;
    for (const part of parts) {
      if (part.length > 0) {
        frame.set(part, off);
        off += part.length;
      }
    }
    crypto.getRandomValues(frame.subarray(off, 8 + packetLen));
    const start = this.etm ? 8 : 4;
    const plain = frame.subarray(start, 8 + packetLen);
    const counter = this.counter.slice();
    addBlocks(this.counter, plain.length >>> 4);
    if (!this.etm) {
      const tag = await crypto.subtle.sign("HMAC", this.mac, frame.subarray(0, 8 + packetLen));
      frame.set(new Uint8Array(tag), 8 + packetLen);
    }
    const cipherBuf = await crypto.subtle.encrypt(
      { name: "AES-CTR", counter, length: 128 },
      this.key,
      plain,
    );
    frame.set(new Uint8Array(cipherBuf), start);
    if (this.etm) {
      const tag = await crypto.subtle.sign("HMAC", this.mac, frame.subarray(0, 8 + packetLen));
      frame.set(new Uint8Array(tag), 8 + packetLen);
    }
    return frame.subarray(4);
  }

  async frameTotal(wire: Uint8Array): Promise<number> {
    if (this.etm) {
      const packetLen = readU32(wire);
      if (packetLen < 16 || packetLen > MAX_PACKET || (packetLen & 15) !== 0) {
        throw new SshError("ssh: bad ctr packet length");
      }
      return 4 + packetLen + this.tagLen;
    }
    return (await this.peekHead(wire)).total;
  }

  async open(
    wire: Uint8Array,
    seq: number,
  ): Promise<{ payload: Uint8Array<ArrayBuffer>; total: number } | null> {
    if (wire.length < this.headLen) {
      return null;
    }
    if (this.etm) {
      const total = await this.frameTotal(wire);
      if (wire.length < total) {
        return null;
      }
      const packetLen = total - 4 - this.tagLen;
      const tag = asBufferSource(wire.subarray(4 + packetLen, total));
      const macInput = new Uint8Array(4 + 4 + packetLen);
      writeU32(macInput, 0, seq);
      macInput.set(wire.subarray(0, 4 + packetLen), 4);
      if (!(await crypto.subtle.verify("HMAC", this.mac, tag, macInput))) {
        throw new SshError("ssh: mac failed");
      }
      const counter = this.counter.slice();
      const body = new Uint8Array(
        await crypto.subtle.decrypt(
          { name: "AES-CTR", counter, length: 128 },
          this.key,
          asBufferSource(wire.subarray(4, 4 + packetLen)),
        ),
      );
      addBlocks(this.counter, packetLen >>> 4);
      const padLen = body[0];
      if (padLen < 4 || padLen > packetLen - 1) {
        throw new SshError("ssh: bad padding");
      }
      return { payload: body.subarray(1, packetLen - padLen), total };
    }
    const head = await this.peekHead(wire);
    const total = head.total;
    if (wire.length < total) {
      return null;
    }
    const packetLen = total - 4 - this.tagLen;
    const tag = asBufferSource(wire.subarray(4 + packetLen, total));
    // Assemble [seq | length | body] reusing the already-decrypted first 16-byte block.
    const macInput = new Uint8Array(4 + 4 + packetLen);
    writeU32(macInput, 0, seq);
    macInput.set(head.plainHead, 4);
    if (4 + packetLen > 16) {
      const restCounter = this.counter.slice();
      addBlocks(restCounter, 1);
      macInput.set(
        new Uint8Array(
          await crypto.subtle.decrypt(
            { name: "AES-CTR", counter: restCounter, length: 128 },
            this.key,
            asBufferSource(wire.subarray(16, 4 + packetLen)),
          ),
        ),
        20,
      );
    }
    if (!(await crypto.subtle.verify("HMAC", this.mac, tag, macInput))) {
      throw new SshError("ssh: mac failed");
    }
    this.peeked = null;
    addBlocks(this.counter, (4 + packetLen) >>> 4);
    const body = macInput.subarray(8);
    const padLen = body[0];
    if (padLen < 4 || padLen > packetLen - 1) {
      throw new SshError("ssh: bad padding");
    }
    return { payload: body.subarray(1, packetLen - padLen), total };
  }

  /** Decrypt and validate the first CTR block of `wire` without advancing the counter. */
  private async peekHead(wire: Uint8Array): Promise<{
    cipherHead: Uint8Array<ArrayBuffer>;
    plainHead: Uint8Array<ArrayBuffer>;
    total: number;
  }> {
    const cipherHead = wire.subarray(0, 16);
    if (this.peeked && equalBytes(cipherHead, this.peeked.cipherHead)) {
      return this.peeked;
    }
    const plainHead = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-CTR", counter: this.counter.slice(), length: 128 },
        this.key,
        asBufferSource(cipherHead),
      ),
    );
    const packetLen = readU32(plainHead);
    if (packetLen < 12 || packetLen > MAX_PACKET || ((4 + packetLen) & 15) !== 0) {
      throw new SshError("ssh: bad ctr packet length");
    }
    const entry = {
      cipherHead: new Uint8Array(cipherHead),
      plainHead,
      total: 4 + packetLen + this.tagLen,
    };
    this.peeked = entry;
    return entry;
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
