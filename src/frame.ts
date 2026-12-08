import { readU32, writeU32 } from "./bytes.ts";
import { SshError } from "./errors.ts";

const MIN_PADDING = 4;
const MAX_PACKET = 256 * 1024;

/** Bytes of padding so the whole clear packet, including the 4-byte length, aligns. */
export function packetPadding(payloadLen: number, blockSize: number): number {
  const block = Math.max(8, blockSize);
  let pad = block - ((4 + 1 + payloadLen) % block);
  if (pad < MIN_PADDING) {
    pad += block;
  }
  return pad;
}

/** Padding for OpenSSH AES-GCM and EtM packets where only the encrypted body aligns to 16. */
export function bodyPadding16(payloadLen: number): number {
  let pad = 16 - ((1 + payloadLen) & 15);
  if (pad < MIN_PADDING) {
    pad += 16;
  }
  return pad;
}

export function encodeClearPacket(
  payload: Uint8Array,
  blockSize = 8,
  random: (n: number) => Uint8Array = (n) => crypto.getRandomValues(new Uint8Array(n)),
): Uint8Array<ArrayBuffer> {
  return encodeClearParts([payload], payload.length, blockSize, random);
}

export function encodeClearParts(
  parts: ReadonlyArray<Uint8Array>,
  payloadLen: number,
  blockSize = 8,
  random?: (n: number) => Uint8Array,
): Uint8Array<ArrayBuffer> {
  const padLen = packetPadding(payloadLen, blockSize);
  const packetLen = 1 + payloadLen + padLen;
  if (packetLen > MAX_PACKET) {
    throw new SshError("ssh: packet too large");
  }
  const out = new Uint8Array(4 + packetLen);
  writeU32(out, 0, packetLen);
  out[4] = padLen;
  let off = 5;
  for (const part of parts) {
    if (part.length > 0) {
      out.set(part, off);
      off += part.length;
    }
  }
  if (random) {
    out.set(random(padLen), off);
  } else {
    crypto.getRandomValues(out.subarray(off));
  }
  return out;
}

export function decodeClearPacket(
  wire: Uint8Array,
  blockSize = 8,
): { payload: Uint8Array<ArrayBuffer>; total: number } | null {
  if (wire.length < 4) {
    return null;
  }
  const packetLen = readU32(wire);
  if (packetLen < 5 || packetLen > MAX_PACKET) {
    throw new SshError("ssh: bad packet length");
  }
  const block = Math.max(8, blockSize);
  if ((4 + packetLen) % block !== 0) {
    throw new SshError("ssh: packet not aligned");
  }
  const total = 4 + packetLen;
  if (wire.length < total) {
    return null;
  }
  const padLen = wire[4];
  if (padLen < MIN_PADDING || padLen > packetLen - 1) {
    throw new SshError("ssh: bad padding");
  }
  const payloadLen = packetLen - 1 - padLen;
  const payload = new Uint8Array(payloadLen);
  payload.set(wire.subarray(5, 5 + payloadLen));
  return { payload, total };
}

export { MAX_PACKET };
