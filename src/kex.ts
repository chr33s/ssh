import { AesGcmCipher, importAesGcmKey } from "./aead.ts";
import { asBufferSource, Writer, zeroBytes } from "./bytes.ts";
import type { PacketCipher } from "./cipher.ts";
import { AesCtrCipher, ctrMac, importAesCtr, importHmac } from "./ctr.ts";
import { SshError } from "./errors.ts";

export async function sha256(data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", asBufferSource(data)));
}

export async function generateX25519(): Promise<{
  privateKey: CryptoKey;
  publicRaw: Uint8Array<ArrayBuffer>;
}> {
  const pair = await crypto.subtle.generateKey({ name: "X25519" }, false, ["deriveBits"]);
  if (!("privateKey" in pair)) {
    throw new SshError("ssh: x25519 keygen failed");
  }
  const publicRaw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return { privateKey: pair.privateKey, publicRaw };
}

export async function x25519Shared(
  privateKey: CryptoKey,
  peerRaw: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  if (peerRaw.length !== 32) {
    throw new SshError("ssh: bad x25519 public key length");
  }
  let shared: Uint8Array<ArrayBuffer>;
  try {
    const peer = await crypto.subtle.importKey(
      "raw",
      asBufferSource(peerRaw),
      { name: "X25519" },
      true,
      [],
    );
    const bits = await crypto.subtle.deriveBits({ name: "X25519", public: peer }, privateKey, 256);
    shared = new Uint8Array(bits);
  } catch {
    throw new SshError("ssh: x25519 key agreement failed");
  }
  let sum = 0;
  for (let i = 0; i < shared.length; i++) {
    sum += shared[i];
  }
  if (sum === 0) {
    throw new SshError("ssh: invalid x25519 shared secret");
  }
  return shared;
}

/** mpint encoding of the X25519 shared secret, including its SSH length prefix. */
export function sharedSecretMpint(shared: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Writer(shared.length + 5).mpint(shared).bytes();
}

/**
 * RFC 8731 exchange hash. Q_C and Q_S are SSH strings (the raw 32-byte points).
 * K is an already-encoded mpint.
 * I_C and I_S are the raw KEXINIT payloads, wrapped here as SSH strings.
 */
export async function exchangeHash(parts: {
  clientIdent: string;
  serverIdent: string;
  clientKexInit: Uint8Array;
  serverKexInit: Uint8Array;
  hostKey: Uint8Array;
  clientPublic: Uint8Array;
  serverPublic: Uint8Array;
  sharedMpint: Uint8Array;
}): Promise<Uint8Array<ArrayBuffer>> {
  const est =
    64 +
    parts.clientIdent.length +
    parts.serverIdent.length +
    parts.clientKexInit.length +
    parts.serverKexInit.length +
    parts.hostKey.length +
    parts.clientPublic.length +
    parts.serverPublic.length +
    parts.sharedMpint.length;
  const body = new Writer(est)
    .str(parts.clientIdent)
    .str(parts.serverIdent)
    .str(parts.clientKexInit)
    .str(parts.serverKexInit)
    .str(parts.hostKey)
    .str(parts.clientPublic)
    .str(parts.serverPublic)
    .raw(parts.sharedMpint)
    .bytes();
  try {
    return await sha256(body);
  } finally {
    body.fill(0);
  }
}

/**
 * RFC 4253 §7.2.
 * K1 = HASH(K || H || letter || session_id)
 * K2 = HASH(K || H || K1)
 * K3 = HASH(K || H || K1 || K2)
 */
export async function deriveKey(
  sharedMpint: Uint8Array,
  hash: Uint8Array,
  letter: string,
  sessionId: Uint8Array,
  size: number,
): Promise<Uint8Array<ArrayBuffer>> {
  const initInput = new Writer(sharedMpint.length + hash.length + 1 + sessionId.length)
    .raw(sharedMpint)
    .raw(hash)
    .u8(letter.charCodeAt(0))
    .raw(sessionId)
    .bytes();
  let soFar: Uint8Array<ArrayBuffer>;
  try {
    soFar = await sha256(initInput);
  } finally {
    initInput.fill(0);
  }
  while (soFar.length < size) {
    const extInput = new Writer(sharedMpint.length + hash.length + soFar.length)
      .raw(sharedMpint)
      .raw(hash)
      .raw(soFar)
      .bytes();
    let next: Uint8Array<ArrayBuffer>;
    try {
      next = await sha256(extInput);
    } finally {
      extInput.fill(0);
    }
    const grown = new Uint8Array(soFar.length + next.length);
    grown.set(soFar, 0);
    grown.set(next, soFar.length);
    zeroBytes(soFar, next);
    soFar = grown;
  }
  const out = soFar.slice(0, size);
  soFar.fill(0);
  return out;
}

export async function cipherPair(
  role: "client" | "server",
  sharedMpint: Uint8Array,
  hash: Uint8Array,
  sessionId: Uint8Array,
  cipherName: string,
  macName: string,
): Promise<{ out: PacketCipher; inn: PacketCipher }> {
  const ctr = cipherName === "aes128-ctr" || cipherName === "aes256-ctr";
  const keyLen = cipherName.startsWith("aes256") ? 32 : cipherName.startsWith("aes128") ? 16 : 0;
  if (keyLen === 0) {
    throw new SshError(`ssh: cipher not wired: ${cipherName}`);
  }
  const mac = ctr ? ctrMac(macName) : undefined;
  if (ctr && !mac) {
    throw new SshError(`ssh: mac not wired with aes-ctr: ${macName}`);
  }
  const ivLen = ctr ? 16 : 12;
  const [ivC, ivS, keyC, keyS, macC, macS] = await Promise.all([
    deriveKey(sharedMpint, hash, "A", sessionId, ivLen),
    deriveKey(sharedMpint, hash, "B", sessionId, ivLen),
    deriveKey(sharedMpint, hash, "C", sessionId, keyLen),
    deriveKey(sharedMpint, hash, "D", sessionId, keyLen),
    mac
      ? deriveKey(sharedMpint, hash, "E", sessionId, mac.size)
      : Promise.resolve(new Uint8Array(0)),
    mac
      ? deriveKey(sharedMpint, hash, "F", sessionId, mac.size)
      : Promise.resolve(new Uint8Array(0)),
  ]);
  try {
    let c2s: PacketCipher;
    let s2c: PacketCipher;
    if (mac) {
      const [ckC, mkC, ckS, mkS] = await Promise.all([
        importAesCtr(keyC),
        importHmac(macC, mac.hash),
        importAesCtr(keyS),
        importHmac(macS, mac.hash),
      ]);
      c2s = new AesCtrCipher(ckC, mkC, ivC, mac);
      s2c = new AesCtrCipher(ckS, mkS, ivS, mac);
    } else {
      const [ckC, ckS] = await Promise.all([importAesGcmKey(keyC), importAesGcmKey(keyS)]);
      c2s = new AesGcmCipher(ckC, ivC);
      s2c = new AesGcmCipher(ckS, ivS);
    }
    return role === "client" ? { out: c2s, inn: s2c } : { out: s2c, inn: c2s };
  } finally {
    zeroBytes(ivC, ivS, keyC, keyS, macC, macS);
  }
}
