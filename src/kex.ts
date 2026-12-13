import { AesGcmCipher, importAesGcmKey } from "./aead.ts";
import { asBufferSource, Writer, zeroBytes } from "./bytes.ts";
import type { PacketCipher } from "./cipher.ts";
import { AesCtrCipher, ctrMac, importAesCtr, importHmac } from "./ctr.ts";
import { SshError } from "./errors.ts";

export type KexHash = "SHA-256" | "SHA-384" | "SHA-512";

type EcdhSpec = {
  namedCurve: "P-256" | "P-384" | "P-521";
  hash: KexHash;
  /** Uncompressed SEC1 point length: 1 + 2 * coordBytes. */
  pointBytes: number;
  /** Bit length passed to WebCrypto `deriveBits`. */
  sharedBits: number;
};

const ECDH_SPECS = new Map<string, EcdhSpec>([
  ["ecdh-sha2-nistp256", { namedCurve: "P-256", hash: "SHA-256", pointBytes: 65, sharedBits: 256 }],
  ["ecdh-sha2-nistp384", { namedCurve: "P-384", hash: "SHA-384", pointBytes: 97, sharedBits: 384 }],
  [
    "ecdh-sha2-nistp521",
    { namedCurve: "P-521", hash: "SHA-512", pointBytes: 133, sharedBits: 528 },
  ],
]);

export function kexHash(kexName: string): KexHash {
  return ECDH_SPECS.get(kexName)?.hash ?? "SHA-256";
}

export async function digestHash(
  data: Uint8Array,
  hash: KexHash = "SHA-256",
): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest(hash, asBufferSource(data)));
}

export async function sha256(data: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  return digestHash(data, "SHA-256");
}

export type EphemeralKexKey = {
  privateKey: CryptoKey;
  publicRaw: Uint8Array<ArrayBuffer>;
};

export async function generateX25519(): Promise<EphemeralKexKey> {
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

export async function generateKexKey(kexName: string): Promise<EphemeralKexKey> {
  if (isCurve25519(kexName)) {
    return generateX25519();
  }
  const spec = ECDH_SPECS.get(kexName);
  if (!spec) {
    throw new SshError(`ssh: kex not wired: ${kexName}`);
  }
  const pair = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: spec.namedCurve },
    false,
    ["deriveBits"],
  );
  if (!("privateKey" in pair)) {
    throw new SshError(`ssh: ${kexName} keygen failed`);
  }
  const publicRaw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return { privateKey: pair.privateKey, publicRaw };
}

export async function computeKexShared(
  kexName: string,
  privateKey: CryptoKey,
  peerRaw: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  if (isCurve25519(kexName)) {
    return x25519Shared(privateKey, peerRaw);
  }
  const spec = ECDH_SPECS.get(kexName);
  if (!spec) {
    throw new SshError(`ssh: kex not wired: ${kexName}`);
  }
  if (peerRaw.length !== spec.pointBytes || peerRaw[0] !== 0x04) {
    throw new SshError(`ssh: bad ${kexName} public point`);
  }
  let shared: Uint8Array<ArrayBuffer>;
  try {
    const peer = await crypto.subtle.importKey(
      "raw",
      asBufferSource(peerRaw),
      { name: "ECDH", namedCurve: spec.namedCurve },
      true,
      [],
    );
    const bits = await crypto.subtle.deriveBits(
      { name: "ECDH", public: peer },
      privateKey,
      spec.sharedBits,
    );
    shared = new Uint8Array(bits);
  } catch {
    throw new SshError(`ssh: ${kexName} key agreement failed`);
  }
  let sum = 0;
  for (let i = 0; i < shared.length; i++) {
    sum += shared[i];
  }
  if (sum === 0) {
    throw new SshError(`ssh: invalid ${kexName} shared secret`);
  }
  return shared;
}

// ---------------------------------------------------------------------------------------------
// mlkem768x25519-sha256 (draft-ietf-sshm-mlkem-hybrid-kex; OpenSSH 10 default).
// ML-KEM-768 comes from the WICG "Modern Algorithms in the Web Cryptography API" draft:
// Workers expose it behind the `webcrypto_modern_algorithms` compatibility flag, Node ≥ 24.7
// as an experimental feature. The name is only offered when the runtime has it.
// ---------------------------------------------------------------------------------------------

export const MLKEM768_X25519 = "mlkem768x25519-sha256";
const MLKEM_PUBLIC_BYTES = 1184;
const MLKEM_CIPHERTEXT_BYTES = 1088;
const MLKEM_ALGO = { name: "ML-KEM-768" };

type MlKemUsage = "encapsulateBits" | "decapsulateBits";

/** The slice of the WICG modern-algorithms `SubtleCrypto` surface this module uses. */
type MlKemSubtle = {
  generateKey(
    algorithm: { name: string },
    extractable: boolean,
    usages: ReadonlyArray<MlKemUsage>,
  ): Promise<CryptoKeyPair | CryptoKey>;
  exportKey(format: "raw-public", key: CryptoKey): Promise<ArrayBuffer>;
  importKey(
    format: "raw-public",
    keyData: BufferSource,
    algorithm: { name: string },
    extractable: boolean,
    usages: ReadonlyArray<MlKemUsage>,
  ): Promise<CryptoKey>;
  encapsulateBits(
    algorithm: { name: string },
    publicKey: CryptoKey,
  ): Promise<{ sharedKey: ArrayBuffer; ciphertext: ArrayBuffer }>;
  decapsulateBits(
    algorithm: { name: string },
    privateKey: CryptoKey,
    ciphertext: BufferSource,
  ): Promise<ArrayBuffer>;
};

function isMlKemSubtle(subtle: SubtleCrypto): subtle is SubtleCrypto & MlKemSubtle {
  return (
    "encapsulateBits" in subtle &&
    typeof subtle.encapsulateBits === "function" &&
    "decapsulateBits" in subtle &&
    typeof subtle.decapsulateBits === "function"
  );
}

function mlKemSubtle(): MlKemSubtle | null {
  const subtle = crypto.subtle;
  return isMlKemSubtle(subtle) ? subtle : null;
}

let mlKemProbe: Promise<boolean> | null = null;

/** True when `crypto.subtle` can run ML-KEM-768 (probed once per isolate). */
export function mlKemAvailable(): Promise<boolean> {
  mlKemProbe ??= (async () => {
    const subtle = mlKemSubtle();
    if (!subtle) {
      return false;
    }
    try {
      await subtle.generateKey(MLKEM_ALGO, false, ["encapsulateBits", "decapsulateBits"]);
      return true;
    } catch {
      return false;
    }
  })();
  return mlKemProbe;
}

function requireMlKem(): MlKemSubtle {
  const subtle = mlKemSubtle();
  if (!subtle) {
    throw new SshError(
      `ssh: ${MLKEM768_X25519} needs Web Crypto ML-KEM (Workers: webcrypto_modern_algorithms)`,
    );
  }
  return subtle;
}

/** SSH string encoding of K = SHA-256(K_PQ || K_CL); the hybrid method does not use mpint. */
async function hybridSharedSecret(
  pq: Uint8Array,
  classical: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const joined = new Uint8Array(pq.length + classical.length);
  joined.set(pq, 0);
  joined.set(classical, pq.length);
  try {
    const digest = await sha256(joined);
    const out = new Writer(4 + digest.length).str(digest).bytes();
    digest.fill(0);
    return out;
  } finally {
    joined.fill(0);
  }
}

/** Client half of a key exchange: the public value to send, and how to turn the reply into K. */
export type ClientKex = {
  /** Q_C / C_INIT, sent in `SSH_MSG_KEX_ECDH_INIT` / `SSH_MSG_KEX_HYBRID_INIT`. */
  publicRaw: Uint8Array<ArrayBuffer>;
  /** Q_S / S_REPLY from the server → K, already SSH-encoded for the exchange hash. */
  finish(serverPublic: Uint8Array): Promise<Uint8Array<ArrayBuffer>>;
};

function isCurve25519(kexName: string): boolean {
  return kexName === "curve25519-sha256" || kexName === "curve25519-sha256@libssh.org";
}

/** True when the pipelined X25519 key generated before negotiation can be reused. */
export function kexUsesX25519(kexName: string): boolean {
  return isCurve25519(kexName) || kexName === MLKEM768_X25519;
}

export async function clientKexStart(
  kexName: string,
  x25519?: Promise<EphemeralKexKey>,
): Promise<ClientKex> {
  if (kexName === MLKEM768_X25519) {
    const subtle = requireMlKem();
    const [pair, classical] = await Promise.all([
      subtle.generateKey(MLKEM_ALGO, true, ["encapsulateBits", "decapsulateBits"]),
      x25519 ?? generateX25519(),
    ]);
    if (!("privateKey" in pair)) {
      throw new SshError("ssh: ml-kem keygen failed");
    }
    const pqPublic = new Uint8Array(await subtle.exportKey("raw-public", pair.publicKey));
    if (pqPublic.length !== MLKEM_PUBLIC_BYTES) {
      throw new SshError("ssh: unexpected ml-kem public key length");
    }
    const publicRaw = new Uint8Array(MLKEM_PUBLIC_BYTES + 32);
    publicRaw.set(pqPublic, 0);
    publicRaw.set(classical.publicRaw, MLKEM_PUBLIC_BYTES);
    return {
      publicRaw,
      finish: async (reply) => {
        if (reply.length !== MLKEM_CIPHERTEXT_BYTES + 32) {
          throw new SshError(`ssh: bad ${MLKEM768_X25519} reply length`);
        }
        let pq: Uint8Array;
        try {
          pq = new Uint8Array(
            await subtle.decapsulateBits(
              MLKEM_ALGO,
              pair.privateKey,
              asBufferSource(reply.subarray(0, MLKEM_CIPHERTEXT_BYTES)),
            ),
          );
        } catch {
          throw new SshError("ssh: ml-kem decapsulation failed");
        }
        const cl = await x25519Shared(classical.privateKey, reply.subarray(MLKEM_CIPHERTEXT_BYTES));
        try {
          return await hybridSharedSecret(pq, cl);
        } finally {
          zeroBytes(pq, cl);
        }
      },
    };
  }
  const eph = isCurve25519(kexName) && x25519 ? await x25519 : await generateKexKey(kexName);
  return {
    publicRaw: eph.publicRaw,
    finish: async (serverPublic) => {
      const raw = await computeKexShared(kexName, eph.privateKey, serverPublic);
      try {
        return sharedSecretMpint(raw);
      } finally {
        raw.fill(0);
      }
    },
  };
}

/** Server half: the client's public value → (Q_S / S_REPLY, SSH-encoded K). */
export async function serverKexRespond(
  kexName: string,
  clientPublic: Uint8Array,
): Promise<{ publicRaw: Uint8Array<ArrayBuffer>; sharedK: Uint8Array<ArrayBuffer> }> {
  if (kexName === MLKEM768_X25519) {
    const subtle = requireMlKem();
    if (clientPublic.length !== MLKEM_PUBLIC_BYTES + 32) {
      throw new SshError(`ssh: bad ${MLKEM768_X25519} init length`);
    }
    let encapsulated: { sharedKey: ArrayBuffer; ciphertext: ArrayBuffer };
    try {
      const peer = await subtle.importKey(
        "raw-public",
        asBufferSource(clientPublic.subarray(0, MLKEM_PUBLIC_BYTES)),
        MLKEM_ALGO,
        false,
        ["encapsulateBits"],
      );
      encapsulated = await subtle.encapsulateBits(MLKEM_ALGO, peer);
    } catch {
      throw new SshError("ssh: ml-kem encapsulation failed");
    }
    const classical = await generateX25519();
    const pq = new Uint8Array(encapsulated.sharedKey);
    const cl = await x25519Shared(classical.privateKey, clientPublic.subarray(MLKEM_PUBLIC_BYTES));
    const ciphertext = new Uint8Array(encapsulated.ciphertext);
    const publicRaw = new Uint8Array(ciphertext.length + 32);
    publicRaw.set(ciphertext, 0);
    publicRaw.set(classical.publicRaw, ciphertext.length);
    try {
      return { publicRaw, sharedK: await hybridSharedSecret(pq, cl) };
    } finally {
      zeroBytes(pq, cl);
    }
  }
  const eph = await generateKexKey(kexName);
  const raw = await computeKexShared(kexName, eph.privateKey, clientPublic);
  try {
    return { publicRaw: eph.publicRaw, sharedK: sharedSecretMpint(raw) };
  } finally {
    raw.fill(0);
  }
}

/** mpint encoding of the ECDH/X25519 shared secret, including its SSH length prefix. */
export function sharedSecretMpint(shared: Uint8Array): Uint8Array<ArrayBuffer> {
  return new Writer(shared.length + 5).mpint(shared).bytes();
}

/**
 * RFC 8731 / RFC 5656 exchange hash. Q_C and Q_S are SSH strings.
 * K is already SSH-encoded (mpint for ECDH/X25519, string for the ML-KEM hybrid).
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
  hash?: KexHash;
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
    return await digestHash(body, parts.hash ?? "SHA-256");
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
  hashAlgo: KexHash = "SHA-256",
): Promise<Uint8Array<ArrayBuffer>> {
  const initInput = new Writer(sharedMpint.length + hash.length + 1 + sessionId.length)
    .raw(sharedMpint)
    .raw(hash)
    .u8(letter.charCodeAt(0))
    .raw(sessionId)
    .bytes();
  let soFar: Uint8Array<ArrayBuffer>;
  try {
    soFar = await digestHash(initInput, hashAlgo);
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
      next = await digestHash(extInput, hashAlgo);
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

async function buildDirectionCipher(
  sharedMpint: Uint8Array,
  hash: Uint8Array,
  sessionId: Uint8Array,
  ivLetter: "A" | "B",
  keyLetter: "C" | "D",
  macLetter: "E" | "F",
  cipherName: string,
  macName: string,
  hashAlgo: KexHash,
): Promise<PacketCipher> {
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
  const [iv, key, macKey] = await Promise.all([
    deriveKey(sharedMpint, hash, ivLetter, sessionId, ivLen, hashAlgo),
    deriveKey(sharedMpint, hash, keyLetter, sessionId, keyLen, hashAlgo),
    mac
      ? deriveKey(sharedMpint, hash, macLetter, sessionId, mac.size, hashAlgo)
      : Promise.resolve(new Uint8Array(0)),
  ]);
  try {
    if (mac) {
      const [ck, mk] = await Promise.all([importAesCtr(key), importHmac(macKey, mac.hash)]);
      return new AesCtrCipher(ck, mk, iv, mac);
    }
    const ck = await importAesGcmKey(key);
    return new AesGcmCipher(ck, iv);
  } finally {
    zeroBytes(iv, key, macKey);
  }
}

export async function cipherPair(
  role: "client" | "server",
  sharedMpint: Uint8Array,
  hash: Uint8Array,
  sessionId: Uint8Array,
  cipherC2S: string,
  macC2S: string,
  cipherS2C: string = cipherC2S,
  macS2C: string = macC2S,
  hashAlgo: KexHash = "SHA-256",
): Promise<{ out: PacketCipher; inn: PacketCipher }> {
  const [c2s, s2c] = await Promise.all([
    buildDirectionCipher(sharedMpint, hash, sessionId, "A", "C", "E", cipherC2S, macC2S, hashAlgo),
    buildDirectionCipher(sharedMpint, hash, sessionId, "B", "D", "F", cipherS2C, macS2C, hashAlgo),
  ]);
  return role === "client" ? { out: c2s, inn: s2c } : { out: s2c, inn: c2s };
}
