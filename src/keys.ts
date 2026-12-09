import { asBufferSource, equalBytes, Reader, utf8, Writer, zeroBytes } from "./bytes.ts";
import { SshError } from "./errors.ts";

/** RFC 8410 PKCS8 prefix for a 32-byte Ed25519 seed. */
const ED25519_PKCS8_PREFIX = Uint8Array.from([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

const OPENSSH_KEY_MAGIC = utf8("openssh-key-v1\0");

/**
 * Imported Ed25519 or RSA identity. `CryptoKey` is not bound to a single request I/O context
 * on Cloudflare Workers, so callers can lazily parse once and cache the `Identity`
 * across requests in the isolate (especially important for passphrase-encrypted keys).
 */
export type Identity = {
  /** Key type. Absent means `ssh-ed25519`. */
  type?: "ssh-ed25519" | "ssh-rsa";
  /** The Ed25519 key, or the RSA key imported for `rsa-sha2-512`. */
  privateKey: CryptoKey;
  /** RSA only: the same key imported for `rsa-sha2-256`, tried when the server refuses SHA-512. */
  privateKeySha256?: CryptoKey;
  /** Raw Ed25519 public key. Empty for RSA. */
  publicRaw: Uint8Array<ArrayBuffer>;
  publicBlob: Uint8Array<ArrayBuffer>;
};

export type HostKeyInfo = {
  algo: string;
  blob: Uint8Array;
  fingerprint: string;
};

export type ParseKeyOptions = {
  /** Cap for bcrypt_pbkdf rounds when unwrapping encrypted keys (default 128, max 1024). */
  maxBcryptRounds?: number;
};

export async function generateEd25519(): Promise<Identity> {
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  if (!("privateKey" in pair)) {
    throw new SshError("ssh: ed25519 keygen failed");
  }
  const publicRaw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return {
    privateKey: pair.privateKey,
    publicRaw,
    publicBlob: ed25519PublicBlob(publicRaw),
  };
}

export function ed25519PublicBlob(publicRaw: Uint8Array): Uint8Array<ArrayBuffer> {
  if (publicRaw.length !== 32) {
    throw new SshError("ssh: ed25519 public key must be 32 bytes");
  }
  return new Writer(51).str("ssh-ed25519").str(publicRaw).bytes();
}

export function parseEd25519PublicBlob(blob: Uint8Array): Uint8Array<ArrayBuffer> {
  const r = new Reader(blob);
  const type = r.text();
  if (type !== "ssh-ed25519") {
    throw new SshError(`ssh: host key not wired: ${type}`);
  }
  const raw = r.str();
  if (raw.length !== 32 || r.remaining() !== 0) {
    throw new SshError("ssh: bad ed25519 public key");
  }
  return raw;
}

export async function importEd25519Seed(seed: Uint8Array): Promise<CryptoKey> {
  if (seed.length !== 32) {
    throw new SshError("ssh: ed25519 seed must be 32 bytes");
  }
  const pkcs8 = new Uint8Array(ED25519_PKCS8_PREFIX.length + 32);
  pkcs8.set(ED25519_PKCS8_PREFIX, 0);
  pkcs8.set(seed, ED25519_PKCS8_PREFIX.length);
  try {
    return await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
  } finally {
    pkcs8.fill(0);
  }
}

export async function identityFromSeed(seed: Uint8Array, publicRaw: Uint8Array): Promise<Identity> {
  const pubCopy = new Uint8Array(publicRaw.length);
  pubCopy.set(publicRaw);
  return {
    privateKey: await importEd25519Seed(seed),
    publicRaw: pubCopy,
    publicBlob: ed25519PublicBlob(pubCopy),
  };
}

async function importEd25519Public(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey("raw", asBufferSource(raw), { name: "Ed25519" }, true, ["verify"]);
}

export async function signEd25519(
  key: CryptoKey,
  data: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: "Ed25519" }, key, asBufferSource(data)),
  );
  return new Writer(83).str("ssh-ed25519").str(sig).bytes();
}

/** Public key signature algorithms `identity` can sign with, most preferred first. */
export function identityAlgorithms(identity: Identity): Array<string> {
  if (identity.type !== "ssh-rsa") {
    return ["ssh-ed25519"];
  }
  return identity.privateKeySha256 ? ["rsa-sha2-512", "rsa-sha2-256"] : ["rsa-sha2-512"];
}

/** SSH signature blob of `data` signed by `identity` with `algo` (one of {@link identityAlgorithms}). */
export async function signWithIdentity(
  identity: Identity,
  algo: string,
  data: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  if (identity.type !== "ssh-rsa") {
    if (algo !== "ssh-ed25519") {
      throw new SshError(`ssh: ed25519 identity cannot sign ${algo}`);
    }
    return signEd25519(identity.privateKey, data);
  }
  const key =
    algo === "rsa-sha2-512"
      ? identity.privateKey
      : algo === "rsa-sha2-256"
        ? identity.privateKeySha256
        : undefined;
  if (!key) {
    throw new SshError(`ssh: rsa identity cannot sign ${algo}`);
  }
  const sig = new Uint8Array(
    await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, asBufferSource(data)),
  );
  return new Writer(8 + algo.length + sig.length).str(algo).str(sig).bytes();
}

export async function verifyEd25519(
  publicRaw: Uint8Array,
  signatureBlob: Uint8Array,
  data: Uint8Array,
): Promise<boolean> {
  const r = new Reader(signatureBlob);
  if (r.text() !== "ssh-ed25519") {
    return false;
  }
  const sig = r.strView();
  if (sig.length !== 64 || r.remaining() !== 0) {
    return false;
  }
  const key = await importEd25519Public(publicRaw);
  return crypto.subtle.verify({ name: "Ed25519" }, key, asBufferSource(sig), asBufferSource(data));
}

/** Smallest RSA key accepted, in bits. OpenSSH accepts 1024; 2048 is the NIST floor. */
const RSA_MIN_BITS = 2048;
const RSA_MAX_BITS = 16_384;

const RSA_SIG_HASH = new Map<string, "SHA-256" | "SHA-512">([
  ["rsa-sha2-256", "SHA-256"],
  ["rsa-sha2-512", "SHA-512"],
]);

function base64Url(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) {
    bin += String.fromCharCode(b);
  }
  return btoa(bin).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

/** An unsigned SSH mpint's magnitude, leading zero bytes removed. Negative values are refused. */
function mpintMagnitude(value: Uint8Array): Uint8Array {
  if (value.length > 0 && (value[0] & 0x80) !== 0) {
    throw new SshError("ssh: bad rsa public key");
  }
  let start = 0;
  while (start < value.length && value[start] === 0) {
    start++;
  }
  return value.subarray(start);
}

/** Bit length of a big-endian magnitude with no leading zero byte. */
function bitLength(value: Uint8Array): number {
  return value.length === 0 ? 0 : (value.length - 1) * 8 + (32 - Math.clz32(value[0]));
}

/**
 * Verifies a server's KEXDH_REPLY signature over `data` (the exchange hash).
 * `algo` is the negotiated host key algorithm: `ssh-ed25519`, `rsa-sha2-512` or `rsa-sha2-256`.
 * The key blob must match the algorithm (`ssh-rsa` for both RSA signatures), and the
 * signature must name the negotiated algorithm, so an `ssh-rsa` (SHA-1) signature is refused.
 */
export async function verifyHostSignature(
  algo: string,
  hostBlob: Uint8Array,
  signatureBlob: Uint8Array,
  data: Uint8Array,
): Promise<boolean> {
  if (algo === "ssh-ed25519") {
    return verifyEd25519(parseEd25519PublicBlob(hostBlob), signatureBlob, data);
  }
  const hash = RSA_SIG_HASH.get(algo);
  if (!hash) {
    throw new SshError(`ssh: host key not wired: ${algo}`);
  }
  const key = new Reader(hostBlob);
  const type = key.text();
  if (type !== "ssh-rsa") {
    throw new SshError(`ssh: host key type ${type} does not match ${algo}`);
  }
  const e = mpintMagnitude(key.strView());
  const n = mpintMagnitude(key.strView());
  if (
    key.remaining() !== 0 ||
    e.length === 0 ||
    ((e.at(-1) ?? 0) & 1) === 0 ||
    (e.length === 1 && e[0] < 3)
  ) {
    throw new SshError("ssh: bad rsa public key");
  }
  const bits = bitLength(n);
  if (bits < RSA_MIN_BITS || bits > RSA_MAX_BITS) {
    throw new SshError(`ssh: rsa host key size not accepted: ${bits} bits`);
  }
  const sig = new Reader(signatureBlob);
  if (sig.text() !== algo) {
    return false;
  }
  const raw = sig.strView();
  if (sig.remaining() !== 0 || raw.length > n.length) {
    return false;
  }
  // RFC 8332 allows a signature shorter than the modulus; Web Crypto wants it left-padded.
  const padded = new Uint8Array(n.length);
  padded.set(raw, n.length - raw.length);
  let publicKey: CryptoKey;
  try {
    publicKey = await crypto.subtle.importKey(
      "jwk",
      { kty: "RSA", n: base64Url(n), e: base64Url(e), ext: true },
      { name: "RSASSA-PKCS1-v1_5", hash },
      false,
      ["verify"],
    );
  } catch {
    throw new SshError("ssh: bad rsa public key");
  }
  return crypto.subtle.verify("RSASSA-PKCS1-v1_5", publicKey, padded, asBufferSource(data));
}

function toBigInt(magnitude: Uint8Array): bigint {
  let value = 0n;
  for (const b of magnitude) {
    value = (value << 8n) | BigInt(b);
  }
  return value;
}

function fromBigInt(value: bigint): Uint8Array {
  const hex = value.toString(16);
  const padded = hex.length % 2 === 0 ? hex : `0${hex}`;
  const out = new Uint8Array(padded.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(padded.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

/**
 * Imports an openssh-key-v1 `ssh-rsa` private key (`n`, `e`, `d`, `iqmp`, `p`, `q`) for
 * `rsa-sha2-512` and `rsa-sha2-256` signing. `outerPublic` must be its public blob.
 */
async function rsaIdentity(parsed: Reader, outerPublic: Uint8Array): Promise<Identity> {
  const [n, e, d, iqmp, p, q] = Array.from({ length: 6 }, () => mpintMagnitude(parsed.strView()));
  const bits = bitLength(n);
  if (bits < RSA_MIN_BITS || bits > RSA_MAX_BITS) {
    throw new SshError(`ssh: rsa key size not accepted: ${bits} bits`);
  }
  const [bn, bd, bp, bq] = [n, d, p, q].map(toBigInt);
  if (bp * bq !== bn || e.length === 0 || d.length === 0) {
    throw new SshError("ssh: bad rsa private key");
  }
  const publicBlob = new Writer(32 + n.length + e.length).str("ssh-rsa").mpint(e).mpint(n).bytes();
  if (!equalBytes(outerPublic, publicBlob)) {
    throw new SshError("ssh: rsa public key mismatch");
  }
  const jwk: JsonWebKey = {
    kty: "RSA",
    n: base64Url(n),
    e: base64Url(e),
    d: base64Url(d),
    p: base64Url(p),
    q: base64Url(q),
    dp: base64Url(fromBigInt(bd % (bp - 1n))),
    dq: base64Url(fromBigInt(bd % (bq - 1n))),
    qi: base64Url(iqmp),
  };
  const importFor = async (hash: "SHA-256" | "SHA-512") => {
    try {
      return await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash }, false, [
        "sign",
      ]);
    } catch {
      throw new SshError("ssh: bad rsa private key");
    }
  };
  return {
    type: "ssh-rsa",
    privateKey: await importFor("SHA-512"),
    privateKeySha256: await importFor("SHA-256"),
    publicRaw: new Uint8Array(0),
    publicBlob,
  };
}

export async function fingerprint(blob: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", asBufferSource(blob)));
  let bin = "";
  for (const b of digest) {
    bin += String.fromCharCode(b);
  }
  return `SHA256:${btoa(bin).replace(/=+$/, "")}`;
}

/**
 * openssh-key-v1 `ssh-ed25519` or `ssh-rsa` (2048 to 16384 bits, signing `rsa-sha2-512` or
 * `rsa-sha2-256`; never SHA-1 `ssh-rsa`).
 * `none` is clear. `aes128-ctr` / `aes256-ctr` with kdf `bcrypt` is unwrapped
 * with a lazy-loaded bcrypt_pbkdf so unencrypted keys and password auth pay no
 * cold-start cost.
 *
 * Workers note: prefer unencrypted Ed25519 keys stored in Workers Secrets, or
 * lazily parse encrypted PEM keys once and cache the returned `Identity` inside
 * the isolate to avoid repeating bcrypt CPU cost on every request.
 */
export async function parseOpenSshPrivate(
  pem: string,
  passphrase?: string,
  options?: ParseKeyOptions,
): Promise<Identity> {
  const body = pem.replaceAll(/-----[^-]+-----/g, "").replaceAll(/\s+/g, "");
  let decoded: string;
  try {
    decoded = atob(body);
  } catch {
    throw new SshError("ssh: invalid base64 in OpenSSH key");
  }
  const bin = Uint8Array.from(decoded, (c) => c.charCodeAt(0));
  let secret: Uint8Array = new Uint8Array(0);
  let priv: Uint8Array = new Uint8Array(0);
  try {
    if (
      bin.length < OPENSSH_KEY_MAGIC.length ||
      !equalBytes(bin.subarray(0, OPENSSH_KEY_MAGIC.length), OPENSSH_KEY_MAGIC)
    ) {
      throw new SshError("ssh: not an openssh-key-v1 key");
    }
    const r = new Reader(bin.subarray(OPENSSH_KEY_MAGIC.length));
    const cipher = r.text();
    const kdf = r.text();
    const kdfOpts = r.strView();
    if (r.u32() !== 1) {
      throw new SshError("ssh: expected a single key");
    }
    const outerPublic = r.strView();
    secret = r.strView();
    if (cipher !== "none" || kdf !== "none") {
      if (!passphrase) {
        throw new SshError("ssh: encrypted OpenSSH key needs a passphrase");
      }
      if (kdf !== "bcrypt") {
        throw new SshError(`ssh: kdf not wired: ${kdf}`);
      }
      const keyLen = cipher === "aes256-ctr" ? 32 : cipher === "aes128-ctr" ? 16 : 0;
      if (keyLen === 0) {
        throw new SshError(`ssh: private key cipher not wired: ${cipher}`);
      }
      const optsReader = new Reader(kdfOpts);
      const salt = optsReader.strView();
      const rounds = optsReader.u32();
      const { bcryptPbkdf } = await import("./bcrypt.ts");
      const passBytes = utf8(passphrase);
      let material: Uint8Array<ArrayBuffer> = new Uint8Array(0);
      try {
        material = await bcryptPbkdf(passBytes, salt, rounds, keyLen + 16, {
          maxRounds: options?.maxBcryptRounds,
        });
        const cryptoKey = await crypto.subtle.importKey(
          "raw",
          material.subarray(0, keyLen),
          { name: "AES-CTR" },
          false,
          ["decrypt"],
        );
        secret = new Uint8Array(
          await crypto.subtle.decrypt(
            { name: "AES-CTR", counter: material.subarray(keyLen), length: 128 },
            cryptoKey,
            asBufferSource(secret),
          ),
        );
      } finally {
        zeroBytes(passBytes, material);
      }
    }
    const parsed = new Reader(secret);
    const checkA = parsed.u32();
    const checkB = parsed.u32();
    if (checkA !== checkB) {
      throw new SshError("ssh: bad openssh checkint");
    }
    const type = parsed.text();
    let identity: () => Promise<Identity>;
    if (type === "ssh-rsa") {
      const rsa = await rsaIdentity(parsed, outerPublic);
      identity = async () => rsa;
    } else if (type === "ssh-ed25519") {
      const publicRaw = parsed.str();
      priv = parsed.strView();
      if (publicRaw.length !== 32 || priv.length !== 64) {
        throw new SshError("ssh: bad ed25519 private key");
      }
      if (
        !equalBytes(priv.subarray(32), publicRaw) ||
        !equalBytes(outerPublic, ed25519PublicBlob(publicRaw))
      ) {
        throw new SshError("ssh: ed25519 public key mismatch");
      }
      const seed = priv.subarray(0, 32);
      identity = () => identityFromSeed(seed, publicRaw);
    } else {
      throw new SshError(`ssh: private key not wired: ${type}`);
    }
    parsed.strView();
    for (let i = 1; parsed.remaining() > 0; i++) {
      if (parsed.u8() !== (i & 0xff)) {
        throw new SshError("ssh: bad openssh padding");
      }
    }
    return await identity();
  } finally {
    zeroBytes(bin, secret, priv);
  }
}
