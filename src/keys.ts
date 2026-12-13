import { asBufferSource, equalBytes, Reader, toHex, utf8, Writer, zeroBytes } from "./bytes.ts";
import { SshError } from "./errors.ts";

/** RFC 8410 PKCS8 prefix for a 32-byte Ed25519 seed. */
const ED25519_PKCS8_PREFIX = Uint8Array.from([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

/** AlgorithmIdentifier for rsaEncryption (1.2.840.113549.1.1.1) + NULL. */
const RSA_PKCS8_ALGO = Uint8Array.from([
  0x02, 0x01, 0x00, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
  0x05, 0x00,
]);

const OPENSSH_KEY_MAGIC = utf8("openssh-key-v1\0");

export type KeyAlgorithm =
  | "ssh-ed25519"
  | "ssh-rsa"
  | "ecdsa-sha2-nistp256"
  | "ecdsa-sha2-nistp384"
  | "ecdsa-sha2-nistp521";

export type EcdsaCurve = "P-256" | "P-384" | "P-521";

type EcdsaSpec = {
  algo: "ecdsa-sha2-nistp256" | "ecdsa-sha2-nistp384" | "ecdsa-sha2-nistp521";
  curveId: "nistp256" | "nistp384" | "nistp521";
  namedCurve: EcdsaCurve;
  hash: "SHA-256" | "SHA-384" | "SHA-512";
  coordBytes: 32 | 48 | 66;
  oidHex: string;
};

const ECDSA_SPECS: ReadonlyArray<EcdsaSpec> = [
  {
    algo: "ecdsa-sha2-nistp256",
    curveId: "nistp256",
    namedCurve: "P-256",
    hash: "SHA-256",
    coordBytes: 32,
    oidHex: "2a8648ce3d030107",
  },
  {
    algo: "ecdsa-sha2-nistp384",
    curveId: "nistp384",
    namedCurve: "P-384",
    hash: "SHA-384",
    coordBytes: 48,
    oidHex: "2b81040022",
  },
  {
    algo: "ecdsa-sha2-nistp521",
    curveId: "nistp521",
    namedCurve: "P-521",
    hash: "SHA-512",
    coordBytes: 66,
    oidHex: "2b81040023",
  },
];

const ECDSA_BY_ALGO = new Map<string, EcdsaSpec>(ECDSA_SPECS.map((s) => [s.algo, s]));
const ECDSA_BY_CURVE = new Map<EcdsaCurve, EcdsaSpec>(ECDSA_SPECS.map((s) => [s.namedCurve, s]));
const ECDSA_BY_OID = new Map<string, EcdsaSpec>(ECDSA_SPECS.map((s) => [s.oidHex, s]));

/**
 * Imported Ed25519, RSA, or ECDSA identity. `CryptoKey` is not bound to a single request I/O
 * context on Cloudflare Workers, so callers can lazily parse once and cache the `Identity`
 * across requests in the isolate (especially important for passphrase-encrypted keys).
 */
export type Identity = {
  /** Key type. Absent means `ssh-ed25519`. */
  type?: KeyAlgorithm;
  /** The Ed25519/ECDSA key, or the RSA key imported for `rsa-sha2-512`. */
  privateKey: CryptoKey;
  /** RSA only: the same key imported for `rsa-sha2-256`, tried when the server refuses SHA-512. */
  privateKeySha256?: CryptoKey;
  /** Raw Ed25519 public key (32 bytes) or ECDSA uncompressed point. Empty for RSA. */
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
    type: "ssh-ed25519",
    privateKey: pair.privateKey,
    publicRaw,
    publicBlob: ed25519PublicBlob(publicRaw),
  };
}

/** Generate an RSA identity (2048 to 16384 bits, signing `rsa-sha2-512` and `rsa-sha2-256`). */
export async function generateRsa(bits = 2048): Promise<Identity> {
  if (!Number.isInteger(bits) || bits < RSA_MIN_BITS || bits > RSA_MAX_BITS) {
    throw new SshError(`ssh: rsa key size not accepted: ${bits} bits`);
  }
  const pair = await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: bits,
      publicExponent: Uint8Array.of(1, 0, 1),
      hash: "SHA-512",
    },
    true,
    ["sign", "verify"],
  );
  if (!("privateKey" in pair)) {
    throw new SshError("ssh: rsa keygen failed");
  }
  const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  return rsaIdentityFromJwk(jwk);
}

/** Generate an ECDSA identity (`P-256`, `P-384`, or `P-521`). */
export async function generateEcdsa(curve: EcdsaCurve = "P-256"): Promise<Identity> {
  const spec = ECDSA_BY_CURVE.get(curve);
  if (!spec) {
    throw new SshError(`ssh: unsupported ecdsa curve: ${curve}`);
  }
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: curve }, true, [
    "sign",
    "verify",
  ]);
  if (!("privateKey" in pair)) {
    throw new SshError("ssh: ecdsa keygen failed");
  }
  const publicRaw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  return {
    type: spec.algo,
    privateKey: pair.privateKey,
    publicRaw,
    publicBlob: ecdsaPublicBlob(spec, publicRaw),
  };
}

/** Format an identity's public key in OpenSSH `authorized_keys` format. */
export function formatPublicKey(identity: Identity, comment?: string): string {
  const type = identity.type ?? "ssh-ed25519";
  let bin = "";
  for (const b of identity.publicBlob) {
    bin += String.fromCharCode(b);
  }
  const b64 = btoa(bin);
  return comment ? `${type} ${b64} ${comment}` : `${type} ${b64}`;
}

export function ed25519PublicBlob(publicRaw: Uint8Array): Uint8Array<ArrayBuffer> {
  if (publicRaw.length !== 32) {
    throw new SshError("ssh: ed25519 public key must be 32 bytes");
  }
  return new Writer(51).str("ssh-ed25519").str(publicRaw).bytes();
}

function ecdsaPublicBlob(spec: EcdsaSpec, publicRaw: Uint8Array): Uint8Array<ArrayBuffer> {
  if (publicRaw.length !== 1 + spec.coordBytes * 2 || publicRaw[0] !== 0x04) {
    throw new SshError(`ssh: bad ${spec.algo} public key`);
  }
  return new Writer(16 + spec.algo.length + spec.curveId.length + publicRaw.length)
    .str(spec.algo)
    .str(spec.curveId)
    .str(publicRaw)
    .bytes();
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
    type: "ssh-ed25519",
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
  const type = identity.type ?? "ssh-ed25519";
  if (type === "ssh-rsa") {
    return identity.privateKeySha256 ? ["rsa-sha2-512", "rsa-sha2-256"] : ["rsa-sha2-512"];
  }
  return [type];
}

/** SSH signature blob of `data` signed by `identity` with `algo` (one of {@link identityAlgorithms}). */
export async function signWithIdentity(
  identity: Identity,
  algo: string,
  data: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  const type = identity.type ?? "ssh-ed25519";
  if (type === "ssh-ed25519") {
    if (algo !== "ssh-ed25519") {
      throw new SshError(`ssh: ed25519 identity cannot sign ${algo}`);
    }
    return signEd25519(identity.privateKey, data);
  }
  const ecSpec = ECDSA_BY_ALGO.get(type);
  if (ecSpec) {
    if (algo !== ecSpec.algo) {
      throw new SshError(`ssh: ${ecSpec.algo} identity cannot sign ${algo}`);
    }
    const rawSig = new Uint8Array(
      await crypto.subtle.sign(
        { name: "ECDSA", hash: ecSpec.hash },
        identity.privateKey,
        asBufferSource(data),
      ),
    );
    if (rawSig.length !== ecSpec.coordBytes * 2) {
      throw new SshError(`ssh: bad ${ecSpec.algo} signature length`);
    }
    const rBytes = rawSig.subarray(0, ecSpec.coordBytes);
    const sBytes = rawSig.subarray(ecSpec.coordBytes);
    const inner = new Writer(10 + rawSig.length).mpint(rBytes).mpint(sBytes).bytes();
    return new Writer(8 + algo.length + inner.length).str(algo).str(inner).bytes();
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

async function verifyEcdsa(
  spec: EcdsaSpec,
  hostBlob: Uint8Array,
  signatureBlob: Uint8Array,
  data: Uint8Array,
): Promise<boolean> {
  const key = new Reader(hostBlob);
  const type = key.text();
  if (type !== spec.algo) {
    throw new SshError(`ssh: host key type ${type} does not match ${spec.algo}`);
  }
  const curveId = key.text();
  const point = key.strView();
  if (
    key.remaining() !== 0 ||
    curveId !== spec.curveId ||
    point.length !== 1 + spec.coordBytes * 2 ||
    point[0] !== 0x04
  ) {
    throw new SshError(`ssh: bad ${spec.algo} public key`);
  }
  const sig = new Reader(signatureBlob);
  if (sig.text() !== spec.algo) {
    return false;
  }
  const innerBytes = sig.strView();
  if (sig.remaining() !== 0) {
    return false;
  }
  const inner = new Reader(innerBytes);
  const rMag = mpintMagnitude(inner.strView());
  const sMag = mpintMagnitude(inner.strView());
  if (inner.remaining() !== 0 || rMag.length > spec.coordBytes || sMag.length > spec.coordBytes) {
    return false;
  }
  const p1363 = new Uint8Array(spec.coordBytes * 2);
  p1363.set(rMag, spec.coordBytes - rMag.length);
  p1363.set(sMag, spec.coordBytes * 2 - sMag.length);
  let publicKey: CryptoKey;
  try {
    publicKey = await crypto.subtle.importKey(
      "raw",
      asBufferSource(point),
      { name: "ECDSA", namedCurve: spec.namedCurve },
      false,
      ["verify"],
    );
  } catch {
    throw new SshError(`ssh: bad ${spec.algo} public key`);
  }
  return crypto.subtle.verify(
    { name: "ECDSA", hash: spec.hash },
    publicKey,
    p1363,
    asBufferSource(data),
  );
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

function fromBase64Url(value: string): Uint8Array<ArrayBuffer> {
  const padded = value.replaceAll("-", "+").replaceAll("_", "/");
  const mod = padded.length % 4;
  const full = mod === 0 ? padded : padded + "=".repeat(4 - mod);
  const bin = atob(full);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

/** An unsigned SSH mpint's magnitude, leading zero bytes removed. Negative values are refused. */
function mpintMagnitude(value: Uint8Array): Uint8Array {
  if (value.length > 0 && (value[0] & 0x80) !== 0) {
    throw new SshError("ssh: bad mpint");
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
 * Verifies a peer's SSH signature over `data` (exchange hash or userauth payload).
 * Supports `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `rsa-sha2-512`, and `rsa-sha2-256`.
 * SHA-1 `ssh-rsa` signatures are refused.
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
  const ecSpec = ECDSA_BY_ALGO.get(algo);
  if (ecSpec) {
    return verifyEcdsa(ecSpec, hostBlob, signatureBlob, data);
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

async function rsaIdentityFromJwk(jwk: JsonWebKey): Promise<Identity> {
  if (!jwk.n || !jwk.e || !jwk.d) {
    throw new SshError("ssh: bad rsa private key");
  }
  const n = fromBase64Url(jwk.n);
  const e = fromBase64Url(jwk.e);
  const bits = bitLength(n);
  if (bits < RSA_MIN_BITS || bits > RSA_MAX_BITS) {
    throw new SshError(`ssh: rsa key size not accepted: ${bits} bits`);
  }
  const publicBlob = new Writer(32 + n.length + e.length).str("ssh-rsa").mpint(e).mpint(n).bytes();
  const cleanJwk: JsonWebKey = {
    kty: "RSA",
    n: jwk.n,
    e: jwk.e,
    d: jwk.d,
    p: jwk.p,
    q: jwk.q,
    dp: jwk.dp,
    dq: jwk.dq,
    qi: jwk.qi,
  };
  const importFor = async (hash: "SHA-256" | "SHA-512") => {
    try {
      return await crypto.subtle.importKey(
        "jwk",
        cleanJwk,
        { name: "RSASSA-PKCS1-v1_5", hash },
        false,
        ["sign"],
      );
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

/**
 * Imports an openssh-key-v1 `ssh-rsa` private key (`n`, `e`, `d`, `iqmp`, `p`, `q`) for
 * `rsa-sha2-512` and `rsa-sha2-256` signing. `outerPublic` must be its public blob.
 */
async function rsaIdentity(parsed: Reader, outerPublic: Uint8Array): Promise<Identity> {
  const [n, e, d, iqmp, p, q] = Array.from({ length: 6 }, () => mpintMagnitude(parsed.strView()));
  const jwk = rsaPrivateJwk({ n, e, d, p, q, iqmp });
  const publicBlob = new Writer(32 + n.length + e.length).str("ssh-rsa").mpint(e).mpint(n).bytes();
  if (!equalBytes(outerPublic, publicBlob)) {
    throw new SshError("ssh: rsa public key mismatch");
  }
  return rsaIdentityFromJwk(jwk);
}

/**
 * Validate RSA private key magnitudes and build the CRT JWK WebCrypto imports. The one place
 * that derives `dp`/`dq`, shared by every private key format.
 */
function rsaPrivateJwk(key: {
  n: Uint8Array;
  e: Uint8Array;
  d: Uint8Array;
  p: Uint8Array;
  q: Uint8Array;
  iqmp: Uint8Array;
}): JsonWebKey {
  const { n, e, d, p, q, iqmp } = key;
  const bits = bitLength(n);
  if (bits < RSA_MIN_BITS || bits > RSA_MAX_BITS) {
    throw new SshError(`ssh: rsa key size not accepted: ${bits} bits`);
  }
  const [bn, bd, bp, bq] = [n, d, p, q].map(toBigInt);
  // p or q of 1 satisfies p * q = n for a bogus key and would divide by zero below.
  if (bp <= 1n || bq <= 1n || bp * bq !== bn || e.length === 0 || d.length === 0) {
    throw new SshError("ssh: bad rsa private key");
  }
  return {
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
}

async function ecdsaIdentityFromPointAndScalar(
  spec: EcdsaSpec,
  point: Uint8Array,
  dMag: Uint8Array,
): Promise<Identity> {
  if (point.length !== 1 + spec.coordBytes * 2 || point[0] !== 0x04) {
    throw new SshError(`ssh: bad ${spec.algo} public key`);
  }
  if (dMag.length === 0 || dMag.length > spec.coordBytes) {
    throw new SshError(`ssh: bad ${spec.algo} private key`);
  }
  const x = point.subarray(1, 1 + spec.coordBytes);
  const y = point.subarray(1 + spec.coordBytes);
  const dPadded = new Uint8Array(spec.coordBytes);
  dPadded.set(dMag, spec.coordBytes - dMag.length);
  const jwk: JsonWebKey = {
    kty: "EC",
    crv: spec.namedCurve,
    x: base64Url(x),
    y: base64Url(y),
    d: base64Url(dPadded),
  };
  let privateKey: CryptoKey;
  try {
    privateKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "ECDSA", namedCurve: spec.namedCurve },
      false,
      ["sign"],
    );
  } catch {
    throw new SshError(`ssh: bad ${spec.algo} private key`);
  } finally {
    dPadded.fill(0);
  }
  const publicRaw = new Uint8Array(point.length);
  publicRaw.set(point);
  return {
    type: spec.algo,
    privateKey,
    publicRaw,
    publicBlob: ecdsaPublicBlob(spec, publicRaw),
  };
}

async function ecdsaIdentity(
  spec: EcdsaSpec,
  parsed: Reader,
  outerPublic: Uint8Array,
): Promise<Identity> {
  const curveId = parsed.text();
  if (curveId !== spec.curveId) {
    throw new SshError(`ssh: bad ${spec.algo} curve: ${curveId}`);
  }
  const point = parsed.strView();
  const dMag = mpintMagnitude(parsed.strView());
  const identity = await ecdsaIdentityFromPointAndScalar(spec, point, dMag);
  if (!equalBytes(outerPublic, identity.publicBlob)) {
    throw new SshError(`ssh: ${spec.algo} public key mismatch`);
  }
  return identity;
}

export async function fingerprint(blob: Uint8Array): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", asBufferSource(blob)));
  let bin = "";
  for (const b of digest) {
    bin += String.fromCharCode(b);
  }
  return `SHA256:${btoa(bin).replace(/=+$/, "")}`;
}

function decodeBase64(b64: string): Uint8Array<ArrayBuffer> {
  let decoded: string;
  try {
    decoded = atob(b64);
  } catch {
    throw new SshError("ssh: invalid base64 in key");
  }
  return Uint8Array.from(decoded, (c) => c.charCodeAt(0));
}

/**
 * Base64 body of the `-----BEGIN <label>-----` block. Other blocks in the same file (e.g. the
 * `EC PARAMETERS` block `openssl ecparam -genkey` writes first, or a bundled certificate) and
 * RFC 1421 header lines are ignored.
 */
function pemBody(pem: string, label: string): Uint8Array<ArrayBuffer> {
  const begin = `-----BEGIN ${label}-----`;
  const start = pem.indexOf(begin);
  if (start < 0) {
    // Bare base64 (no armour) is accepted as before.
    return decodeBase64(pem.replaceAll(/-----[^-]+-----/g, "").replaceAll(/\s+/g, ""));
  }
  const end = pem.indexOf(`-----END ${label}-----`, start + begin.length);
  if (end < 0) {
    throw new SshError(`ssh: unterminated ${label} block`);
  }
  const body = pem
    .slice(start + begin.length, end)
    .split(/\r?\n/)
    .filter((line) => !line.includes(":"))
    .join("")
    .replaceAll(/\s+/g, "");
  return decodeBase64(body);
}

/**
 * Parse an `openssh-key-v1` private key (`ssh-ed25519`, `ssh-rsa`, or `ecdsa-sha2-nistp256/384/521`).
 * `none` is clear; `aes128-ctr` / `aes256-ctr` with kdf `bcrypt` is unwrapped with lazy-loaded
 * `bcrypt_pbkdf`.
 */
export async function parseOpenSshPrivate(
  pem: string,
  passphrase?: string,
  options?: ParseKeyOptions,
): Promise<Identity> {
  const bin = pemBody(pem, "OPENSSH PRIVATE KEY");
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
    const ecSpec = ECDSA_BY_ALGO.get(type);
    if (type === "ssh-rsa") {
      const rsa = await rsaIdentity(parsed, outerPublic);
      identity = async () => rsa;
    } else if (ecSpec) {
      const ec = await ecdsaIdentity(ecSpec, parsed, outerPublic);
      identity = async () => ec;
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

/**
 * Unified private key parser supporting:
 * - OpenSSH (`-----BEGIN OPENSSH PRIVATE KEY-----`, clear or `aes*-ctr` + `bcrypt`)
 * - PKCS#8 (`-----BEGIN PRIVATE KEY-----`, Ed25519 / RSA / ECDSA)
 * - Encrypted PKCS#8 (`-----BEGIN ENCRYPTED PRIVATE KEY-----`, PBES2: PBKDF2 + AES-CBC)
 * - PKCS#1 (`-----BEGIN RSA PRIVATE KEY-----`, unencrypted)
 * - SEC1 (`-----BEGIN EC PRIVATE KEY-----`, unencrypted)
 * - PuTTY PPK (`PuTTY-User-Key-File-2` / `3`, unencrypted)
 */
export async function parsePrivateKey(
  input: string,
  passphrase?: string,
  options?: ParseKeyOptions,
): Promise<Identity> {
  const trimmed = input.trim();
  if (trimmed.includes("BEGIN OPENSSH PRIVATE KEY")) {
    return parseOpenSshPrivate(trimmed, passphrase, options);
  }
  if (trimmed.includes("BEGIN ENCRYPTED PRIVATE KEY")) {
    if (passphrase === undefined) {
      throw new SshError("ssh: encrypted PKCS#8 key needs a passphrase");
    }
    return parseEncryptedPkcs8Pem(trimmed, passphrase);
  }
  if (/^Proc-Type:\s*4,\s*ENCRYPTED/m.test(trimmed)) {
    // Legacy OpenSSL PEM encryption derives keys with MD5 (EVP_BytesToKey); Web Crypto has none.
    throw new SshError(
      "ssh: legacy encrypted PEM (Proc-Type: 4,ENCRYPTED) is not supported; convert with " +
        "`ssh-keygen -p -f key` (OpenSSH format) or `openssl pkcs8 -topk8 -v2 aes-256-cbc`",
    );
  }
  if (trimmed.includes("BEGIN PRIVATE KEY")) {
    return parsePkcs8Pem(trimmed);
  }
  if (trimmed.includes("BEGIN RSA PRIVATE KEY")) {
    return parsePkcs1RsaPem(trimmed);
  }
  if (trimmed.includes("BEGIN EC PRIVATE KEY")) {
    return parseSec1EcPem(trimmed);
  }
  if (trimmed.startsWith("PuTTY-User-Key-File-")) {
    return parsePuttyPpk(trimmed);
  }
  throw new SshError("ssh: unsupported private key format");
}

function encodeDerLength(len: number): Uint8Array {
  if (len < 0x80) {
    return Uint8Array.of(len);
  }
  const bytes: Array<number> = [];
  let v = len;
  while (v > 0) {
    bytes.unshift(v & 0xff);
    v >>>= 8;
  }
  return Uint8Array.from([0x80 | bytes.length, ...bytes]);
}

function wrapDerTlv(tag: number, content: Uint8Array): Uint8Array<ArrayBuffer> {
  const lenBytes = encodeDerLength(content.length);
  const out = new Uint8Array(1 + lenBytes.length + content.length);
  out[0] = tag;
  out.set(lenBytes, 1);
  out.set(content, 1 + lenBytes.length);
  return out;
}

function readDerTlv(buf: Uint8Array, offset: number) {
  if (offset + 2 > buf.length) {
    throw new SshError("ssh: truncated DER key");
  }
  const tag = buf[offset];
  let len = buf[offset + 1];
  let pos = offset + 2;
  if ((len & 0x80) !== 0) {
    const count = len & 0x7f;
    if (count === 0 || count > 4 || pos + count > buf.length) {
      throw new SshError("ssh: bad DER length");
    }
    len = 0;
    for (let i = 0; i < count; i++) {
      len = (len << 8) | buf[pos++];
    }
  }
  if (pos + len > buf.length) {
    throw new SshError("ssh: truncated DER value");
  }
  return { tag, value: buf.subarray(pos, pos + len), next: pos + len };
}

async function parsePkcs8Der(der: Uint8Array<ArrayBuffer>): Promise<Identity> {
  // Try Ed25519 -> RSA -> ECDSA curves via WebCrypto PKCS#8 import.
  try {
    const key = await crypto.subtle.importKey("pkcs8", der, { name: "Ed25519" }, true, ["sign"]);
    const jwk = await crypto.subtle.exportKey("jwk", key);
    if (jwk.x && jwk.d) {
      return await identityFromSeed(fromBase64Url(jwk.d), fromBase64Url(jwk.x));
    }
  } catch {
    /* not Ed25519 */
  }
  let rsaJwk: JsonWebKey | null = null;
  try {
    const key = await crypto.subtle.importKey(
      "pkcs8",
      der,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-512" },
      true,
      ["sign"],
    );
    rsaJwk = await crypto.subtle.exportKey("jwk", key);
  } catch {
    /* not RSA */
  }
  if (rsaJwk) {
    // Outside the try: a real RSA key's errors (e.g. too small) must not be masked.
    return await rsaIdentityFromJwk(rsaJwk);
  }
  for (const spec of ECDSA_SPECS) {
    try {
      const key = await crypto.subtle.importKey(
        "pkcs8",
        der,
        { name: "ECDSA", namedCurve: spec.namedCurve },
        true,
        ["sign"],
      );
      const jwk = await crypto.subtle.exportKey("jwk", key);
      if (jwk.x && jwk.y && jwk.d) {
        const x = fromBase64Url(jwk.x);
        const y = fromBase64Url(jwk.y);
        const point = new Uint8Array(1 + spec.coordBytes * 2);
        point[0] = 0x04;
        point.set(x, 1 + spec.coordBytes - x.length);
        point.set(y, 1 + spec.coordBytes * 2 - y.length);
        return await ecdsaIdentityFromPointAndScalar(spec, point, fromBase64Url(jwk.d));
      }
    } catch {
      /* try next curve */
    }
  }
  throw new SshError("ssh: unsupported PKCS#8 private key");
}

async function parsePkcs8Pem(pem: string): Promise<Identity> {
  const der = pemBody(pem, "PRIVATE KEY");
  try {
    return await parsePkcs8Der(der);
  } finally {
    der.fill(0);
  }
}

const OID = {
  pbes2: "2a864886f70d01050d",
  pbkdf2: "2a864886f70d01050c",
  aes128cbc: "608648016503040102",
  aes256cbc: "60864801650304012a",
} as const;

const PBKDF2_PRF = new Map<string, string>([
  ["2a864886f70d0207", "SHA-1"],
  ["2a864886f70d0209", "SHA-256"],
  ["2a864886f70d020a", "SHA-384"],
  ["2a864886f70d020b", "SHA-512"],
]);

const fail = (what: string) => new SshError(`ssh: unsupported encrypted PKCS#8 (${what})`);

/** RFC 8018 PBES2 `EncryptedPrivateKeyInfo` with PBKDF2 and AES-128/256-CBC, via Web Crypto. */
async function parseEncryptedPkcs8Pem(pem: string, passphrase: string): Promise<Identity> {
  const der = pemBody(pem, "ENCRYPTED PRIVATE KEY");
  const top = readDerTlv(der, 0);
  const algId = readDerTlv(top.value, 0);
  const encrypted = readDerTlv(top.value, algId.next);
  const schemeOid = readDerTlv(algId.value, 0);
  if (toHex(schemeOid.value) !== OID.pbes2) {
    throw fail("only PBES2 is supported");
  }
  const params = readDerTlv(algId.value, schemeOid.next);
  const kdf = readDerTlv(params.value, 0);
  const enc = readDerTlv(params.value, kdf.next);
  const kdfOid = readDerTlv(kdf.value, 0);
  if (toHex(kdfOid.value) !== OID.pbkdf2) {
    throw fail("only PBKDF2 is supported");
  }
  const kdfParams = readDerTlv(kdf.value, kdfOid.next);
  const salt = readDerTlv(kdfParams.value, 0);
  const iterTlv = readDerTlv(kdfParams.value, salt.next);
  let iterations = 0;
  for (const b of iterTlv.value) {
    iterations = iterations * 256 + b;
  }
  let hash = "SHA-1";
  let next = iterTlv.next;
  while (next < kdfParams.value.length) {
    const field = readDerTlv(kdfParams.value, next);
    next = field.next;
    if (field.tag === 0x30) {
      const prf = PBKDF2_PRF.get(toHex(readDerTlv(field.value, 0).value));
      if (!prf) {
        throw fail("PBKDF2 PRF");
      }
      hash = prf;
    }
  }
  const encOid = readDerTlv(enc.value, 0);
  const iv = readDerTlv(enc.value, encOid.next).value;
  const keyBits =
    toHex(encOid.value) === OID.aes256cbc ? 256 : toHex(encOid.value) === OID.aes128cbc ? 128 : 0;
  if (keyBits === 0 || iv.length !== 16) {
    throw fail("cipher; use AES-128-CBC or AES-256-CBC");
  }
  if (iterations < 1 || iterations > 10_000_000) {
    throw fail("iteration count");
  }
  const password = await crypto.subtle.importKey(
    "raw",
    asBufferSource(utf8(passphrase)),
    "PBKDF2",
    false,
    ["deriveBits"],
  );
  const raw = new Uint8Array(
    await crypto.subtle.deriveBits(
      { name: "PBKDF2", salt: asBufferSource(salt.value), iterations, hash },
      password,
      keyBits,
    ),
  );
  let plain: Uint8Array<ArrayBuffer>;
  try {
    const aes = await crypto.subtle.importKey("raw", raw, "AES-CBC", false, ["decrypt"]);
    plain = new Uint8Array(
      await crypto.subtle.decrypt(
        { name: "AES-CBC", iv: asBufferSource(iv) },
        aes,
        asBufferSource(encrypted.value),
      ),
    );
  } catch {
    throw new SshError("ssh: wrong passphrase for encrypted PKCS#8 key");
  } finally {
    raw.fill(0);
    der.fill(0);
  }
  try {
    return await parsePkcs8Der(plain);
  } finally {
    plain.fill(0);
  }
}

async function parsePkcs1RsaPem(pem: string): Promise<Identity> {
  const pkcs1 = pemBody(pem, "RSA PRIVATE KEY");
  const octets = wrapDerTlv(0x04, pkcs1);
  const inner = new Uint8Array(RSA_PKCS8_ALGO.length + octets.length);
  inner.set(RSA_PKCS8_ALGO, 0);
  inner.set(octets, RSA_PKCS8_ALGO.length);
  const pkcs8 = wrapDerTlv(0x30, inner);
  try {
    return await parsePkcs8Der(pkcs8);
  } finally {
    zeroBytes(pkcs1, octets, inner, pkcs8);
  }
}

async function parseSec1EcPem(pem: string): Promise<Identity> {
  const der = pemBody(pem, "EC PRIVATE KEY");
  try {
    const seq = readDerTlv(der, 0);
    if (seq.tag !== 0x30) {
      throw new SshError("ssh: bad SEC1 EC key");
    }
    const ver = readDerTlv(seq.value, 0);
    const priv = readDerTlv(seq.value, ver.next);
    if (priv.tag !== 0x04) {
      throw new SshError("ssh: bad SEC1 EC private scalar");
    }
    let pos = priv.next;
    let spec: EcdsaSpec | undefined;
    let point: Uint8Array | undefined;
    while (pos < seq.value.length) {
      const field = readDerTlv(seq.value, pos);
      pos = field.next;
      if (field.tag === 0xa0) {
        const oid = readDerTlv(field.value, 0);
        if (oid.tag === 0x06) {
          spec = ECDSA_BY_OID.get(toHex(oid.value));
        }
      } else if (field.tag === 0xa1) {
        const bits = readDerTlv(field.value, 0);
        if (bits.tag === 0x03 && bits.value.length > 1 && bits.value[0] === 0) {
          point = bits.value.subarray(1);
        }
      }
    }
    if (!spec || !point) {
      throw new SshError("ssh: unsupported or incomplete SEC1 EC key");
    }
    return await ecdsaIdentityFromPointAndScalar(spec, point, priv.value);
  } finally {
    der.fill(0);
  }
}

/**
 * `Private-MAC` of an unencrypted PPK: HMAC over the algorithm, encryption, comment and both
 * key blobs. v2 uses HMAC-SHA-1 keyed with SHA-1("putty-private-key-file-mac-key"); v3 uses
 * HMAC-SHA-256 with an empty key.
 */
async function puttyPpkMac(
  version: string,
  algo: string,
  encryption: string,
  comment: string,
  pubBlob: Uint8Array,
  privBlob: Uint8Array,
): Promise<Uint8Array> {
  const hash = version === "2" ? "SHA-1" : "SHA-256";
  // WebCrypto refuses a zero-length HMAC key; HMAC pads keys with zeros, so a block of
  // zeros is the same key.
  const keyBytes =
    version === "2"
      ? new Uint8Array(await crypto.subtle.digest("SHA-1", utf8("putty-private-key-file-mac-key")))
      : new Uint8Array(64);
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash }, false, [
    "sign",
  ]);
  const data = new Writer(64 + comment.length * 3 + pubBlob.length + privBlob.length)
    .str(algo)
    .str(encryption)
    .str(comment)
    .str(pubBlob)
    .str(privBlob)
    .bytes();
  try {
    return new Uint8Array(await crypto.subtle.sign("HMAC", key, asBufferSource(data)));
  } finally {
    zeroBytes(data);
  }
}

async function parsePuttyPpk(text: string): Promise<Identity> {
  const lines = text.split(/\r?\n/);
  const header = lines[0] ?? "";
  const match = /^PuTTY-User-Key-File-([23]):\s*(\S+)$/.exec(header);
  if (!match) {
    throw new SshError("ssh: bad PuTTY PPK header");
  }
  const version = match[1];
  const algo = match[2];
  let comment = "";
  let mac = "";
  let encryption = "";
  let pubB64 = "";
  let privB64 = "";
  let i = 1;
  while (i < lines.length) {
    const line = lines[i++];
    if (line.startsWith("Encryption:")) {
      encryption = line.slice("Encryption:".length).trim();
    } else if (line.startsWith("Comment: ")) {
      comment = line.slice("Comment: ".length);
    } else if (line.startsWith("Private-MAC:")) {
      mac = line.slice("Private-MAC:".length).trim().toLowerCase();
    } else if (line.startsWith("Public-Lines:")) {
      const n = Number.parseInt(line.slice("Public-Lines:".length).trim(), 10);
      pubB64 = lines.slice(i, i + n).join("");
      i += n;
    } else if (line.startsWith("Private-Lines:")) {
      const n = Number.parseInt(line.slice("Private-Lines:".length).trim(), 10);
      privB64 = lines.slice(i, i + n).join("");
      i += n;
    }
  }
  if (encryption !== "none") {
    // PPK v3 uses Argon2 and v2 uses SHA-1-based keys; neither is available in Web Crypto.
    throw new SshError(
      `ssh: encrypted PuTTY PPK (${encryption}) is not supported; export an unencrypted key or an OpenSSH key from PuTTYgen`,
    );
  }
  const pubBlob = decodeBase64(pubB64);
  const privBin = decodeBase64(privB64);
  try {
    // The MAC covers both blobs, so it catches truncation, edits and a mismatched key pair.
    if (toHex(await puttyPpkMac(version, algo, encryption, comment, pubBlob, privBin)) !== mac) {
      throw new SshError("ssh: PuTTY PPK failed its integrity check (Private-MAC)");
    }
    if (algo === "ssh-ed25519") {
      const publicRaw = parseEd25519PublicBlob(pubBlob);
      // PuTTY writes the seed with put_mp_le_unsigned: little-endian, high zero bytes dropped.
      const stored = new Reader(privBin).strView();
      if (stored.length > 32) {
        throw new SshError("ssh: bad PuTTY ed25519 private key");
      }
      const seed = new Uint8Array(32);
      seed.set(stored);
      try {
        const identity = await identityFromSeed(seed, publicRaw);
        // The private key is not extractable, so prove the pair matches with a signature.
        const probe = utf8("ssh: ppk key pair check");
        const sig = await crypto.subtle.sign({ name: "Ed25519" }, identity.privateKey, probe);
        const pub = await importEd25519Public(publicRaw);
        if (!(await crypto.subtle.verify({ name: "Ed25519" }, pub, sig, probe))) {
          throw new SshError("ssh: PuTTY ed25519 public key does not match its private key");
        }
        return identity;
      } finally {
        seed.fill(0);
      }
    }
    const ecSpec = ECDSA_BY_ALGO.get(algo);
    if (ecSpec) {
      const pr = new Reader(pubBlob);
      pr.text();
      pr.text();
      const point = pr.strView();
      const dMag = mpintMagnitude(new Reader(privBin).strView());
      return await ecdsaIdentityFromPointAndScalar(ecSpec, point, dMag);
    }
    if (algo === "ssh-rsa") {
      const pr = new Reader(pubBlob);
      if (pr.text() !== "ssh-rsa") {
        throw new SshError("ssh: bad PuTTY RSA public key");
      }
      const e = mpintMagnitude(pr.strView());
      const n = mpintMagnitude(pr.strView());
      const kr = new Reader(privBin);
      const d = mpintMagnitude(kr.strView());
      const p = mpintMagnitude(kr.strView());
      const q = mpintMagnitude(kr.strView());
      const iqmp = mpintMagnitude(kr.strView());
      return await rsaIdentityFromJwk(rsaPrivateJwk({ n, e, d, p, q, iqmp }));
    }
    throw new SshError(`ssh: PuTTY key type not wired: ${algo}`);
  } finally {
    zeroBytes(privBin);
  }
}
