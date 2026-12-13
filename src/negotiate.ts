import { SshError } from "./errors.ts";
import { MLKEM768_X25519, mlKemAvailable } from "./kex.ts";

export type Proposals = {
  kex: Array<string>;
  hostKey: Array<string>;
  cipherC2S: Array<string>;
  cipherS2C: Array<string>;
  macC2S: Array<string>;
  macS2C: Array<string>;
  compC2S: Array<string>;
  compS2C: Array<string>;
};

/** Pseudo-algorithms. They are signals, not key exchanges. */
export const STRICT_CLIENT = "kex-strict-c-v00@openssh.com";
export const STRICT_SERVER = "kex-strict-s-v00@openssh.com";
export const EXT_INFO_CLIENT = "ext-info-c";
export const EXT_INFO_SERVER = "ext-info-s";

const PSEUDO_KEX = new Set([STRICT_CLIENT, STRICT_SERVER, EXT_INFO_CLIENT, EXT_INFO_SERVER]);

/** HMACs wired with aes*-ctr, EtM first. Plain hmac-sha2 is encrypt-and-MAC (RFC 4253 §6.4). */
const CTR_MACS = [
  "hmac-sha2-256-etm@openssh.com",
  "hmac-sha2-512-etm@openssh.com",
  "hmac-sha2-256",
  "hmac-sha2-512",
];

/**
 * What this client will actually speak.
 * With AES-GCM (AEAD) the MAC names are accepted and then ignored: the MAC
 * negotiation exists only because KEXINIT requires a non-empty overlap.
 */
export const WIRED = {
  kex: new Set([
    MLKEM768_X25519,
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
  ]),
  hostKey: new Set([
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "rsa-sha2-256",
  ]),
  cipher: new Set(["aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr", "aes256-ctr"]),
  mac: new Set(CTR_MACS),
  compression: new Set(["none"]),
};

/**
 * Client preference order. The first name the server also offers wins.
 * chacha20-poly1305 is intentionally absent: OpenSSH's construction is not
 * RFC 8439 AEAD, and Workers WebCrypto does not expose raw ChaCha20.
 */
export const CLIENT_DEFAULTS: Proposals = {
  kex: [
    MLKEM768_X25519,
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    EXT_INFO_CLIENT,
    STRICT_CLIENT,
  ],
  hostKey: [
    "ssh-ed25519",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "rsa-sha2-512",
    "rsa-sha2-256",
  ],
  cipherC2S: ["aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr", "aes256-ctr"],
  cipherS2C: ["aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr", "aes256-ctr"],
  macC2S: CTR_MACS,
  macS2C: CTR_MACS,
  compC2S: ["none"],
  compS2C: ["none"],
};

/** Loopback peer. A real OpenSSH 9.x list lives in OPENSSH_99 for the lab. */
export const PEER_DEFAULTS: Proposals = {
  kex: [
    MLKEM768_X25519,
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    STRICT_SERVER,
  ],
  hostKey: ["ssh-ed25519"],
  cipherC2S: ["aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr", "aes256-ctr"],
  cipherS2C: ["aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "aes128-ctr", "aes256-ctr"],
  macC2S: ["hmac-sha2-256-etm@openssh.com"],
  macS2C: ["hmac-sha2-256-etm@openssh.com"],
  compC2S: ["none"],
  compS2C: ["none"],
};

/** Typical OpenSSH 9.9 server offer, used to show what we refuse to pick. */
export const OPENSSH_99: Proposals = {
  kex: [
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group14-sha256",
    STRICT_SERVER,
  ],
  hostKey: ["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256"],
  cipherC2S: [
    "chacha20-poly1305@openssh.com",
    "aes128-ctr",
    "aes192-ctr",
    "aes256-ctr",
    "aes128-gcm@openssh.com",
    "aes256-gcm@openssh.com",
  ],
  cipherS2C: [
    "chacha20-poly1305@openssh.com",
    "aes128-ctr",
    "aes192-ctr",
    "aes256-ctr",
    "aes128-gcm@openssh.com",
    "aes256-gcm@openssh.com",
  ],
  macC2S: [
    "umac-64-etm@openssh.com",
    "umac-128-etm@openssh.com",
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com",
  ],
  macS2C: [
    "umac-64-etm@openssh.com",
    "umac-128-etm@openssh.com",
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com",
  ],
  compC2S: ["none", "zlib@openssh.com"],
  compS2C: ["none", "zlib@openssh.com"],
};

export type Negotiated = {
  kex: string;
  hostKey: string;
  cipherC2S: string;
  cipherS2C: string;
  macC2S: string;
  macS2C: string;
  compC2S: string;
  compS2C: string;
  strictKex: boolean;
  extInfoClient?: boolean;
};

function pick(client: ReadonlyArray<string>, server: ReadonlyArray<string>, label: string): string {
  for (const name of client) {
    if (PSEUDO_KEX.has(name)) {
      continue;
    }
    if (server.includes(name)) {
      return name;
    }
  }
  throw new SshError(`ssh: no overlap for ${label}`);
}

export function isAeadCipher(name: string): boolean {
  return name === "aes128-gcm@openssh.com" || name === "aes256-gcm@openssh.com";
}

function pickOptional(client: ReadonlyArray<string>, server: ReadonlyArray<string>): string {
  for (const name of client) {
    if (PSEUDO_KEX.has(name)) {
      continue;
    }
    if (server.includes(name)) {
      return name;
    }
  }
  return "";
}

export function negotiate(client: Proposals, server: Proposals): Negotiated {
  const cipherC2S = pick(client.cipherC2S, server.cipherC2S, "cipher client-to-server");
  const cipherS2C = pick(client.cipherS2C, server.cipherS2C, "cipher server-to-client");
  return {
    kex: pick(client.kex, server.kex, "kex"),
    hostKey: pick(client.hostKey, server.hostKey, "host key"),
    cipherC2S,
    cipherS2C,
    macC2S: isAeadCipher(cipherC2S)
      ? pickOptional(client.macC2S, server.macC2S)
      : pick(client.macC2S, server.macC2S, "mac client-to-server"),
    macS2C: isAeadCipher(cipherS2C)
      ? pickOptional(client.macS2C, server.macS2C)
      : pick(client.macS2C, server.macS2C, "mac server-to-client"),
    compC2S: pick(client.compC2S, server.compC2S, "compression client-to-server"),
    compS2C: pick(client.compS2C, server.compS2C, "compression server-to-client"),
    strictKex: client.kex.includes(STRICT_CLIENT) && server.kex.includes(STRICT_SERVER),
    extInfoClient: client.kex.includes(EXT_INFO_CLIENT),
  };
}

export function assertWired(neg: Negotiated, opts?: { strictKex?: boolean }): void {
  if (!WIRED.kex.has(neg.kex)) {
    throw new SshError(`ssh: kex not wired: ${neg.kex}`);
  }
  if (!WIRED.hostKey.has(neg.hostKey)) {
    throw new SshError(`ssh: host key not wired: ${neg.hostKey}`);
  }
  if (!WIRED.cipher.has(neg.cipherC2S) || !WIRED.cipher.has(neg.cipherS2C)) {
    throw new SshError(`ssh: cipher not wired: ${neg.cipherC2S} / ${neg.cipherS2C}`);
  }
  const ctrC2S = neg.cipherC2S.endsWith("-ctr");
  const ctrS2C = neg.cipherS2C.endsWith("-ctr");
  if (ctrC2S && !WIRED.mac.has(neg.macC2S)) {
    throw new SshError(`ssh: mac not wired with aes-ctr: ${neg.macC2S}`);
  }
  if (ctrS2C && !WIRED.mac.has(neg.macS2C)) {
    throw new SshError(`ssh: mac not wired with aes-ctr: ${neg.macS2C}`);
  }
  if (ctrC2S || ctrS2C) {
    const strict = opts?.strictKex ?? neg.strictKex;
    if (!strict) {
      throw new SshError("ssh: aes-ctr requires strict kex");
    }
  }
  if (!WIRED.compression.has(neg.compC2S) || !WIRED.compression.has(neg.compS2C)) {
    throw new SshError("ssh: compression is not wired");
  }
}

/** Strip initial-only strict-kex and ext-info pseudo-algorithms before rekeying. */
export function rekeyProposals(proposals: Proposals): Proposals {
  return {
    ...proposals,
    kex: proposals.kex.filter((name) => !PSEUDO_KEX.has(name)),
  };
}

export function isWiredCipher(name: string): boolean {
  return WIRED.cipher.has(name);
}

export function wrongKexGuess(peer: Proposals, neg: Negotiated): boolean {
  const firstKex = peer.kex.find((name) => !PSEUDO_KEX.has(name));
  return firstKex !== neg.kex || peer.hostKey[0] !== neg.hostKey;
}

export function proposalsWith(
  patch: Partial<Proposals>,
  base: Proposals = CLIENT_DEFAULTS,
): Proposals {
  return { ...base, ...patch };
}

/**
 * Drop algorithms this runtime cannot run. `mlkem768x25519-sha256` stays only when Web Crypto
 * has ML-KEM-768 (Workers: the `webcrypto_modern_algorithms` compatibility flag).
 */
export async function availableProposals(proposals: Proposals): Promise<Proposals> {
  if (!proposals.kex.includes(MLKEM768_X25519) || (await mlKemAvailable())) {
    return proposals;
  }
  return { ...proposals, kex: proposals.kex.filter((k) => k !== MLKEM768_X25519) };
}
