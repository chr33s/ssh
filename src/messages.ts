import { Reader, Writer } from "./bytes.ts";
import { SshError } from "./errors.ts";
import type { Proposals } from "./negotiate.ts";

export const MSG = {
  DISCONNECT: 1,
  IGNORE: 2,
  UNIMPLEMENTED: 3,
  DEBUG: 4,
  SERVICE_REQUEST: 5,
  SERVICE_ACCEPT: 6,
  EXT_INFO: 7,
  KEXINIT: 20,
  NEWKEYS: 21,
  KEXDH_INIT: 30,
  KEXDH_REPLY: 31,
  USERAUTH_REQUEST: 50,
  USERAUTH_FAILURE: 51,
  USERAUTH_SUCCESS: 52,
  USERAUTH_BANNER: 53,
  USERAUTH_PK_OK: 60,
  USERAUTH_PASSWD_CHANGEREQ: 60,
  USERAUTH_INFO_REQUEST: 60,
  USERAUTH_INFO_RESPONSE: 61,
  GLOBAL_REQUEST: 80,
  REQUEST_SUCCESS: 81,
  REQUEST_FAILURE: 82,
  CHANNEL_OPEN: 90,
  CHANNEL_OPEN_CONFIRMATION: 91,
  CHANNEL_OPEN_FAILURE: 92,
  CHANNEL_WINDOW_ADJUST: 93,
  CHANNEL_DATA: 94,
  CHANNEL_EXTENDED_DATA: 95,
  CHANNEL_EOF: 96,
  CHANNEL_CLOSE: 97,
  CHANNEL_REQUEST: 98,
  CHANNEL_SUCCESS: 99,
  CHANNEL_FAILURE: 100,
} as const;

const NAMES = new Map<number, string>([
  [1, "DISCONNECT"],
  [2, "IGNORE"],
  [3, "UNIMPLEMENTED"],
  [4, "DEBUG"],
  [5, "SERVICE_REQUEST"],
  [6, "SERVICE_ACCEPT"],
  [7, "EXT_INFO"],
  [20, "KEXINIT"],
  [21, "NEWKEYS"],
  [30, "KEXDH_INIT"],
  [31, "KEXDH_REPLY"],
  [50, "USERAUTH_REQUEST"],
  [51, "USERAUTH_FAILURE"],
  [52, "USERAUTH_SUCCESS"],
  [53, "USERAUTH_BANNER"],
  [60, "USERAUTH_METHOD_SPECIFIC_60"],
  [61, "USERAUTH_INFO_RESPONSE"],
  [80, "GLOBAL_REQUEST"],
  [81, "REQUEST_SUCCESS"],
  [82, "REQUEST_FAILURE"],
  [90, "CHANNEL_OPEN"],
  [91, "CHANNEL_OPEN_CONFIRMATION"],
  [92, "CHANNEL_OPEN_FAILURE"],
  [93, "CHANNEL_WINDOW_ADJUST"],
  [94, "CHANNEL_DATA"],
  [95, "CHANNEL_EXTENDED_DATA"],
  [96, "CHANNEL_EOF"],
  [97, "CHANNEL_CLOSE"],
  [98, "CHANNEL_REQUEST"],
  [99, "CHANNEL_SUCCESS"],
  [100, "CHANNEL_FAILURE"],
]);

export function messageName(type: number | undefined): string {
  if (type === undefined) {
    return "EMPTY";
  }
  return NAMES.get(type) ?? `MSG_${type}`;
}

export function isChannelMessage(type: number): boolean {
  return type >= MSG.CHANNEL_OPEN_CONFIRMATION && type <= MSG.CHANNEL_FAILURE;
}

export function disconnectError(payload: Uint8Array, context?: string): SshError {
  const prefix = context ? `ssh: disconnected ${context}` : "ssh: disconnected";
  try {
    const r = new Reader(payload);
    r.u8();
    r.u32();
    return new SshError(`${prefix}: ${r.text()}`);
  } catch {
    return new SshError(prefix);
  }
}

export function buildKexInit(cookie: Uint8Array, proposals: Proposals): Uint8Array<ArrayBuffer> {
  if (cookie.length !== 16) {
    throw new SshError("ssh: kex cookie must be 16 bytes");
  }
  return new Writer()
    .u8(MSG.KEXINIT)
    .raw(cookie)
    .names(proposals.kex)
    .names(proposals.hostKey)
    .names(proposals.cipherC2S)
    .names(proposals.cipherS2C)
    .names(proposals.macC2S)
    .names(proposals.macS2C)
    .names(proposals.compC2S)
    .names(proposals.compS2C)
    .names([])
    .names([])
    .bool(false)
    .u32(0)
    .bytes();
}

export type ParsedKexInit = Proposals & { firstKexPacketFollows: boolean };

export function parseKexInit(payload: Uint8Array): ParsedKexInit {
  const r = new Reader(payload);
  const type = r.u8();
  if (type !== MSG.KEXINIT) {
    throw new SshError(`ssh: expected KEXINIT, got ${type}`);
  }
  r.skip(16);
  const kex = r.names();
  const hostKey = r.names();
  const cipherC2S = r.names();
  const cipherS2C = r.names();
  const macC2S = r.names();
  const macS2C = r.names();
  const compC2S = r.names();
  const compS2C = r.names();
  r.names();
  r.names();
  const firstKexPacketFollows = r.bool();
  r.u32();
  return {
    kex,
    hostKey,
    cipherC2S,
    cipherS2C,
    macC2S,
    macS2C,
    compC2S,
    compS2C,
    firstKexPacketFollows,
  };
}

export function serviceRequest(name = "ssh-userauth"): Uint8Array {
  return new Writer().u8(MSG.SERVICE_REQUEST).str(name).bytes();
}

export function serviceAccept(name = "ssh-userauth"): Uint8Array {
  return new Writer().u8(MSG.SERVICE_ACCEPT).str(name).bytes();
}

export function authFailure(methods = "password,publickey"): Uint8Array {
  return new Writer().u8(MSG.USERAUTH_FAILURE).str(methods).bool(false).bytes();
}

export function disconnect(description: string, code = 11): Uint8Array {
  return new Writer().u8(MSG.DISCONNECT).u32(code).str(description).str("").bytes();
}

export function buildExtInfo(extensions: ReadonlyMap<string, string>): Uint8Array<ArrayBuffer> {
  const w = new Writer(64).u8(MSG.EXT_INFO).u32(extensions.size);
  for (const [k, v] of extensions) {
    w.str(k).str(v);
  }
  return w.bytes();
}

export function parseExtInfo(payload: Uint8Array): Map<string, string> {
  const r = new Reader(payload);
  if (r.u8() !== MSG.EXT_INFO) {
    throw new SshError("ssh: expected EXT_INFO");
  }
  const count = r.u32();
  if (count > r.remaining() / 8) {
    throw new SshError("ssh: bad ext-info count");
  }
  const out = new Map<string, string>();
  for (let i = 0; i < count; i++) {
    out.set(r.text(), r.text());
  }
  return out;
}

export function globalRequest(
  name: string,
  wantReply: boolean,
  body?: Uint8Array,
): Uint8Array<ArrayBuffer> {
  const w = new Writer(16 + name.length + (body?.length ?? 0))
    .u8(MSG.GLOBAL_REQUEST)
    .str(name)
    .bool(wantReply);
  if (body && body.length > 0) {
    w.raw(body);
  }
  return w.bytes();
}

export function parseHostKeys(r: Reader): Array<Uint8Array<ArrayBuffer>> {
  const keys: Array<Uint8Array<ArrayBuffer>> = [];
  while (r.remaining() >= 4) {
    keys.push(r.str());
  }
  return keys;
}
