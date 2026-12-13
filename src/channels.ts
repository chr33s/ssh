import { equalBytes, toHex, utf8, utf8Decode, Writer, writeU32 } from "./bytes.ts";
import { MSG } from "./messages.ts";
import type { SshSocket } from "./socket.ts";

/** Credit advertised on open for exec/shell/direct-tcpip. Refilled as the consumer pulls bytes. */
const INITIAL_WINDOW = 64 * 1024;
/** Larger window for SFTP so 8 pipelined ~32 KiB reads stay in flight without stalling. */
export const SFTP_CHANNEL_WINDOW = 256 * 1024;
export const CHANNEL_MAX_PACKET = 32 * 1024;
export const MAX_WINDOW = 0xff_ff_ff_ff;

/** RFC 4254 §8 POSIX terminal mode opcodes. */
export const TERMINAL_MODE_OPCODES = {
  VINTR: 1,
  VQUIT: 2,
  VERASE: 3,
  VKILL: 4,
  VEOF: 5,
  VEOL: 6,
  VEOL2: 7,
  VSTART: 8,
  VSTOP: 9,
  VSUSP: 10,
  VDSUSP: 11,
  VREPRINT: 12,
  VWERASE: 13,
  VLNEXT: 14,
  VFLUSH: 15,
  VSWTCH: 16,
  VSTATUS: 17,
  VDISCARD: 18,
  IGNPAR: 30,
  PARMRK: 31,
  INPCK: 32,
  ISTRIP: 33,
  INLCR: 34,
  IGNCR: 35,
  ICRNL: 36,
  IUCLC: 37,
  IXON: 38,
  IXANY: 39,
  IXOFF: 40,
  IMAXBEL: 41,
  ISIG: 50,
  ICANON: 51,
  XCASE: 52,
  ECHO: 53,
  ECHOE: 54,
  ECHOK: 55,
  ECHONL: 56,
  NOFLSH: 57,
  TOSTOP: 58,
  IEXTEN: 59,
  ECHOCTL: 60,
  ECHOKE: 61,
  PENDIN: 62,
  OPOST: 70,
  OLCUC: 71,
  ONLCR: 72,
  OCRNL: 73,
  ONOCR: 74,
  ONLRET: 75,
  CS7: 90,
  CS8: 91,
  PARENB: 92,
  PARODD: 93,
  TTY_OP_ISPEED: 128,
  TTY_OP_OSPEED: 129,
} as const satisfies Record<string, number>;

export type TerminalModes = Partial<Record<keyof typeof TERMINAL_MODE_OPCODES, number>>;

export type PtyOptions = {
  term?: string;
  columns?: number;
  rows?: number;
  pixelWidth?: number;
  pixelHeight?: number;
  modes?: TerminalModes;
};

export type X11Options = {
  single?: boolean;
  protocol?: string;
  /**
   * Cookie sent to the server (hex string or raw bytes). Random when omitted. Every inbound
   * `x11` channel must present it in its X11 setup request or the channel is closed.
   */
  cookie?: string | Uint8Array;
  /**
   * Cookie of the local X server. When set, it replaces the forwarded cookie in the X11
   * setup request after verification (like OpenSSH), so the server never learns it.
   */
  realCookie?: string | Uint8Array;
  screen?: number;
};

/** What an inbound X11 client must present, and what to substitute once it has. */
export type X11Auth = { protocol: string; cookie: Uint8Array; real?: Uint8Array };

function cookieBytes(cookie: string | Uint8Array): Uint8Array {
  if (typeof cookie !== "string") {
    return cookie;
  }
  if (cookie.length % 2 === 0 && /^[0-9a-f]*$/i.test(cookie)) {
    const out = new Uint8Array(cookie.length / 2);
    for (let i = 0; i < out.length; i++) {
      out[i] = Number.parseInt(cookie.slice(i * 2, i * 2 + 2), 16);
    }
    return out;
  }
  return utf8(cookie);
}

/** Pick the cookie for an `x11-req` and remember it for checking inbound channels. */
export function resolveX11Auth(opts?: X11Options): X11Auth {
  const cookie =
    opts?.cookie === undefined
      ? crypto.getRandomValues(new Uint8Array(16))
      : cookieBytes(opts.cookie);
  const auth: X11Auth = { protocol: opts?.protocol ?? "MIT-MAGIC-COOKIE-1", cookie };
  if (opts?.realCookie !== undefined) {
    auth.real = cookieBytes(opts.realCookie);
  }
  return auth;
}

const MAX_X11_SETUP = 12 + 1024 + 1024;
const pad4 = (n: number): number => (n + 3) & ~3;

/**
 * Check the X11 connection setup an X client sent through a forwarded channel against the
 * cookies this session handed out. Returns a stream that replays the (possibly rewritten)
 * setup followed by the rest of the data, or null when the cookie is wrong or malformed.
 */
export async function guardX11(
  stream: SshSocket,
  auths: ReadonlyArray<X11Auth>,
): Promise<SshSocket | null> {
  const reader = stream.readable.getReader();
  let head = new Uint8Array(0);
  const need = async (n: number): Promise<boolean> => {
    while (head.length < n) {
      if (n > MAX_X11_SETUP) {
        return false;
      }
      const { done, value } = await reader.read();
      if (done) {
        return false;
      }
      const next = new Uint8Array(head.length + value.length);
      next.set(head);
      next.set(value, head.length);
      head = next;
    }
    return true;
  };
  const reject = (): null => {
    void reader.cancel().catch(() => undefined);
    return null;
  };
  if (!(await need(12))) {
    return reject();
  }
  const order = head[0];
  if (order !== 0x42 && order !== 0x6c) {
    return reject();
  }
  const view = new DataView(head.buffer, head.byteOffset, head.byteLength);
  const little = order === 0x6c;
  const nameLen = view.getUint16(6, little);
  const dataLen = view.getUint16(8, little);
  const nameEnd = 12 + pad4(nameLen);
  const total = nameEnd + pad4(dataLen);
  if (!(await need(total))) {
    return reject();
  }
  const name = utf8Decode(head.subarray(12, 12 + nameLen));
  const data = head.subarray(nameEnd, nameEnd + dataLen);
  const match = auths.find((a) => a.protocol === name && equalBytes(a.cookie, data));
  if (!match) {
    return reject();
  }
  let setup = head.subarray(0, total);
  if (match.real) {
    const real = match.real;
    const rewritten = new Uint8Array(nameEnd + pad4(real.length));
    rewritten.set(head.subarray(0, nameEnd));
    new DataView(rewritten.buffer).setUint16(8, real.length, little);
    rewritten.set(real, nameEnd);
    setup = rewritten;
  }
  const rest = head.subarray(total);
  const readable = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(setup);
      if (rest.length > 0) {
        controller.enqueue(rest);
      }
    },
    async pull(controller) {
      const { done, value } = await reader.read();
      if (done) {
        controller.close();
      } else {
        controller.enqueue(value);
      }
    },
    cancel(reason) {
      return reader.cancel(reason);
    },
  });
  return {
    readable,
    writable: stream.writable,
    closed: stream.closed,
    close: () => stream.close(),
  };
}

const TERMINAL_MODE_MAP = new Map<string, number>(Object.entries(TERMINAL_MODE_OPCODES));

export function encodeTerminalModes(modes?: TerminalModes): Uint8Array<ArrayBuffer> {
  if (!modes) {
    return Uint8Array.of(0);
  }
  const entries = Object.entries(modes).filter(([, v]) => v !== undefined);
  const w = new Writer(entries.length * 5 + 1);
  for (const [name, value] of entries) {
    const opcode = TERMINAL_MODE_MAP.get(name);
    if (opcode !== undefined && value !== undefined) {
      w.u8(opcode).u32(value);
    }
  }
  w.u8(0);
  return w.bytes();
}

export function addWindow(current: number, delta: number): number {
  return Math.min(MAX_WINDOW, current + delta);
}

export function channelOpenSession(
  localId = 0,
  initialWindow = INITIAL_WINDOW,
): Uint8Array<ArrayBuffer> {
  return new Writer(32)
    .u8(MSG.CHANNEL_OPEN)
    .str("session")
    .u32(localId)
    .u32(initialWindow)
    .u32(CHANNEL_MAX_PACKET)
    .bytes();
}

/** Outbound jump. The peer connects to host:port and bridges CHANNEL_DATA. */
export function channelOpenDirectTcp(opts: {
  localId?: number;
  host: string;
  port: number;
  originHost?: string;
  originPort?: number;
  initialWindow?: number;
}): Uint8Array<ArrayBuffer> {
  return new Writer(64 + opts.host.length)
    .u8(MSG.CHANNEL_OPEN)
    .str("direct-tcpip")
    .u32(opts.localId ?? 0)
    .u32(opts.initialWindow ?? INITIAL_WINDOW)
    .u32(CHANNEL_MAX_PACKET)
    .str(opts.host)
    .u32(opts.port)
    .str(opts.originHost ?? "127.0.0.1")
    .u32(opts.originPort ?? 0)
    .bytes();
}

/** Outbound OpenSSH Unix socket forward (`direct-streamlocal@openssh.com`). */
export function channelOpenDirectStreamLocal(opts: {
  localId?: number;
  socketPath: string;
  initialWindow?: number;
}): Uint8Array<ArrayBuffer> {
  return new Writer(64 + opts.socketPath.length)
    .u8(MSG.CHANNEL_OPEN)
    .str("direct-streamlocal@openssh.com")
    .u32(opts.localId ?? 0)
    .u32(opts.initialWindow ?? INITIAL_WINDOW)
    .u32(CHANNEL_MAX_PACKET)
    .str(opts.socketPath)
    .str("")
    .u32(0)
    .bytes();
}

/** Server-to-client forwarded TCP channel open (`forwarded-tcpip`). */
export function channelOpenForwardedTcp(opts: {
  localId: number;
  boundAddr: string;
  boundPort: number;
  originAddr: string;
  originPort: number;
  initialWindow?: number;
}): Uint8Array<ArrayBuffer> {
  return new Writer(64 + opts.boundAddr.length + opts.originAddr.length)
    .u8(MSG.CHANNEL_OPEN)
    .str("forwarded-tcpip")
    .u32(opts.localId)
    .u32(opts.initialWindow ?? INITIAL_WINDOW)
    .u32(CHANNEL_MAX_PACKET)
    .str(opts.boundAddr)
    .u32(opts.boundPort)
    .str(opts.originAddr)
    .u32(opts.originPort)
    .bytes();
}

export function channelOpenConfirmation(
  remoteId: number,
  localId: number,
  initialWindow = INITIAL_WINDOW,
  maxPacket = CHANNEL_MAX_PACKET,
): Uint8Array<ArrayBuffer> {
  return new Writer(17)
    .u8(MSG.CHANNEL_OPEN_CONFIRMATION)
    .u32(remoteId)
    .u32(localId)
    .u32(initialWindow)
    .u32(maxPacket)
    .bytes();
}

export function channelOpenFailure(
  remoteId: number,
  reasonCode = 1,
  description = "rejected",
): Uint8Array<ArrayBuffer> {
  return new Writer(24 + description.length)
    .u8(MSG.CHANNEL_OPEN_FAILURE)
    .u32(remoteId)
    .u32(reasonCode)
    .str(description)
    .str("en")
    .bytes();
}

export function channelRequestPty(remoteId: number, opts?: PtyOptions): Uint8Array<ArrayBuffer> {
  const modes = encodeTerminalModes(opts?.modes);
  return new Writer(64 + modes.length)
    .u8(MSG.CHANNEL_REQUEST)
    .u32(remoteId)
    .str("pty-req")
    .bool(true)
    .str(opts?.term ?? "xterm-256color")
    .u32(opts?.columns ?? 80)
    .u32(opts?.rows ?? 24)
    .u32(opts?.pixelWidth ?? 0)
    .u32(opts?.pixelHeight ?? 0)
    .str(modes)
    .bytes();
}

export function channelRequestWindowChange(
  remoteId: number,
  columns: number,
  rows: number,
  pixelWidth = 0,
  pixelHeight = 0,
): Uint8Array<ArrayBuffer> {
  return new Writer(40)
    .u8(MSG.CHANNEL_REQUEST)
    .u32(remoteId)
    .str("window-change")
    .bool(false)
    .u32(columns)
    .u32(rows)
    .u32(pixelWidth)
    .u32(pixelHeight)
    .bytes();
}

export function channelRequestEnv(
  remoteId: number,
  name: string,
  value: string,
): Uint8Array<ArrayBuffer> {
  return new Writer(32 + name.length * 3 + value.length * 3)
    .u8(MSG.CHANNEL_REQUEST)
    .u32(remoteId)
    .str("env")
    .bool(false)
    .str(name)
    .str(value)
    .bytes();
}

export function channelRequestSignal(remoteId: number, signal: string): Uint8Array<ArrayBuffer> {
  const normalized = signal.startsWith("SIG") ? signal.slice(3) : signal;
  return new Writer(28 + normalized.length)
    .u8(MSG.CHANNEL_REQUEST)
    .u32(remoteId)
    .str("signal")
    .bool(false)
    .str(normalized)
    .bytes();
}

export function channelRequestAgentForward(remoteId: number): Uint8Array<ArrayBuffer> {
  return new Writer(40)
    .u8(MSG.CHANNEL_REQUEST)
    .u32(remoteId)
    .str("auth-agent-req@openssh.com")
    .bool(true)
    .bytes();
}

export function channelRequestX11(
  remoteId: number,
  opts?: X11Options,
  auth: X11Auth = resolveX11Auth(opts),
): Uint8Array<ArrayBuffer> {
  const cookie = toHex(auth.cookie);
  const protocol = auth.protocol;
  return new Writer(48 + protocol.length + cookie.length)
    .u8(MSG.CHANNEL_REQUEST)
    .u32(remoteId)
    .str("x11-req")
    .bool(true)
    .bool(opts?.single ?? false)
    .str(protocol)
    .str(cookie)
    .u32(opts?.screen ?? 0)
    .bytes();
}

export function channelRequestShell(remoteId: number): Uint8Array<ArrayBuffer> {
  return new Writer(20).u8(MSG.CHANNEL_REQUEST).u32(remoteId).str("shell").bool(true).bytes();
}

export function channelRequestExec(remoteId: number, command: string): Uint8Array<ArrayBuffer> {
  return new Writer(24 + command.length * 3)
    .u8(MSG.CHANNEL_REQUEST)
    .u32(remoteId)
    .str("exec")
    .bool(true)
    .str(command)
    .bytes();
}

/** 9-byte SSH_MSG_CHANNEL_DATA prefix for zero-copy `sendParts`. */
export function channelDataHeader(remoteId: number, dataLen: number): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(9);
  out[0] = MSG.CHANNEL_DATA;
  writeU32(out, 1, remoteId);
  writeU32(out, 5, dataLen);
  return out;
}

export function channelData(remoteId: number, data: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(9 + data.length);
  out[0] = MSG.CHANNEL_DATA;
  writeU32(out, 1, remoteId);
  writeU32(out, 5, data.length);
  out.set(data, 9);
  return out;
}

export function channelRequestSubsystem(remoteId: number, name: string): Uint8Array<ArrayBuffer> {
  return new Writer(28 + name.length)
    .u8(MSG.CHANNEL_REQUEST)
    .u32(remoteId)
    .str("subsystem")
    .bool(true)
    .str(name)
    .bytes();
}

/** SFTP starts as a subsystem, then this packet is the first CHANNEL_DATA payload. */
export function fxpInit(version = 3): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(9);
  writeU32(out, 0, 5);
  out[4] = 1;
  writeU32(out, 5, version);
  return out;
}

export function windowAdjust(remoteId: number, bytes: number): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(9);
  out[0] = MSG.CHANNEL_WINDOW_ADJUST;
  writeU32(out, 1, remoteId);
  writeU32(out, 5, bytes);
  return out;
}

export function channelEof(remoteId: number): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(5);
  out[0] = MSG.CHANNEL_EOF;
  writeU32(out, 1, remoteId);
  return out;
}

export function channelClose(remoteId: number): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(5);
  out[0] = MSG.CHANNEL_CLOSE;
  writeU32(out, 1, remoteId);
  return out;
}

export function channelReply(remoteId: number, ok: boolean): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(5);
  out[0] = ok ? MSG.CHANNEL_SUCCESS : MSG.CHANNEL_FAILURE;
  writeU32(out, 1, remoteId);
  return out;
}

export const CHANNEL_WINDOW = INITIAL_WINDOW;
