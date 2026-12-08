import { Writer, writeU32 } from "./bytes.ts";
import { MSG } from "./messages.ts";

/** Credit advertised on open for exec/shell/direct-tcpip. Refilled as the consumer pulls bytes. */
const INITIAL_WINDOW = 64 * 1024;
/** Larger window for SFTP so 8 pipelined ~32 KiB reads stay in flight without stalling. */
export const SFTP_CHANNEL_WINDOW = 256 * 1024;
export const CHANNEL_MAX_PACKET = 32 * 1024;
export const MAX_WINDOW = 0xff_ff_ff_ff;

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

export function channelRequestPty(
  remoteId: number,
  opts?: { term?: string; columns?: number; rows?: number },
): Uint8Array<ArrayBuffer> {
  return new Writer(64)
    .u8(MSG.CHANNEL_REQUEST)
    .u32(remoteId)
    .str("pty-req")
    .bool(true)
    .str(opts?.term ?? "xterm-256color")
    .u32(opts?.columns ?? 80)
    .u32(opts?.rows ?? 24)
    .u32(0)
    .u32(0)
    .str(Uint8Array.of(0))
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
