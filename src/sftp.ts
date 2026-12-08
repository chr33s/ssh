import {
  ByteBuf,
  combineSignal,
  copyBytes,
  raceAbort,
  Reader,
  readU32,
  Writer,
  writeU32,
} from "./bytes.ts";
import {
  addWindow,
  CHANNEL_WINDOW,
  channelClose,
  channelData,
  channelDataHeader,
  channelEof,
  channelReply,
  fxpInit,
  windowAdjust,
} from "./channels.ts";
import { SshError } from "./errors.ts";
import { isChannelMessage, MSG } from "./messages.ts";

/** One FXP body. ssh2 writes 32 KiB of file data plus the write header. */
export const MAX_FXP = 64 * 1024;
/**
 * Payload inside one FXP_READ/FXP_WRITE, sized so the FXP frame (even with a long
 * server handle) fits in a single 32 KiB SSH CHANNEL_DATA packet, and 8 pipelined
 * reads fit inside `SFTP_CHANNEL_WINDOW` (256 KiB).
 */
export const SFTP_CHUNK = 32 * 1024 - 256;
/** Maximum reads or writes issued before the oldest one has been consumed. */
export const SFTP_PIPELINE = 8;

const DEFAULT_CLOSE_TIMEOUT_MS = 1000;

export const FXP = {
  INIT: 1,
  VERSION: 2,
  OPEN: 3,
  CLOSE: 4,
  READ: 5,
  WRITE: 6,
  STATUS: 101,
  HANDLE: 102,
  DATA: 103,
} as const;

export const FX = {
  OK: 0,
  EOF: 1,
  NO_SUCH_FILE: 2,
  FAILURE: 4,
} as const;

export const FXF_READ = 0x1;
export const FXF_WRITE = 0x2;
export const FXF_CREAT = 0x8;
export const FXF_TRUNC = 0x10;

export type SftpStats = {
  /** Requests issued and not yet emitted to the consumer. */
  maxInFlight: number;
  /** Parsed responses sitting in memory at once. */
  peakReady: number;
  chunks: number;
  /** Total FXP_READ or FXP_WRITE requests sent. */
  requests: number;
};

export type SftpGetOptions = {
  signal?: AbortSignal;
  timeoutMs?: number;
  /**
   * Wait for in-flight reads and send FXP_CLOSE on `cancel()` so the `SftpClient`
   * stays reusable (default `true`). Set `false` when immediately closing the socket.
   */
  drainOnCancel?: boolean;
  /** Runs before `controller.close()` on EOF and on error/cancel (used by `sftpGet`). */
  onDone?: () => Promise<void>;
};

export type SftpPutOptions = {
  signal?: AbortSignal;
  timeoutMs?: number;
};

export type Fxp = {
  type: number;
  id: number;
  code?: number;
  message?: string;
  handle?: Uint8Array<ArrayBuffer>;
  data?: Uint8Array;
  path?: string;
  flags?: number;
  offset?: number;
  len?: number;
  version?: number;
};

export type SftpWire = {
  localId?: number;
  remoteId: number;
  remoteWindow: number;
  remotePacket: number;
  localWindow?: number;
  send(payload: Uint8Array, signal?: AbortSignal): Promise<void>;
  sendParts?(
    parts: ReadonlyArray<Uint8Array>,
    payloadLen: number,
    signal?: AbortSignal,
  ): Promise<void>;
  recv(signal?: AbortSignal): Promise<Uint8Array>;
};

type Slot = {
  id: number;
  at: number;
  requested: number;
  data?: Uint8Array;
  eof?: boolean;
};

/**
 * One SFTP subsystem channel. Operations (`get`, `put`) are serialized per instance.
 * `get` returns a single-chunk stream with slow-start pipelining up to {@link SFTP_PIPELINE}.
 * `put` coalesces small chunks up to {@link SFTP_CHUNK} and avoids copying large input buffers.
 */
export class SftpClient {
  readonly stats: SftpStats = { maxInFlight: 0, peakReady: 0, chunks: 0, requests: 0 };
  private readonly wire: SftpWire;
  private readonly release: () => void;
  private readonly localWindow: number;
  private nextId = 0;
  private readonly framer = new FxpFramer();
  private readonly ready: Array<Fxp> = [];
  private readyHead = 0;
  private localLeft: number;
  private active = false;
  private shut = false;

  constructor(wire: SftpWire, release: () => void) {
    this.wire = wire;
    this.release = release;
    this.localWindow = wire.localWindow ?? CHANNEL_WINDOW;
    this.localLeft = this.localWindow;
  }

  static async start(
    wire: SftpWire,
    release: () => void,
    signal?: AbortSignal,
  ): Promise<SftpClient> {
    const client = new SftpClient(wire, release);
    await client.sendFxp(fxpInit(), signal);
    const version = await client.recvFxp(signal);
    if (version.type !== FXP.VERSION) {
      throw new SshError("ssh: expected SSH_FXP_VERSION");
    }
    return client;
  }

  private claimOp(): void {
    if (this.shut) {
      throw new SshError("ssh: sftp closed");
    }
    if (this.active) {
      throw new SshError("ssh: another sftp operation is active");
    }
    this.active = true;
  }

  private releaseOp(): void {
    this.active = false;
  }

  async get(path: string, opts?: SftpGetOptions): Promise<ReadableStream<Uint8Array>> {
    this.claimOp();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const drainOnCancel = opts?.drainOnCancel ?? true;
    const onDone = opts?.onDone;
    let doneCalled = false;
    const runOnDone = async () => {
      if (doneCalled) {
        return;
      }
      doneCalled = true;
      await onDone?.();
    };
    let handle: Uint8Array<ArrayBuffer>;
    try {
      handle = await this.open(path, FXF_READ, signal);
    } catch (error) {
      this.releaseOp();
      await runOnDone().catch(() => undefined);
      throw error;
    }

    const slots: Array<Slot> = [];
    let offset = 0;
    let targetPipeline = 1;
    let finishing = false;
    let ended = false;

    const finish = async (controller: ReadableStreamDefaultController<Uint8Array>) => {
      if (ended) {
        return;
      }
      ended = true;
      try {
        await this.status(FXP.CLOSE, handle, signal);
      } finally {
        this.releaseOp();
      }
      // Run teardown hook BEFORE controller.close() so Workers fetch() does not
      // reclaim the request context before DISCONNECT / socket.close() finishes.
      await runOnDone();
      try {
        controller.close();
      } catch {
        /* already closed */
      }
    };

    const drainPending = async () => {
      while (slots.some((slot) => !("data" in slot) && !slot.eof)) {
        await this.recvInto(slots).catch(() => {
          slots.length = 0;
        });
      }
    };

    return new ReadableStream<Uint8Array>(
      {
        pull: async (controller) => {
          if (ended) {
            return;
          }
          try {
            while (!finishing && !slots.some((slot) => slot.eof) && slots.length < targetPipeline) {
              const id = this.allocId();
              const at = offset;
              offset += SFTP_CHUNK;
              slots.push({ id, at, requested: SFTP_CHUNK });
              this.stats.requests += 1;
              this.stats.maxInFlight = Math.max(this.stats.maxInFlight, slots.length);
              await this.sendFxp(readPacket(id, handle, at, SFTP_CHUNK), signal);
            }
            while (!ended) {
              const head = slots[0];
              if (head && ("data" in head || head.eof)) {
                slots.shift();
                if (head.data && head.data.length > 0) {
                  if (head.data.length < head.requested) {
                    const id = this.allocId();
                    const at = head.at + head.data.length;
                    const missing = head.requested - head.data.length;
                    slots.unshift({ id, at, requested: missing });
                    this.stats.requests += 1;
                    this.stats.maxInFlight = Math.max(this.stats.maxInFlight, slots.length);
                    await this.sendFxp(readPacket(id, handle, at, missing), signal);
                  } else if (targetPipeline < SFTP_PIPELINE) {
                    // Slow-start: avoid blasting 8 reads for tiny files, ramp quickly for large ones.
                    targetPipeline = Math.min(SFTP_PIPELINE, targetPipeline * 2);
                  }
                  this.stats.chunks += 1;
                  controller.enqueue(head.data);
                  return;
                }
                finishing = true;
                if (slots.length === 0) {
                  await finish(controller);
                  return;
                }
                continue;
              }
              if (slots.length === 0) {
                await finish(controller);
                return;
              }
              await this.recvInto(slots, signal);
            }
          } catch (error) {
            if (!ended) {
              ended = true;
              try {
                if (drainOnCancel && !signal?.aborted) {
                  await drainPending();
                  await this.status(FXP.CLOSE, handle).catch(() => undefined);
                }
              } finally {
                this.releaseOp();
                await runOnDone().catch(() => undefined);
              }
            }
            throw error;
          }
        },
        cancel: async () => {
          if (ended) {
            return;
          }
          ended = true;
          try {
            if (drainOnCancel && !signal?.aborted) {
              await drainPending();
              await this.status(FXP.CLOSE, handle).catch(() => undefined);
            }
          } finally {
            this.releaseOp();
            await runOnDone().catch(() => undefined);
          }
        },
      },
      new CountQueuingStrategy({ highWaterMark: 1 }),
    );
  }

  async put(
    path: string,
    source: ReadableStream<Uint8Array>,
    opts?: SftpPutOptions,
  ): Promise<void> {
    this.claimOp();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    let handle: Uint8Array<ArrayBuffer>;
    try {
      handle = await this.open(path, FXF_WRITE | FXF_CREAT | FXF_TRUNC, signal);
    } catch (error) {
      this.releaseOp();
      throw error;
    }

    const reader = source.getReader();
    const pending = new Set<number>();
    const stage = new ByteBuf(SFTP_CHUNK * 2);
    let cur: Uint8Array | null = null;
    let curOff = 0;
    let sourceDone = false;
    let offset = 0;

    const takeNextPiece = async (): Promise<{ piece: Uint8Array; staged: boolean } | null> => {
      // Fast path: slice directly from a large source chunk with O(1) cursor (no O(N^2) copy).
      if (stage.length === 0 && cur !== null) {
        const avail = cur.length - curOff;
        if (avail >= SFTP_CHUNK) {
          const piece = cur.subarray(curOff, curOff + SFTP_CHUNK);
          curOff += SFTP_CHUNK;
          if (curOff >= cur.length) {
            cur = null;
            curOff = 0;
          }
          return { piece, staged: false };
        }
        if (avail > 0) {
          stage.push(cur.subarray(curOff));
        }
        cur = null;
        curOff = 0;
      }

      // Coalesce small input chunks up to SFTP_CHUNK to minimize crypto/framing overhead.
      while (!sourceDone && stage.length < SFTP_CHUNK) {
        const next = await raceAbort(reader.read(), signal);
        if (next.done) {
          sourceDone = true;
          break;
        }
        const chunk = next.value;
        if (chunk.length === 0) {
          continue;
        }
        if (stage.length === 0 && chunk.length >= SFTP_CHUNK) {
          const piece = chunk.subarray(0, SFTP_CHUNK);
          if (chunk.length > SFTP_CHUNK) {
            cur = chunk;
            curOff = SFTP_CHUNK;
          }
          return { piece, staged: false };
        }
        const need = SFTP_CHUNK - stage.length;
        if (chunk.length > need) {
          stage.push(chunk.subarray(0, need));
          cur = chunk;
          curOff = need;
          break;
        }
        stage.push(chunk);
      }

      if (stage.length === 0) {
        return null;
      }
      const n = Math.min(SFTP_CHUNK, stage.length);
      // Caller transmits immediately before the next takeNextPiece mutates `stage`.
      return { piece: stage.peek().subarray(0, n), staged: true };
    };

    try {
      while (!sourceDone || cur !== null || stage.length > 0 || pending.size > 0) {
        while ((!sourceDone || cur !== null || stage.length > 0) && pending.size < SFTP_PIPELINE) {
          const next = await takeNextPiece();
          if (!next) {
            break;
          }
          const { piece, staged } = next;
          const id = this.allocId();
          pending.add(id);
          this.stats.requests += 1;
          this.stats.maxInFlight = Math.max(this.stats.maxInFlight, pending.size);
          await this.sendWrite(id, handle, offset, piece, signal);
          offset += piece.length;
          if (staged) {
            stage.consume(piece.length);
          }
        }
        if (pending.size === 0) {
          break;
        }
        const msg = await this.recvFxp(signal);
        const matched = pending.delete(msg.id);
        if (msg.type !== FXP.STATUS || msg.code !== FX.OK || !matched) {
          throw new SshError(`ssh: sftp write failed (${statusName(msg.code)})`);
        }
      }
    } finally {
      stage.clear();
      cur = null;
      if (!sourceDone) {
        await reader.cancel().catch(() => undefined);
      }
      reader.releaseLock();
      if (!signal?.aborted) {
        while (pending.size > 0) {
          try {
            const msg = await this.recvFxp();
            if (!pending.delete(msg.id)) {
              break;
            }
          } catch {
            break;
          }
        }
        await this.status(FXP.CLOSE, handle).catch(() => undefined);
      }
      this.releaseOp();
    }
  }

  async close(opts?: { timeoutMs?: number }): Promise<void> {
    if (this.shut) {
      return;
    }
    this.shut = true;
    const timeoutMs = opts?.timeoutMs ?? DEFAULT_CLOSE_TIMEOUT_MS;
    const signal = combineSignal(undefined, timeoutMs);
    try {
      try {
        await this.wire.send(channelEof(this.wire.remoteId), signal);
        await this.wire.send(channelClose(this.wire.remoteId), signal);
      } catch {
        return;
      }
      while (true) {
        try {
          const r = new Reader(await this.wire.recv(signal));
          if (r.u8() === MSG.CHANNEL_CLOSE) {
            const recipient = r.u32();
            if (this.wire.localId === undefined || recipient === this.wire.localId) {
              break;
            }
          }
        } catch {
          break;
        }
      }
    } finally {
      this.framer.clear();
      this.ready.length = 0;
      this.readyHead = 0;
      this.release();
    }
  }

  private allocId(): number {
    const id = this.nextId >>> 0;
    this.nextId = (id + 1) >>> 0;
    return id;
  }

  private async open(
    path: string,
    flags: number,
    signal?: AbortSignal,
  ): Promise<Uint8Array<ArrayBuffer>> {
    const id = this.allocId();
    await this.sendFxp(openPacket(id, path, flags), signal);
    const msg = await this.recvFxpId(id, signal);
    if (msg.type === FXP.STATUS) {
      throw new SshError(`ssh: sftp open failed (${statusName(msg.code)})`);
    }
    if (msg.type !== FXP.HANDLE || !msg.handle) {
      throw new SshError("ssh: sftp open failed");
    }
    return msg.handle;
  }

  private async status(type: number, handle: Uint8Array, signal?: AbortSignal): Promise<void> {
    const id = this.allocId();
    const w = new Writer(13 + handle.length).u32(0).u8(type).u32(id).str(handle);
    w.u32At(0, w.length - 4);
    await this.sendFxp(w.bytes(), signal);
    const msg = await this.recvFxpId(id, signal);
    if (msg.type !== FXP.STATUS || msg.code !== FX.OK) {
      throw new SshError(`ssh: sftp close failed (${statusName(msg.code)})`);
    }
  }

  private async recvFxpId(id: number, signal?: AbortSignal): Promise<Fxp> {
    while (true) {
      const msg = await this.recvFxp(signal);
      if (msg.id === id) {
        return msg;
      }
    }
  }

  /** Zero-copy single-packet fast path for FXP_WRITE when `wire.sendParts` is available. */
  private async sendWrite(
    id: number,
    handle: Uint8Array,
    offset: number,
    data: Uint8Array,
    signal?: AbortSignal,
  ): Promise<void> {
    const fxpHdrLen = 4 + 1 + 4 + 4 + handle.length + 8 + 4;
    const fxpTotal = fxpHdrLen + data.length;
    if (
      this.wire.sendParts &&
      fxpTotal <= this.wire.remotePacket &&
      fxpTotal <= this.wire.remoteWindow
    ) {
      const combinedHdr = new Writer(9 + fxpHdrLen)
        .u8(MSG.CHANNEL_DATA)
        .u32(this.wire.remoteId)
        .u32(fxpTotal)
        .u32(fxpTotal - 4)
        .u8(FXP.WRITE)
        .u32(id)
        .str(handle)
        .u64(offset)
        .u32(data.length)
        .bytes();
      this.wire.remoteWindow -= fxpTotal;
      await this.wire.sendParts([combinedHdr, data], combinedHdr.length + data.length, signal);
      return;
    }
    await this.sendFxp(writePacket(id, handle, offset, data), signal);
  }

  private async sendFxp(packet: Uint8Array, signal?: AbortSignal): Promise<void> {
    let off = 0;
    while (off < packet.length) {
      while (this.wire.remoteWindow < 1) {
        await this.recvChannel(signal);
      }
      const n = Math.min(packet.length - off, this.wire.remoteWindow, this.wire.remotePacket);
      const piece = packet.subarray(off, off + n);
      this.wire.remoteWindow -= piece.length;
      if (this.wire.sendParts) {
        await this.wire.sendParts([channelDataHeader(this.wire.remoteId, n), piece], 9 + n, signal);
      } else {
        await this.wire.send(channelData(this.wire.remoteId, piece), signal);
      }
      off += n;
    }
  }

  private async recvFxp(signal?: AbortSignal): Promise<Fxp> {
    while (this.readyHead >= this.ready.length) {
      await this.recvChannel(signal);
    }
    const next = this.ready[this.readyHead++];
    if (this.readyHead >= this.ready.length) {
      this.ready.length = 0;
      this.readyHead = 0;
    }
    return next;
  }

  private async recvInto(slots: Array<Slot>, signal?: AbortSignal): Promise<void> {
    const msg = await this.recvFxp(signal);
    const slot = slots.find((item) => item.id === msg.id);
    if (!slot) {
      return;
    }
    if (msg.type === FXP.DATA && msg.data && msg.data.length > 0) {
      slot.data = msg.data;
    } else if (msg.type === FXP.STATUS && msg.code === FX.EOF) {
      slot.eof = true;
    } else if (msg.type === FXP.STATUS) {
      throw new SshError(`ssh: sftp read failed (${statusName(msg.code)})`);
    } else {
      slot.eof = true;
    }
    let filled = 0;
    for (const item of slots) {
      if ("data" in item || item.eof) {
        filled += 1;
      }
    }
    this.stats.peakReady = Math.max(this.stats.peakReady, filled);
  }

  private async recvChannel(signal?: AbortSignal): Promise<void> {
    const payload = await this.wire.recv(signal);
    const r = new Reader(payload);
    const type = r.u8();
    if (type === MSG.DISCONNECT) {
      throw new SshError("ssh: sftp closed");
    }
    if (isChannelMessage(type)) {
      const recipient = r.u32();
      if (this.wire.localId !== undefined && recipient !== this.wire.localId) {
        return;
      }
    }
    if (type === MSG.CHANNEL_WINDOW_ADJUST) {
      this.wire.remoteWindow = addWindow(this.wire.remoteWindow, r.u32());
      return;
    }
    if (type === MSG.CHANNEL_DATA) {
      const data = r.strView();
      await this.credit(data.length, signal);
      // Zero-copy fast path when a single CHANNEL_DATA contains one complete FXP frame.
      if (this.framer.length === 0 && data.length >= 4) {
        const fxpLen = readU32(data, 0);
        if (fxpLen < 1 || fxpLen > MAX_FXP) {
          throw new SshError("ssh: sftp packet too large");
        }
        if (4 + fxpLen === data.length) {
          this.ready.push(parseFxp(data.subarray(4)));
          return;
        }
      }
      this.framer.push(data);
      let body = this.framer.next();
      while (body) {
        this.ready.push(parseFxp(body));
        body = this.framer.next();
      }
      return;
    }
    if (type === MSG.CHANNEL_EXTENDED_DATA) {
      r.u32();
      const data = r.strView();
      await this.credit(data.length, signal);
      return;
    }
    if (type === MSG.CHANNEL_REQUEST) {
      r.text();
      if (r.bool()) {
        await this.wire.send(channelReply(this.wire.remoteId, false), signal);
      }
      return;
    }
    if (type === MSG.CHANNEL_EOF || type === MSG.CHANNEL_CLOSE) {
      throw new SshError("ssh: sftp closed");
    }
  }

  private async credit(n: number, signal?: AbortSignal): Promise<void> {
    if (n > this.localLeft) {
      throw new SshError("ssh: channel window exceeded");
    }
    this.localLeft -= n;
    if (this.localLeft < this.localWindow >>> 1) {
      const add = this.localWindow - this.localLeft;
      await this.wire.send(windowAdjust(this.wire.remoteId, add), signal);
      this.localLeft = addWindow(this.localLeft, add);
    }
  }
}

/** Sliding-head FXP length-prefix framer reusing `ByteBuf` (amortized O(1), shrinks on drain). */
export class FxpFramer {
  private readonly buf = new ByteBuf(MAX_FXP + 4);

  get length(): number {
    return this.buf.length;
  }

  push(chunk: Uint8Array): void {
    if (chunk.length === 0) {
      return;
    }
    this.buf.push(chunk);
  }

  next(): Uint8Array<ArrayBuffer> | null {
    if (this.buf.length < 4) {
      return null;
    }
    const view = this.buf.peek();
    const len = readU32(view, 0);
    if (len < 1 || len > MAX_FXP) {
      throw new SshError("ssh: sftp packet too large");
    }
    if (view.length < 4 + len) {
      return null;
    }
    const body = copyBytes(view.subarray(4, 4 + len));
    this.buf.consume(4 + len);
    return body;
  }

  clear(): void {
    this.buf.clear();
  }
}

export function frameBody(body: Uint8Array): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(4 + body.length);
  writeU32(out, 0, body.length);
  out.set(body, 4);
  return out;
}

export function statusPacket(id: number, code: number, message: string): Uint8Array<ArrayBuffer> {
  const w = new Writer(28 + message.length * 3)
    .u32(0)
    .u8(FXP.STATUS)
    .u32(id)
    .u32(code)
    .str(message)
    .str("en");
  w.u32At(0, w.length - 4);
  return w.bytes();
}

function openPacket(id: number, path: string, flags: number): Uint8Array<ArrayBuffer> {
  const w = new Writer(24 + path.length * 3)
    .u32(0)
    .u8(FXP.OPEN)
    .u32(id)
    .str(path)
    .u32(flags)
    .u32(0);
  w.u32At(0, w.length - 4);
  return w.bytes();
}

function readPacket(
  id: number,
  handle: Uint8Array,
  offset: number,
  len: number,
): Uint8Array<ArrayBuffer> {
  const w = new Writer(25 + handle.length)
    .u32(0)
    .u8(FXP.READ)
    .u32(id)
    .str(handle)
    .u64(offset)
    .u32(len);
  w.u32At(0, w.length - 4);
  return w.bytes();
}

function writePacket(
  id: number,
  handle: Uint8Array,
  offset: number,
  data: Uint8Array,
): Uint8Array<ArrayBuffer> {
  const w = new Writer(25 + handle.length + data.length)
    .u32(0)
    .u8(FXP.WRITE)
    .u32(id)
    .str(handle)
    .u64(offset)
    .str(data);
  w.u32At(0, w.length - 4);
  return w.bytes();
}

export function parseFxp(body: Uint8Array): Fxp {
  const r = new Reader(body);
  const type = r.u8();
  if (type === FXP.INIT || type === FXP.VERSION) {
    return { type, id: 0, version: r.u32() };
  }
  const id = r.u32();
  if (type === FXP.STATUS) {
    const code = r.u32();
    const message = r.remaining() >= 4 ? r.text() : "";
    return { type, id, code, message };
  }
  if (type === FXP.HANDLE) {
    return { type, id, handle: r.str() };
  }
  if (type === FXP.DATA) {
    return { type, id, data: r.strView() };
  }
  if (type === FXP.OPEN) {
    return { type, id, path: r.text(), flags: r.u32() };
  }
  if (type === FXP.READ) {
    return { type, id, handle: r.str(), offset: r.u64(), len: r.u32() };
  }
  if (type === FXP.WRITE) {
    const handle = r.str();
    const offset = r.u64();
    const data = r.strView();
    return { type, id, handle, offset, data };
  }
  if (type === FXP.CLOSE) {
    return { type, id, handle: r.str() };
  }
  return { type, id };
}

function statusName(code: number | undefined): string {
  if (code === FX.OK) {
    return "ok";
  }
  if (code === FX.EOF) {
    return "eof";
  }
  if (code === FX.NO_SUCH_FILE) {
    return "no such file";
  }
  if (code === FX.FAILURE) {
    return "failure";
  }
  return String(code ?? "none");
}
