import {
  ByteBuf,
  combineSignal,
  concat,
  copyBytes,
  createSerialQueue,
  raceAbort,
  Reader,
  readU32,
  utf8,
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

/** Largest FXP body accepted: OpenSSH's `SFTP_MAX_MSG_LENGTH`, which bounds a READDIR reply. */
export const MAX_FXP = 256 * 1024;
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
  LSTAT: 7,
  FSTAT: 8,
  SETSTAT: 9,
  FSETSTAT: 10,
  OPENDIR: 11,
  READDIR: 12,
  REMOVE: 13,
  MKDIR: 14,
  RMDIR: 15,
  REALPATH: 16,
  STAT: 17,
  RENAME: 18,
  READLINK: 19,
  SYMLINK: 20,
  STATUS: 101,
  HANDLE: 102,
  DATA: 103,
  NAME: 104,
  ATTRS: 105,
  EXTENDED: 200,
  EXTENDED_REPLY: 201,
} as const;

export const FX = {
  OK: 0,
  EOF: 1,
  NO_SUCH_FILE: 2,
  PERMISSION_DENIED: 3,
  FAILURE: 4,
  BAD_MESSAGE: 5,
  NO_CONNECTION: 6,
  CONNECTION_LOST: 7,
  OP_UNSUPPORTED: 8,
} as const;

/** SFTP v3 ATTRS flags (draft-ietf-secsh-filexfer-02 §5). */
export const FILEXFER_ATTR = {
  SIZE: 0x1,
  UIDGID: 0x2,
  PERMISSIONS: 0x4,
  ACMODTIME: 0x8,
  EXTENDED: 0x80_00_00_00,
} as const;

export const FXF_READ = 0x01;
export const FXF_WRITE = 0x02;
export const FXF_APPEND = 0x04;
export const FXF_CREAT = 0x08;
export const FXF_TRUNC = 0x10;
export const FXF_EXCL = 0x20;

export const FXF = {
  READ: FXF_READ,
  WRITE: FXF_WRITE,
  APPEND: FXF_APPEND,
  CREAT: FXF_CREAT,
  TRUNC: FXF_TRUNC,
  EXCL: FXF_EXCL,
} as const;

export type SftpOpenMode =
  | "r"
  | "r+"
  | "w"
  | "wx"
  | "xw"
  | "w+"
  | "wx+"
  | "xw+"
  | "a"
  | "ax"
  | "xa"
  | "a+"
  | "ax+"
  | "xa+";

const MODE_ENTRIES: ReadonlyArray<readonly [SftpOpenMode, number]> = [
  ["r", FXF_READ],
  ["r+", FXF_READ | FXF_WRITE],
  ["w", FXF_WRITE | FXF_CREAT | FXF_TRUNC],
  ["wx", FXF_WRITE | FXF_CREAT | FXF_TRUNC | FXF_EXCL],
  ["xw", FXF_WRITE | FXF_CREAT | FXF_TRUNC | FXF_EXCL],
  ["w+", FXF_READ | FXF_WRITE | FXF_CREAT | FXF_TRUNC],
  ["wx+", FXF_READ | FXF_WRITE | FXF_CREAT | FXF_TRUNC | FXF_EXCL],
  ["xw+", FXF_READ | FXF_WRITE | FXF_CREAT | FXF_TRUNC | FXF_EXCL],
  ["a", FXF_WRITE | FXF_CREAT | FXF_APPEND],
  ["ax", FXF_WRITE | FXF_CREAT | FXF_APPEND | FXF_EXCL],
  ["xa", FXF_WRITE | FXF_CREAT | FXF_APPEND | FXF_EXCL],
  ["a+", FXF_READ | FXF_WRITE | FXF_CREAT | FXF_APPEND],
  ["ax+", FXF_READ | FXF_WRITE | FXF_CREAT | FXF_APPEND | FXF_EXCL],
  ["xa+", FXF_READ | FXF_WRITE | FXF_CREAT | FXF_APPEND | FXF_EXCL],
];

const MODE_TO_FLAGS: ReadonlyMap<string, number> = new Map(MODE_ENTRIES);

/** Convert a POSIX open mode string (e.g. `"r"`, `"w+"`, `"a"`) to SFTP FXF bit flags. */
export function stringToFlags(mode: SftpOpenMode | string): number | null {
  return MODE_TO_FLAGS.get(mode) ?? null;
}

/** Convert SFTP FXF bit flags to a POSIX open mode string, or `null` if no standard mode matches. */
export function flagsToString(flags: number): SftpOpenMode | null {
  for (const [mode, bits] of MODE_ENTRIES) {
    if (bits === flags) {
      return mode;
    }
  }
  return null;
}

/** SFTP v3 file attributes; a field is absent when the server did not send it. */
export type SftpAttrs = {
  size?: number;
  uid?: number;
  gid?: number;
  /** POSIX mode bits, file type included (`0o100000` is a regular file). */
  permissions?: number;
  /** Seconds since the epoch. */
  atime?: number;
  /** Seconds since the epoch. */
  mtime?: number;
};

/** Input attributes accepted by `setstat`, `fsetstat`, `lsetstat`, `mkdir`, `open`, and `put`. */
export type SftpInputAttrs = {
  size?: number;
  uid?: number;
  gid?: number;
  permissions?: number;
  /** Alias for `permissions`; accepts octal strings like `"0644"` or numeric modes like `0o644`. */
  mode?: number | string;
  /** Seconds since the epoch, or a `Date`. */
  atime?: number | Date;
  /** Seconds since the epoch, or a `Date`. */
  mtime?: number | Date;
};

/** File attributes with POSIX file-type predicates (returned by `stat`, `lstat`, and `fstat`). */
export class SftpFileStats implements SftpAttrs {
  readonly size?: number;
  readonly uid?: number;
  readonly gid?: number;
  readonly permissions?: number;
  readonly atime?: number;
  readonly mtime?: number;

  constructor(attrs: SftpAttrs) {
    if (attrs.size !== undefined) {
      this.size = attrs.size;
    }
    if (attrs.uid !== undefined) {
      this.uid = attrs.uid;
    }
    if (attrs.gid !== undefined) {
      this.gid = attrs.gid;
    }
    if (attrs.permissions !== undefined) {
      this.permissions = attrs.permissions;
    }
    if (attrs.atime !== undefined) {
      this.atime = attrs.atime;
    }
    if (attrs.mtime !== undefined) {
      this.mtime = attrs.mtime;
    }
  }

  private fileType(): number {
    return (this.permissions ?? 0) & 0o17_0000;
  }

  isFile(): boolean {
    return this.fileType() === 0o10_0000;
  }

  isDirectory(): boolean {
    return this.fileType() === 0o04_0000;
  }

  isSymbolicLink(): boolean {
    return this.fileType() === 0o12_0000;
  }

  isBlockDevice(): boolean {
    return this.fileType() === 0o06_0000;
  }

  isCharacterDevice(): boolean {
    return this.fileType() === 0o02_0000;
  }

  isFIFO(): boolean {
    return this.fileType() === 0o01_0000;
  }

  isSocket(): boolean {
    return this.fileType() === 0o14_0000;
  }
}

/** One directory entry of {@link SftpClient.list} / {@link SftpClient.readdir}. */
export type SftpEntry = {
  filename: string;
  /** The `ls -l` style line the server sent; its format is not specified. */
  longname: string;
  attrs: SftpAttrs;
};

/** OpenSSH `statvfs@openssh.com` / `fstatvfs@openssh.com` response (uint64 values as bigint). */
export type SftpStatVfs = {
  bsize: bigint;
  frsize: bigint;
  blocks: bigint;
  bfree: bigint;
  bavail: bigint;
  files: bigint;
  ffree: bigint;
  favail: bigint;
  fsid: bigint;
  flag: bigint;
  namemax: bigint;
};

/** OpenSSH `limits@openssh.com` response (uint64 values as bigint). */
export type SftpLimits = {
  maxPacketLength: bigint;
  maxReadLength: bigint;
  maxWriteLength: bigint;
  maxOpenHandles: bigint;
};

export type SftpOpOptions = {
  signal?: AbortSignal;
  timeoutMs?: number;
};

export type SftpOpenOptions = SftpOpOptions & {
  attrs?: SftpInputAttrs;
};

export type SftpListOptions = SftpOpOptions & {
  /** Maximum number of directory entries buffered before failing. */
  maxEntries?: number;
};

export type SftpStats = {
  /** Requests issued and not yet emitted to the consumer. */
  maxInFlight: number;
  /** Parsed responses sitting in memory at once. */
  peakReady: number;
  chunks: number;
  /** Total FXP_READ or FXP_WRITE requests sent. */
  requests: number;
};

export type SftpGetOptions = SftpOpOptions & {
  /** Inclusive byte offset to start reading from (default `0`). */
  start?: number;
  /** Inclusive byte offset to stop reading at (default: read until EOF). */
  end?: number;
  /**
   * Wait for in-flight reads and send FXP_CLOSE on `cancel()` so the `SftpClient`
   * stays reusable (default `true`). Set `false` when immediately closing the socket.
   */
  drainOnCancel?: boolean;
  /** Runs before `controller.close()` on EOF and on error/cancel (used by `sftpGet`). */
  onDone?: () => Promise<void>;
};

export type SftpPutOptions = SftpOpOptions & {
  /** SFTP open flags or POSIX mode string (default `FXF_WRITE | FXF_CREAT | FXF_TRUNC`). */
  flags?: number | SftpOpenMode;
  /** Initial file attributes passed to `FXP_OPEN` (e.g. `{ mode: 0o644 }`). */
  attrs?: SftpInputAttrs;
  /** Byte offset to start writing at (default `0`). */
  start?: number;
};

export type SftpReadFileOptions = SftpOpOptions & {
  /** Inclusive byte offset to start reading from (default `0`). */
  start?: number;
  /** Inclusive byte offset to stop reading at (default: read until EOF). */
  end?: number;
  /** Reject if the read exceeds this many bytes (guards Workers isolate memory). */
  maxBytes?: number;
};

export type Fxp = {
  type: number;
  id: number;
  code?: number;
  message?: string;
  handle?: Uint8Array<ArrayBuffer>;
  data?: Uint8Array;
  path?: string;
  targetPath?: string;
  flags?: number;
  offset?: number;
  len?: number;
  version?: number;
  extensions?: Map<string, string>;
  entries?: Array<SftpEntry>;
  attrs?: SftpAttrs;
  extName?: string;
  extData?: Uint8Array;
};

export type SftpWire = {
  localId?: number;
  remoteId: number;
  remoteWindow: number;
  remotePacket: number;
  localWindow?: number;
  /** True when the remote peer is OpenSSH (uses swapped `FXP_SYMLINK` argument order). */
  isOpenSSH?: boolean;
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
  done: Promise<void>;
  data?: Uint8Array;
  eof?: boolean;
  error?: Error;
};

type Waiter = {
  resolve: (msg: Fxp) => void;
  reject: (err: Error) => void;
};

type WindowWaiter = {
  resolve: () => void;
  reject: (err: Error) => void;
};

/**
 * One SFTP v3 subsystem channel. Supports concurrent operations multiplexed by request ID.
 * `get` returns a single-chunk stream with slow-start pipelining up to {@link SFTP_PIPELINE}.
 * `put` coalesces small chunks up to {@link SFTP_CHUNK} and avoids copying large input buffers.
 */
export class SftpClient {
  readonly stats: SftpStats = { maxInFlight: 0, peakReady: 0, chunks: 0, requests: 0 };
  version = 3;
  extensions: ReadonlyMap<string, string> = new Map();
  private readonly wire: SftpWire;
  private readonly release: () => void;
  private readonly localWindow: number;
  private readonly sendQueue = createSerialQueue();
  private readonly framer = new FxpFramer();
  private readonly ready: Array<Fxp> = [];
  private readyHead = 0;
  private readonly waiters = new Map<number, Waiter>();
  private readonly windowWaiters: Array<WindowWaiter> = [];
  private activeAwaits = 0;
  private pumpActive = false;
  private pumpPromise: Promise<void> | null = null;
  private nextId = 1;
  private localLeft: number;
  private shut = false;
  /** An FXP frame was cut off mid-send, so the peer can no longer find packet boundaries. */
  private broken = false;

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
    const msg = await client.request(0, fxpInit(), signal);
    if (msg.type !== FXP.VERSION) {
      throw new SshError("ssh: expected SSH_FXP_VERSION");
    }
    client.version = msg.version ?? 3;
    client.extensions = msg.extensions ?? new Map();
    return client;
  }

  private assertOpen(): void {
    if (this.shut) {
      throw new SshError("ssh: sftp closed");
    }
    if (this.broken) {
      throw new SshError("ssh: sftp session broken by an interrupted request; close it");
    }
  }

  /** Stream a remote file with slow-start pipelining and optional `[start, end]` byte range. */
  async get(path: string, opts?: SftpGetOptions): Promise<ReadableStream<Uint8Array>> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const start = opts?.start ?? 0;
    const end = opts?.end;
    if (!Number.isSafeInteger(start) || start < 0) {
      throw new SshError("ssh: invalid start offset");
    }
    if (end !== undefined && (!Number.isSafeInteger(end) || end < 0)) {
      throw new SshError("ssh: invalid end offset");
    }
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
      handle = await this.open(path, FXF_READ, { signal });
    } catch (error) {
      await runOnDone().catch(() => undefined);
      throw error;
    }

    if (end !== undefined && end < start) {
      try {
        await this.closeHandle(handle, { signal });
      } finally {
        await runOnDone().catch(() => undefined);
      }
      return new ReadableStream<Uint8Array>({
        start: (controller) => controller.close(),
      });
    }

    const slots: Array<Slot> = [];
    let offset = start;
    let targetPipeline = 1;
    let finishing = false;
    let ended = false;

    const updatePeakReady = () => {
      let filled = 0;
      for (const item of slots) {
        if ("data" in item || item.eof || item.error) {
          filled += 1;
        }
      }
      this.stats.peakReady = Math.max(this.stats.peakReady, filled);
    };

    const issueRead = async (at: number, requested: number, unshift: boolean): Promise<void> => {
      const id = this.allocId();
      const slot: Slot = { id, at, requested, done: Promise.resolve() };
      let waiter!: Waiter;
      const waiterPromise = new Promise<Fxp>((resolve, reject) => {
        waiter = { resolve, reject };
      });
      slot.done = waiterPromise.then(
        (msg) => {
          if (msg.type === FXP.DATA && msg.data && msg.data.length > 0) {
            slot.data = msg.data;
          } else if (msg.type === FXP.STATUS && msg.code === FX.EOF) {
            slot.eof = true;
          } else if (msg.type === FXP.STATUS) {
            slot.error = statusError("read", msg.code, msg.message);
          } else {
            slot.eof = true;
          }
          updatePeakReady();
        },
        (error: unknown) => {
          slot.error = error instanceof Error ? error : new SshError(String(error));
          updatePeakReady();
        },
      );
      if (unshift) {
        slots.unshift(slot);
      } else {
        slots.push(slot);
      }
      this.stats.requests += 1;
      this.stats.maxInFlight = Math.max(this.stats.maxInFlight, slots.length);
      try {
        await this.sendFxp(readPacket(id, handle, at, requested), signal, () => {
          this.addWaiter(id, waiter);
        });
      } catch (error) {
        this.waiters.delete(id);
        const idx = slots.indexOf(slot);
        if (idx >= 0) {
          slots.splice(idx, 1);
        }
        throw error;
      }
    };

    const finish = async (controller: ReadableStreamDefaultController<Uint8Array>) => {
      if (ended) {
        return;
      }
      ended = true;
      try {
        await this.closeHandle(handle, { signal });
      } catch (error) {
        // `ended` is set, so pull()'s error path will not run the teardown for us.
        await runOnDone().catch(() => undefined);
        throw error;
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
      if (slots.length > 0) {
        await this.withActiveAwait(Promise.allSettled(slots.map((slot) => slot.done)));
      }
      slots.length = 0;
    };

    return new ReadableStream<Uint8Array>(
      {
        pull: async (controller) => {
          if (ended) {
            return;
          }
          try {
            while (
              !finishing &&
              !slots.some((slot) => slot.eof || slot.error) &&
              slots.length < targetPipeline
            ) {
              if (end !== undefined && offset > end) {
                finishing = true;
                break;
              }
              const at = offset;
              const requested = end !== undefined ? Math.min(SFTP_CHUNK, end - at + 1) : SFTP_CHUNK;
              offset += requested;
              await issueRead(at, requested, false);
            }
            while (!ended) {
              const head = slots[0];
              if (!head) {
                await finish(controller);
                return;
              }
              if (!("data" in head) && !head.eof && !head.error) {
                await this.withActiveAwait(raceAbort(head.done, signal));
              }
              if (ended) {
                return;
              }
              slots.shift();
              if (head.error) {
                throw head.error;
              }
              if (head.data && head.data.length > 0) {
                const chunk =
                  head.data.length > head.requested
                    ? head.data.subarray(0, head.requested)
                    : head.data;
                if (chunk.length < head.requested) {
                  await issueRead(head.at + chunk.length, head.requested - chunk.length, true);
                } else if (targetPipeline < SFTP_PIPELINE) {
                  // Slow-start: avoid blasting 8 reads for tiny files, ramp quickly for large ones.
                  targetPipeline = Math.min(SFTP_PIPELINE, targetPipeline * 2);
                }
                this.stats.chunks += 1;
                controller.enqueue(chunk);
                return;
              }
              finishing = true;
              if (slots.length === 0) {
                await finish(controller);
                return;
              }
            }
          } catch (error) {
            if (!ended) {
              ended = true;
              try {
                if (drainOnCancel && !signal?.aborted) {
                  await drainPending();
                  await this.closeHandle(handle).catch(() => undefined);
                } else {
                  for (const slot of slots) {
                    this.waiters.delete(slot.id);
                  }
                  slots.length = 0;
                }
              } finally {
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
              await this.closeHandle(handle).catch(() => undefined);
            } else {
              for (const slot of slots) {
                this.waiters.delete(slot.id);
              }
              slots.length = 0;
            }
          } finally {
            await runOnDone().catch(() => undefined);
          }
        },
      },
      new CountQueuingStrategy({ highWaterMark: 1 }),
    );
  }

  /** Write a `ReadableStream` to `path` with chunk coalescing and pipelined `FXP_WRITE`s. */
  async put(
    path: string,
    source: ReadableStream<Uint8Array>,
    opts?: SftpPutOptions,
  ): Promise<void> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const start = opts?.start ?? 0;
    if (!Number.isSafeInteger(start) || start < 0) {
      throw new SshError("ssh: invalid start offset");
    }
    const flags = resolveOpenFlags(opts?.flags ?? FXF_WRITE | FXF_CREAT | FXF_TRUNC);
    const handle = await this.open(path, flags, { signal, attrs: opts?.attrs });

    const reader = source.getReader();
    const inFlight = new Map<number, Promise<{ id: number; msg: Fxp }>>();
    const stage = new ByteBuf(SFTP_CHUNK * 2);
    let cur: Uint8Array | null = null;
    let curOff = 0;
    let sourceDone = false;
    let offset = start;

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

    let uploaded = false;
    try {
      while (!sourceDone || cur !== null || stage.length > 0 || inFlight.size > 0) {
        while ((!sourceDone || cur !== null || stage.length > 0) && inFlight.size < SFTP_PIPELINE) {
          const next = await takeNextPiece();
          if (!next) {
            break;
          }
          const { piece, staged } = next;
          const id = this.allocId();
          let waiterObj!: Waiter;
          const waiter = new Promise<Fxp>((resolve, reject) => {
            waiterObj = { resolve, reject };
          }).then((msg) => ({ id, msg }));
          void waiter.catch(() => undefined);
          inFlight.set(id, waiter);
          this.stats.requests += 1;
          this.stats.maxInFlight = Math.max(this.stats.maxInFlight, inFlight.size);
          try {
            await this.sendWrite(id, handle, offset, piece, signal, () => {
              this.addWaiter(id, waiterObj);
            });
          } catch (error) {
            this.waiters.delete(id);
            inFlight.delete(id);
            throw error;
          }
          offset += piece.length;
          if (staged) {
            stage.consume(piece.length);
          }
        }
        if (inFlight.size === 0) {
          break;
        }
        const { id, msg } = await this.withActiveAwait(
          raceAbort(Promise.race(inFlight.values()), signal),
        );
        inFlight.delete(id);
        if (msg.type !== FXP.STATUS || msg.code !== FX.OK) {
          throw unexpectedOrStatusError("write", msg);
        }
      }
      uploaded = true;
    } finally {
      stage.clear();
      cur = null;
      if (!sourceDone) {
        await reader.cancel().catch(() => undefined);
      }
      reader.releaseLock();
      if (uploaded) {
        // Closed below, where a failure can be reported.
      } else if (signal?.aborted) {
        for (const id of inFlight.keys()) {
          this.waiters.delete(id);
        }
      } else {
        if (inFlight.size > 0) {
          await this.withActiveAwait(Promise.allSettled(inFlight.values()));
        }
        await this.closeHandle(handle).catch(() => undefined);
      }
    }
    // Servers may only commit (or notice quota/IO errors) at close: that failure is the upload's.
    await this.closeHandle(handle, { signal });
  }

  /** Read a remote file into memory. Pass `maxBytes` to guard Workers isolate memory. */
  async readFile(path: string, opts?: SftpReadFileOptions): Promise<Uint8Array<ArrayBuffer>> {
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const stream = await this.get(path, {
      signal,
      start: opts?.start,
      end: opts?.end,
    });
    const reader = stream.getReader();
    const chunks: Array<Uint8Array> = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await raceAbort(reader.read(), signal);
        if (done) {
          break;
        }
        if (value.byteLength > 0) {
          total += value.byteLength;
          if (opts?.maxBytes !== undefined && total > opts.maxBytes) {
            await reader.cancel().catch(() => undefined);
            throw new SshError(`ssh: sftp readFile exceeded limit (${opts.maxBytes} bytes)`);
          }
          chunks.push(value);
        }
      }
      return concat(chunks);
    } catch (error) {
      await reader.cancel().catch(() => undefined);
      throw error;
    } finally {
      reader.releaseLock();
    }
  }

  /** Write a `Uint8Array` or UTF-8 string to `path`. */
  async writeFile(path: string, data: Uint8Array | string, opts?: SftpPutOptions): Promise<void> {
    const bytes = typeof data === "string" ? utf8(data) : data;
    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        if (bytes.byteLength > 0) {
          controller.enqueue(bytes);
        }
        controller.close();
      },
    });
    await this.put(path, stream, opts);
  }

  /** Append a `Uint8Array` or UTF-8 string to `path` (creates the file if missing). */
  async appendFile(path: string, data: Uint8Array | string, opts?: SftpPutOptions): Promise<void> {
    await this.writeFile(path, data, {
      ...opts,
      flags: opts?.flags ?? FXF_WRITE | FXF_CREAT | FXF_APPEND,
    });
  }

  /** Open a remote file handle (`FXP_OPEN`). Close with {@link closeHandle}. */
  async open(
    path: string,
    flags: number | SftpOpenMode,
    opts?: SftpOpenOptions,
  ): Promise<Uint8Array<ArrayBuffer>> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const bits = resolveOpenFlags(flags);
    const id = this.allocId();
    const msg = await this.request(id, openPacket(id, path, bits, opts?.attrs), signal);
    if (msg.type === FXP.STATUS) {
      throw statusError("open", msg.code, msg.message);
    }
    if (msg.type !== FXP.HANDLE || !msg.handle) {
      throw new SshError("ssh: sftp open failed");
    }
    return msg.handle;
  }

  /** Close an open file or directory handle (`FXP_CLOSE`). */
  async closeHandle(handle: Uint8Array, opts?: SftpOpOptions): Promise<void> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const id = this.allocId();
    const msg = await this.request(id, handlePacket(FXP.CLOSE, id, handle), signal);
    if (msg.type !== FXP.STATUS || msg.code !== FX.OK) {
      throw unexpectedOrStatusError("close", msg);
    }
  }

  /** Read up to `length` bytes from `handle` at `offset` (`FXP_READ`). Returns `null` at EOF. */
  async read(
    handle: Uint8Array,
    offset: number,
    length: number,
    opts?: SftpOpOptions,
  ): Promise<Uint8Array<ArrayBuffer> | null> {
    this.assertOpen();
    if (!Number.isInteger(length) || length < 0 || length > 0xff_ff_ff_ff) {
      throw new SshError("ssh: invalid read length");
    }
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const id = this.allocId();
    const msg = await this.request(id, readPacket(id, handle, offset, length), signal);
    if (msg.type === FXP.DATA && msg.data) {
      return copyBytes(msg.data);
    }
    if (msg.type === FXP.STATUS && msg.code === FX.EOF) {
      return null;
    }
    throw unexpectedOrStatusError("read", msg);
  }

  /** Write `data` to `handle` at `offset` (`FXP_WRITE`). */
  async write(
    handle: Uint8Array,
    data: Uint8Array,
    offset: number,
    opts?: SftpOpOptions,
  ): Promise<void> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    if (data.length <= SFTP_CHUNK) {
      await this.writeChunk(handle, data, offset, signal);
      return;
    }
    // One FXP_WRITE must fit the peer's SFTP packet limit, so larger buffers go out in pieces.
    let at = 0;
    while (at < data.length) {
      const batch: Array<Promise<void>> = [];
      while (batch.length < SFTP_PIPELINE && at < data.length) {
        const n = Math.min(SFTP_CHUNK, data.length - at);
        batch.push(this.writeChunk(handle, data.subarray(at, at + n), offset + at, signal));
        at += n;
      }
      const failed = (await Promise.allSettled(batch)).find((r) => r.status === "rejected");
      if (failed) {
        throw failed.reason;
      }
    }
  }

  private async writeChunk(
    handle: Uint8Array,
    data: Uint8Array,
    offset: number,
    signal?: AbortSignal,
  ): Promise<void> {
    const id = this.allocId();
    let waiterObj!: Waiter;
    const waiter = new Promise<Fxp>((resolve, reject) => {
      waiterObj = { resolve, reject };
    });
    // The channel can die mid-send, rejecting the waiter before anything awaits it.
    void waiter.catch(() => undefined);
    try {
      await this.sendWrite(id, handle, offset, data, signal, () => {
        this.addWaiter(id, waiterObj);
      });
    } catch (error) {
      this.waiters.delete(id);
      throw error;
    }
    const msg = await this.withActiveAwait(
      raceAbort(waiter, signal, () => {
        this.waiters.delete(id);
      }),
    );
    if (msg.type !== FXP.STATUS || msg.code !== FX.OK) {
      throw unexpectedOrStatusError("write", msg);
    }
  }

  /** Open a directory handle (`FXP_OPENDIR`). Close with {@link closeHandle}. */
  async opendir(path: string, opts?: SftpOpOptions): Promise<Uint8Array<ArrayBuffer>> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const id = this.allocId();
    const msg = await this.request(id, pathPacket(FXP.OPENDIR, id, path), signal);
    if (msg.type === FXP.STATUS) {
      throw statusError("opendir", msg.code, msg.message);
    }
    if (msg.type !== FXP.HANDLE || !msg.handle) {
      throw new SshError("ssh: sftp opendir failed");
    }
    return msg.handle;
  }

  /** Read one batch of entries from an open directory handle (`FXP_READDIR`). Returns `null` at EOF. */
  async readdir(handle: Uint8Array, opts?: SftpOpOptions): Promise<Array<SftpEntry> | null> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const id = this.allocId();
    const msg = await this.request(id, handlePacket(FXP.READDIR, id, handle), signal);
    if (msg.type === FXP.STATUS) {
      if (msg.code === FX.EOF) {
        return null;
      }
      throw statusError("readdir", msg.code, msg.message);
    }
    if (msg.type !== FXP.NAME || !msg.entries) {
      throw new SshError("ssh: sftp readdir failed");
    }
    return msg.entries;
  }

  /** Every entry of the directory `path`, `.` and `..` included, in the server's order. */
  async list(path: string, opts?: SftpListOptions): Promise<Array<SftpEntry>> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const handle = await this.opendir(path, { signal });
    const entries: Array<SftpEntry> = [];
    const maxEntries = opts?.maxEntries;
    try {
      while (true) {
        const batch = await this.readdir(handle, { signal });
        if (batch === null) {
          break;
        }
        if (maxEntries !== undefined && entries.length + batch.length > maxEntries) {
          throw new SshError(`ssh: sftp list exceeded ${maxEntries} entries`);
        }
        for (const entry of batch) {
          entries.push(entry);
        }
      }
    } catch (error) {
      if (!signal?.aborted) {
        await this.closeHandle(handle).catch(() => undefined);
      }
      throw error;
    }
    await this.closeHandle(handle, { signal });
    return entries;
  }

  /** Retrieve attributes for `path`, following symlinks (`FXP_STAT`). */
  async stat(path: string, opts?: SftpOpOptions): Promise<SftpFileStats> {
    return this.statOp(FXP.STAT, "stat", path, opts);
  }

  /** Retrieve attributes for `path` without following symlinks (`FXP_LSTAT`). */
  async lstat(path: string, opts?: SftpOpOptions): Promise<SftpFileStats> {
    return this.statOp(FXP.LSTAT, "lstat", path, opts);
  }

  /** Retrieve attributes for an open handle (`FXP_FSTAT`). */
  async fstat(handle: Uint8Array, opts?: SftpOpOptions): Promise<SftpFileStats> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const id = this.allocId();
    const msg = await this.request(id, handlePacket(FXP.FSTAT, id, handle), signal);
    if (msg.type === FXP.ATTRS && msg.attrs) {
      return new SftpFileStats(msg.attrs);
    }
    throw unexpectedOrStatusError("fstat", msg);
  }

  /** Return `true` if `path` exists (`FXP_STAT` succeeds), `false` on `FX.NO_SUCH_FILE`. */
  async exists(path: string, opts?: SftpOpOptions): Promise<boolean> {
    try {
      await this.stat(path, opts);
      return true;
    } catch (error) {
      if (error instanceof SshError && error.code === FX.NO_SUCH_FILE) {
        return false;
      }
      throw error;
    }
  }

  /** Set file attributes on `path` (`FXP_SETSTAT`). */
  async setstat(path: string, attrs: SftpInputAttrs, opts?: SftpOpOptions): Promise<void> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const full = await this.completeAttrs(attrs, () => this.stat(path, { signal }));
    const id = this.allocId();
    await this.expectOk("setstat", id, pathAttrsPacket(FXP.SETSTAT, id, path, full), signal);
  }

  /** Set file attributes on an open handle (`FXP_FSETSTAT`). */
  async fsetstat(handle: Uint8Array, attrs: SftpInputAttrs, opts?: SftpOpOptions): Promise<void> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const full = await this.completeAttrs(attrs, () => this.fstat(handle, { signal }));
    const id = this.allocId();
    await this.expectOk("fsetstat", id, handleAttrsPacket(FXP.FSETSTAT, id, handle, full), signal);
  }

  /** Change permissions on `path` via `FXP_SETSTAT`. */
  async chmod(path: string, mode: number | string, opts?: SftpOpOptions): Promise<void> {
    await this.setstat(path, { mode }, opts);
  }

  /** Change permissions on an open handle via `FXP_FSETSTAT`. */
  async fchmod(handle: Uint8Array, mode: number | string, opts?: SftpOpOptions): Promise<void> {
    await this.fsetstat(handle, { mode }, opts);
  }

  /** Change owner/group on `path` via `FXP_SETSTAT`. */
  async chown(path: string, uid: number, gid: number, opts?: SftpOpOptions): Promise<void> {
    await this.setstat(path, { uid, gid }, opts);
  }

  /** Change owner/group on an open handle via `FXP_FSETSTAT`. */
  async fchown(handle: Uint8Array, uid: number, gid: number, opts?: SftpOpOptions): Promise<void> {
    await this.fsetstat(handle, { uid, gid }, opts);
  }

  /** Set access and modification times on `path` via `FXP_SETSTAT`. */
  async utimes(
    path: string,
    atime: number | Date,
    mtime: number | Date,
    opts?: SftpOpOptions,
  ): Promise<void> {
    await this.setstat(path, { atime, mtime }, opts);
  }

  /** Set access and modification times on an open handle via `FXP_FSETSTAT`. */
  async futimes(
    handle: Uint8Array,
    atime: number | Date,
    mtime: number | Date,
    opts?: SftpOpOptions,
  ): Promise<void> {
    await this.fsetstat(handle, { atime, mtime }, opts);
  }

  /** Remove a file or symlink (`FXP_REMOVE`). */
  async unlink(path: string, opts?: SftpOpOptions): Promise<void> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const id = this.allocId();
    await this.expectOk("unlink", id, pathPacket(FXP.REMOVE, id, path), signal);
  }

  /** Rename or move `oldPath` to `newPath` (`FXP_RENAME`). */
  async rename(oldPath: string, newPath: string, opts?: SftpOpOptions): Promise<void> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const id = this.allocId();
    await this.expectOk("rename", id, twoPathPacket(FXP.RENAME, id, oldPath, newPath), signal);
  }

  /** Create a directory (`FXP_MKDIR`). */
  async mkdir(path: string, opts?: SftpOpenOptions): Promise<void> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const id = this.allocId();
    await this.expectOk(
      "mkdir",
      id,
      pathAttrsPacket(FXP.MKDIR, id, path, opts?.attrs ?? {}),
      signal,
    );
  }

  /** Remove an empty directory (`FXP_RMDIR`). */
  async rmdir(path: string, opts?: SftpOpOptions): Promise<void> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const id = this.allocId();
    await this.expectOk("rmdir", id, pathPacket(FXP.RMDIR, id, path), signal);
  }

  /** Resolve `path` to an absolute canonical path (`FXP_REALPATH`). */
  async realpath(path: string, opts?: SftpOpOptions): Promise<string> {
    return this.namePathOp(FXP.REALPATH, "realpath", path, opts);
  }

  /** Read the target of a symbolic link (`FXP_READLINK`). */
  async readlink(path: string, opts?: SftpOpOptions): Promise<string> {
    return this.namePathOp(FXP.READLINK, "readlink", path, opts);
  }

  /**
   * Create a symbolic link at `linkPath` pointing to `targetPath` (`FXP_SYMLINK`).
   * Automatically swaps wire argument order when connected to OpenSSH.
   */
  async symlink(targetPath: string, linkPath: string, opts?: SftpOpOptions): Promise<void> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const id = this.allocId();
    const first = this.wire.isOpenSSH ? targetPath : linkPath;
    const second = this.wire.isOpenSSH ? linkPath : targetPath;
    await this.expectOk("symlink", id, twoPathPacket(FXP.SYMLINK, id, first, second), signal);
  }

  /** OpenSSH extension: atomic POSIX `rename(2)` (`posix-rename@openssh.com`). */
  async posixRename(oldPath: string, newPath: string, opts?: SftpOpOptions): Promise<void> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const id = this.allocId();
    const pkt = extendedPacket(id, "posix-rename@openssh.com", (w) => w.str(oldPath).str(newPath));
    await this.expectOk("posix-rename", id, pkt, signal);
  }

  /** OpenSSH extension: POSIX `statvfs(2)` on `path` (`statvfs@openssh.com`). */
  async statvfs(path: string, opts?: SftpOpOptions): Promise<SftpStatVfs> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const id = this.allocId();
    const pkt = extendedPacket(id, "statvfs@openssh.com", (w) => w.str(path));
    return this.recvStatVfs("statvfs", id, pkt, signal);
  }

  /** OpenSSH extension: POSIX `fstatvfs(2)` on an open handle (`fstatvfs@openssh.com`). */
  async fstatvfs(handle: Uint8Array, opts?: SftpOpOptions): Promise<SftpStatVfs> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const id = this.allocId();
    const pkt = extendedPacket(id, "fstatvfs@openssh.com", (w) => w.str(handle));
    return this.recvStatVfs("fstatvfs", id, pkt, signal);
  }

  /** OpenSSH extension: POSIX `link(2)` hard link (`hardlink@openssh.com`). */
  async hardlink(oldPath: string, newPath: string, opts?: SftpOpOptions): Promise<void> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const id = this.allocId();
    const pkt = extendedPacket(id, "hardlink@openssh.com", (w) => w.str(oldPath).str(newPath));
    await this.expectOk("hardlink", id, pkt, signal);
  }

  /** OpenSSH extension: POSIX `fsync(2)` on an open handle (`fsync@openssh.com`). */
  async fsync(handle: Uint8Array, opts?: SftpOpOptions): Promise<void> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const id = this.allocId();
    const pkt = extendedPacket(id, "fsync@openssh.com", (w) => w.str(handle));
    await this.expectOk("fsync", id, pkt, signal);
  }

  /** OpenSSH extension: set attributes on a symlink itself (`lsetstat@openssh.com`). */
  async lsetstat(path: string, attrs: SftpInputAttrs, opts?: SftpOpOptions): Promise<void> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const normalized = await this.completeAttrs(attrs, () => this.lstat(path, { signal }));
    const id = this.allocId();
    const pkt = extendedPacket(id, "lsetstat@openssh.com", (w) =>
      writeAttrs(w.str(path), normalized),
    );
    await this.expectOk("lsetstat", id, pkt, signal);
  }

  /** OpenSSH extension: `realpath` with tilde expansion (`expand-path@openssh.com`). */
  async expandPath(path: string, opts?: SftpOpOptions): Promise<string> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const id = this.allocId();
    const pkt = extendedPacket(id, "expand-path@openssh.com", (w) => w.str(path));
    const msg = await this.request(id, pkt, signal);
    if (msg.type === FXP.NAME && msg.entries && msg.entries.length > 0) {
      return msg.entries[0].filename;
    }
    throw unexpectedOrStatusError("expand-path", msg);
  }

  /**
   * Standard SFTP extension (`copy-data`): server-side copy between two open handles.
   * When `len` is `0`, the server copies from `srcOffset` until EOF.
   */
  async copyData(
    srcHandle: Uint8Array,
    srcOffset: number,
    len: number,
    dstHandle: Uint8Array,
    dstOffset: number,
    opts?: SftpOpOptions,
  ): Promise<void> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const id = this.allocId();
    const pkt = extendedPacket(id, "copy-data", (w) =>
      w.str(srcHandle).u64(srcOffset).u64(len).str(dstHandle).u64(dstOffset),
    );
    await this.expectOk("copy-data", id, pkt, signal);
  }

  /** OpenSSH extension: query server packet/read/write/handle limits (`limits@openssh.com`). */
  async limits(opts?: SftpOpOptions): Promise<SftpLimits> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const id = this.allocId();
    const pkt = extendedPacket(id, "limits@openssh.com", (w) => w);
    const msg = await this.request(id, pkt, signal);
    if (msg.type === FXP.EXTENDED_REPLY && msg.extData) {
      const r = new Reader(msg.extData);
      return {
        maxPacketLength: r.u64BigInt(),
        maxReadLength: r.u64BigInt(),
        maxWriteLength: r.u64BigInt(),
        maxOpenHandles: r.u64BigInt(),
      };
    }
    throw unexpectedOrStatusError("limits", msg);
  }

  async close(opts?: { timeoutMs?: number }): Promise<void> {
    if (this.shut) {
      return;
    }
    this.shut = true;
    const closedErr = new SshError("ssh: sftp closed");
    this.failWaiters(closedErr);
    const timeoutMs = opts?.timeoutMs ?? DEFAULT_CLOSE_TIMEOUT_MS;
    const signal = combineSignal(undefined, timeoutMs);
    try {
      try {
        await this.wire.send(channelEof(this.wire.remoteId), signal);
        await this.wire.send(channelClose(this.wire.remoteId), signal);
      } catch {
        return;
      }
      if (this.pumpPromise) {
        await raceAbort(this.pumpPromise, signal).catch(() => undefined);
      }
      while (!this.pumpActive) {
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

  /**
   * SFTP v3 sets `atime`/`mtime` and `uid`/`gid` only as pairs. When a caller gives one half,
   * read the current attributes so the other half is sent unchanged instead of being lost.
   */
  private async completeAttrs(
    attrs: SftpInputAttrs,
    current: () => Promise<SftpAttrs>,
  ): Promise<SftpAttrs> {
    const out = normalizeAttrs(attrs);
    const loneTime = (out.atime === undefined) !== (out.mtime === undefined);
    const loneOwner = (out.uid === undefined) !== (out.gid === undefined);
    if (loneTime || loneOwner) {
      const now = await current();
      if (loneTime) {
        out.atime ??= now.atime;
        out.mtime ??= now.mtime;
      }
      if (loneOwner) {
        out.uid ??= now.uid;
        out.gid ??= now.gid;
      }
    }
    return out;
  }

  private async statOp(
    type: number,
    label: string,
    path: string,
    opts?: SftpOpOptions,
  ): Promise<SftpFileStats> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const id = this.allocId();
    const msg = await this.request(id, pathPacket(type, id, path), signal);
    if (msg.type === FXP.ATTRS && msg.attrs) {
      return new SftpFileStats(msg.attrs);
    }
    throw unexpectedOrStatusError(label, msg);
  }

  private async namePathOp(
    type: number,
    label: string,
    path: string,
    opts?: SftpOpOptions,
  ): Promise<string> {
    this.assertOpen();
    const signal = combineSignal(opts?.signal, opts?.timeoutMs);
    const id = this.allocId();
    const msg = await this.request(id, pathPacket(type, id, path), signal);
    if (msg.type === FXP.NAME && msg.entries && msg.entries.length > 0) {
      return msg.entries[0].filename;
    }
    throw unexpectedOrStatusError(label, msg);
  }

  private async expectOk(
    label: string,
    id: number,
    packet: Uint8Array,
    signal?: AbortSignal,
  ): Promise<void> {
    const msg = await this.request(id, packet, signal);
    if (msg.type !== FXP.STATUS || msg.code !== FX.OK) {
      throw unexpectedOrStatusError(label, msg);
    }
  }

  private async recvStatVfs(
    label: string,
    id: number,
    packet: Uint8Array,
    signal?: AbortSignal,
  ): Promise<SftpStatVfs> {
    const msg = await this.request(id, packet, signal);
    if (msg.type === FXP.EXTENDED_REPLY && msg.extData) {
      const r = new Reader(msg.extData);
      return {
        bsize: r.u64BigInt(),
        frsize: r.u64BigInt(),
        blocks: r.u64BigInt(),
        bfree: r.u64BigInt(),
        bavail: r.u64BigInt(),
        files: r.u64BigInt(),
        ffree: r.u64BigInt(),
        favail: r.u64BigInt(),
        fsid: r.u64BigInt(),
        flag: r.u64BigInt(),
        namemax: r.u64BigInt(),
      };
    }
    throw unexpectedOrStatusError(label, msg);
  }

  private allocId(): number {
    const id = this.nextId >>> 0;
    this.nextId = (id + 1) >>> 0 || 1;
    return id;
  }

  /**
   * Register a reply waiter and make sure something reads its reply: a `withActiveAwait`
   * that began while no waiters existed did not start the pump.
   */
  private addWaiter(id: number, waiter: Waiter): void {
    this.waiters.set(id, waiter);
    // Waiters register just before their packet goes out; pump once it has been handed off.
    queueMicrotask(() => this.ensurePump());
  }

  private async withActiveAwait<T>(promise: Promise<T>): Promise<T> {
    this.activeAwaits += 1;
    this.ensurePump();
    try {
      return await promise;
    } finally {
      this.activeAwaits -= 1;
    }
  }

  private async request(id: number, packet: Uint8Array, signal?: AbortSignal): Promise<Fxp> {
    this.assertOpen();
    let waiterObj!: Waiter;
    const pending = new Promise<Fxp>((resolve, reject) => {
      waiterObj = { resolve, reject };
    });
    // The channel can die mid-send, rejecting the waiter before anything awaits it.
    void pending.catch(() => undefined);
    try {
      await this.sendFxp(packet, signal, () => {
        this.addWaiter(id, waiterObj);
      });
    } catch (error) {
      this.waiters.delete(id);
      throw error;
    }
    return this.withActiveAwait(
      raceAbort(pending, signal, () => {
        this.waiters.delete(id);
      }),
    );
  }

  private waitForWindow(signal?: AbortSignal): Promise<void> {
    let entry!: WindowWaiter;
    const pending = new Promise<void>((resolve, reject) => {
      entry = { resolve, reject };
      this.windowWaiters.push(entry);
    });
    this.ensurePump();
    return raceAbort(pending, signal, () => {
      const idx = this.windowWaiters.indexOf(entry);
      if (idx >= 0) {
        this.windowWaiters.splice(idx, 1);
      }
    });
  }

  private wakeWindowWaiters(): void {
    if (this.windowWaiters.length === 0) {
      return;
    }
    const pending = this.windowWaiters.splice(0);
    for (const waiter of pending) {
      waiter.resolve();
    }
  }

  private failWaiters(error: Error): void {
    const pending = [...this.waiters.values()];
    this.waiters.clear();
    for (const waiter of pending) {
      waiter.reject(error);
    }
    const winPending = this.windowWaiters.splice(0);
    for (const waiter of winPending) {
      waiter.reject(error);
    }
  }

  private needsPump(): boolean {
    return (
      !this.shut &&
      !this.broken &&
      ((this.activeAwaits > 0 && this.waiters.size > 0) || this.windowWaiters.length > 0)
    );
  }

  private ensurePump(): void {
    if (this.pumpActive || !this.needsPump()) {
      return;
    }
    this.pumpActive = true;
    const p = this.runPump();
    this.pumpPromise = p;
    void p.finally(() => {
      if (this.pumpPromise === p) {
        this.pumpPromise = null;
      }
    });
  }

  private async runPump(): Promise<void> {
    try {
      while (this.needsPump()) {
        while (this.readyHead < this.ready.length) {
          const msg = this.ready[this.readyHead++];
          if (this.readyHead >= this.ready.length) {
            this.ready.length = 0;
            this.readyHead = 0;
          }
          const waiter = this.waiters.get(msg.id);
          if (waiter) {
            this.waiters.delete(msg.id);
            waiter.resolve(msg);
          }
        }
        if (!this.needsPump()) {
          break;
        }
        await this.recvChannel();
      }
    } catch (error) {
      const err = error instanceof Error ? error : new SshError(String(error));
      this.failWaiters(err);
    } finally {
      this.pumpActive = false;
      if (this.needsPump()) {
        this.ensurePump();
      }
    }
  }

  /** Zero-copy single-packet fast path for FXP_WRITE when `wire.sendParts` is available. */
  private sendWrite(
    id: number,
    handle: Uint8Array,
    offset: number,
    data: Uint8Array,
    signal?: AbortSignal,
    onBeforeSend?: () => void,
  ): Promise<void> {
    return this.sendQueue(async () => {
      this.assertOpen();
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
        onBeforeSend?.();
        await this.wire.sendParts([combinedHdr, data], combinedHdr.length + data.length, signal);
        return;
      }
      await this.sendFxpUnlocked(writePacket(id, handle, offset, data), signal, onBeforeSend);
    });
  }

  private sendFxp(
    packet: Uint8Array,
    signal?: AbortSignal,
    onBeforeSend?: () => void,
  ): Promise<void> {
    return this.sendQueue(() => this.sendFxpUnlocked(packet, signal, onBeforeSend));
  }

  private async sendFxpUnlocked(
    packet: Uint8Array,
    signal?: AbortSignal,
    onBeforeSend?: () => void,
  ): Promise<void> {
    let off = 0;
    let notified = false;
    try {
      while (off < packet.length) {
        this.assertOpen();
        while (this.wire.remoteWindow < 1) {
          await this.waitForWindow(signal);
          this.assertOpen();
        }
        if (!notified) {
          notified = true;
          onBeforeSend?.();
        }
        const n = Math.min(packet.length - off, this.wire.remoteWindow, this.wire.remotePacket);
        const piece = packet.subarray(off, off + n);
        this.wire.remoteWindow -= piece.length;
        if (this.wire.sendParts) {
          await this.wire.sendParts(
            [channelDataHeader(this.wire.remoteId, n), piece],
            9 + n,
            signal,
          );
        } else {
          await this.wire.send(channelData(this.wire.remoteId, piece), signal);
        }
        off += n;
      }
    } catch (error) {
      // Part of the frame is on the wire and the rest never will be: whatever is sent next
      // would be read as its remainder. Fail everything rather than corrupt the stream.
      if (off > 0 && !this.shut && !this.broken) {
        this.broken = true;
        this.failWaiters(
          new SshError("ssh: sftp session broken by an interrupted request; close it"),
        );
      }
      throw error;
    }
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
      this.wakeWindowWaiters();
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

function resolveOpenFlags(flags: number | SftpOpenMode): number {
  if (typeof flags === "number") {
    return flags;
  }
  const bits = stringToFlags(flags);
  if (bits === null) {
    throw new SshError(`ssh: invalid sftp open mode: ${flags}`);
  }
  return bits;
}

function parseMode(mode: number | string): number {
  if (typeof mode === "number") {
    if (!Number.isInteger(mode) || mode < 0 || mode > 0xff_ff_ff_ff) {
      throw new SshError(`ssh: invalid file mode: ${mode}`);
    }
    return mode;
  }
  if (!/^[0-7]+$/.test(mode)) {
    throw new SshError(`ssh: invalid file mode: ${mode}`);
  }
  return Number.parseInt(mode, 8);
}

function toEpochSeconds(value: number | Date): number {
  return typeof value === "number" ? Math.floor(value) : Math.floor(value.getTime() / 1000);
}

/** Normalize user-supplied {@link SftpInputAttrs} into wire {@link SftpAttrs}. */
export function normalizeAttrs(attrs: SftpInputAttrs): SftpAttrs {
  const out: SftpAttrs = {};
  if (attrs.size !== undefined) {
    out.size = attrs.size;
  }
  if (attrs.uid !== undefined) {
    out.uid = attrs.uid;
  }
  if (attrs.gid !== undefined) {
    out.gid = attrs.gid;
  }
  if (attrs.permissions !== undefined) {
    out.permissions = attrs.permissions;
  } else if (attrs.mode !== undefined) {
    out.permissions = parseMode(attrs.mode);
  }
  if (attrs.atime !== undefined) {
    out.atime = toEpochSeconds(attrs.atime);
  }
  if (attrs.mtime !== undefined) {
    out.mtime = toEpochSeconds(attrs.mtime);
  }
  return out;
}

function pathPacket(type: number, id: number, path: string): Uint8Array<ArrayBuffer> {
  const w = new Writer(16 + path.length * 3).u32(0).u8(type).u32(id).str(path);
  w.u32At(0, w.length - 4);
  return w.bytes();
}

function twoPathPacket(
  type: number,
  id: number,
  first: string,
  second: string,
): Uint8Array<ArrayBuffer> {
  const w = new Writer(20 + (first.length + second.length) * 3)
    .u32(0)
    .u8(type)
    .u32(id)
    .str(first)
    .str(second);
  w.u32At(0, w.length - 4);
  return w.bytes();
}

function handlePacket(type: number, id: number, handle: Uint8Array): Uint8Array<ArrayBuffer> {
  const w = new Writer(13 + handle.length).u32(0).u8(type).u32(id).str(handle);
  w.u32At(0, w.length - 4);
  return w.bytes();
}

function pathAttrsPacket(
  type: number,
  id: number,
  path: string,
  attrs: SftpInputAttrs,
): Uint8Array<ArrayBuffer> {
  const w = new Writer(48 + path.length * 3).u32(0).u8(type).u32(id).str(path);
  writeAttrs(w, normalizeAttrs(attrs));
  w.u32At(0, w.length - 4);
  return w.bytes();
}

function handleAttrsPacket(
  type: number,
  id: number,
  handle: Uint8Array,
  attrs: SftpInputAttrs,
): Uint8Array<ArrayBuffer> {
  const w = new Writer(48 + handle.length).u32(0).u8(type).u32(id).str(handle);
  writeAttrs(w, normalizeAttrs(attrs));
  w.u32At(0, w.length - 4);
  return w.bytes();
}

function extendedPacket(
  id: number,
  name: string,
  encodeBody: (w: Writer) => Writer,
): Uint8Array<ArrayBuffer> {
  const w = new Writer(64 + name.length).u32(0).u8(FXP.EXTENDED).u32(id).str(name);
  encodeBody(w);
  w.u32At(0, w.length - 4);
  return w.bytes();
}

/** SFTP v3 ATTRS. Extended pairs are read and dropped. */
export function readAttrs(r: Reader): SftpAttrs {
  const flags = r.u32();
  const attrs: SftpAttrs = {};
  if (flags & FILEXFER_ATTR.SIZE) {
    attrs.size = r.u64();
  }
  if (flags & FILEXFER_ATTR.UIDGID) {
    attrs.uid = r.u32();
    attrs.gid = r.u32();
  }
  if (flags & FILEXFER_ATTR.PERMISSIONS) {
    attrs.permissions = r.u32();
  }
  if (flags & FILEXFER_ATTR.ACMODTIME) {
    attrs.atime = r.u32();
    attrs.mtime = r.u32();
  }
  if (flags & FILEXFER_ATTR.EXTENDED) {
    const count = r.u32();
    if (count > r.remaining() / 8) {
      throw new SshError("ssh: bad sftp extended attr count");
    }
    for (let i = 0; i < count; i++) {
      r.strView();
      r.strView();
    }
  }
  return attrs;
}

/**
 * SFTP v3 ATTRS for `attrs`, writing only the fields that are set. v3 carries `atime`/`mtime`
 * and `uid`/`gid` as pairs: a lone time stands in for the other, and a lone id is an error
 * (there is no honest value for the missing one) rather than being dropped.
 */
export function writeAttrs(w: Writer, attrs: SftpAttrs): Writer {
  const { size, permissions } = attrs;
  const { uid, gid } = attrs;
  if ((uid === undefined) !== (gid === undefined)) {
    throw new SshError("ssh: sftp attrs need both uid and gid");
  }
  const owner = uid !== undefined && gid !== undefined;
  const atime = attrs.atime ?? attrs.mtime;
  const mtime = attrs.mtime ?? attrs.atime;
  const times = atime !== undefined && mtime !== undefined;
  const flags =
    (size === undefined ? 0 : FILEXFER_ATTR.SIZE) +
    (owner ? FILEXFER_ATTR.UIDGID : 0) +
    (permissions === undefined ? 0 : FILEXFER_ATTR.PERMISSIONS) +
    (times ? FILEXFER_ATTR.ACMODTIME : 0);
  w.u32(flags);
  if (size !== undefined) {
    w.u64(size);
  }
  if (owner) {
    w.u32(uid).u32(gid);
  }
  if (permissions !== undefined) {
    w.u32(permissions);
  }
  if (times) {
    w.u32(atime).u32(mtime);
  }
  return w;
}

function openPacket(
  id: number,
  path: string,
  flags: number,
  attrs?: SftpInputAttrs,
): Uint8Array<ArrayBuffer> {
  const w = new Writer(32 + path.length * 3).u32(0).u8(FXP.OPEN).u32(id).str(path).u32(flags);
  writeAttrs(w, attrs ? normalizeAttrs(attrs) : {});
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
    const version = r.u32();
    const extensions = new Map<string, string>();
    while (r.remaining() >= 8) {
      extensions.set(r.text(), r.text());
    }
    return { type, id: 0, version, extensions };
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
  if (type === FXP.ATTRS) {
    return { type, id, attrs: readAttrs(r) };
  }
  if (type === FXP.OPEN) {
    const path = r.text();
    const flags = r.u32();
    const attrs = r.remaining() >= 4 ? readAttrs(r) : {};
    return { type, id, path, flags, attrs };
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
  if (type === FXP.CLOSE || type === FXP.READDIR || type === FXP.FSTAT) {
    return { type, id, handle: r.str() };
  }
  if (type === FXP.FSETSTAT) {
    return { type, id, handle: r.str(), attrs: readAttrs(r) };
  }
  if (
    type === FXP.OPENDIR ||
    type === FXP.STAT ||
    type === FXP.LSTAT ||
    type === FXP.REMOVE ||
    type === FXP.RMDIR ||
    type === FXP.REALPATH ||
    type === FXP.READLINK
  ) {
    return { type, id, path: r.text() };
  }
  if (type === FXP.SETSTAT || type === FXP.MKDIR) {
    return { type, id, path: r.text(), attrs: r.remaining() >= 4 ? readAttrs(r) : {} };
  }
  if (type === FXP.RENAME || type === FXP.SYMLINK) {
    return { type, id, path: r.text(), targetPath: r.text() };
  }
  if (type === FXP.NAME) {
    const count = r.u32();
    // Each entry is at least 12 bytes (two empty strings and ATTRS flags).
    if (count > r.remaining() / 12) {
      throw new SshError("ssh: bad sftp name count");
    }
    const entries: Array<SftpEntry> = [];
    for (let i = 0; i < count; i++) {
      entries.push({ filename: r.text(), longname: r.text(), attrs: readAttrs(r) });
    }
    return { type, id, entries };
  }
  if (type === FXP.EXTENDED) {
    const extName = r.text();
    const extData = r.takeView(r.remaining());
    return { type, id, extName, extData };
  }
  if (type === FXP.EXTENDED_REPLY) {
    const extData = r.takeView(r.remaining());
    return { type, id, extData };
  }
  return { type, id };
}

function unexpectedOrStatusError(op: string, msg: Fxp): SshError {
  if (msg.type === FXP.STATUS) {
    return statusError(op, msg.code, msg.message);
  }
  return new SshError(`ssh: sftp ${op} failed (unexpected packet ${msg.type})`);
}

function statusError(op: string, code: number | undefined, message?: string): SshError {
  const detail = message ? `${statusName(code)}: ${message}` : statusName(code);
  return new SshError(`ssh: sftp ${op} failed (${detail})`, code);
}

function statusName(code: number | undefined): string {
  switch (code) {
    case FX.OK:
      return "ok";
    case FX.EOF:
      return "eof";
    case FX.NO_SUCH_FILE:
      return "no such file";
    case FX.PERMISSION_DENIED:
      return "permission denied";
    case FX.FAILURE:
      return "failure";
    case FX.BAD_MESSAGE:
      return "bad message";
    case FX.NO_CONNECTION:
      return "no connection";
    case FX.CONNECTION_LOST:
      return "connection lost";
    case FX.OP_UNSUPPORTED:
      return "unsupported";
    default:
      return String(code ?? "none");
  }
}
