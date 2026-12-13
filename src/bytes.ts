import { SshError } from "./errors.ts";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/** A Uint8Array backed by a fresh ArrayBuffer, which WebCrypto will accept. */
export function copyBytes(data: Uint8Array): Uint8Array<ArrayBuffer> {
  const buffer = new ArrayBuffer(data.byteLength);
  const out = new Uint8Array(buffer);
  out.set(data);
  return out;
}

function isArrayBuffer(buf: ArrayBufferLike): buf is ArrayBuffer {
  return buf.constructor === ArrayBuffer;
}

/** Zero-copy view when already backed by an ArrayBuffer; copies SharedArrayBuffer views. */
export function asBufferSource(data: Uint8Array): Uint8Array<ArrayBuffer> {
  if (isArrayBuffer(data.buffer)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  return copyBytes(data);
}

/** Best-effort wipe of sensitive key buffers after importing into CryptoKey. */
export function zeroBytes(...arrays: ReadonlyArray<Uint8Array>): void {
  for (const arr of arrays) {
    arr.fill(0);
  }
}

export function concat(parts: ReadonlyArray<Uint8Array>): Uint8Array<ArrayBuffer> {
  let n = 0;
  for (const p of parts) {
    n += p.length;
  }
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function utf8(value: string): Uint8Array<ArrayBuffer> {
  return textEncoder.encode(value);
}

export function utf8Decode(value: Uint8Array): string {
  return textDecoder.decode(value);
}

export function readU32(buf: Uint8Array, offset = 0): number {
  return (
    ((buf[offset] << 24) | (buf[offset + 1] << 16) | (buf[offset + 2] << 8) | buf[offset + 3]) >>> 0
  );
}

export function writeU32(buf: Uint8Array, offset: number, value: number): void {
  const v = value >>> 0;
  buf[offset] = (v >>> 24) & 0xff;
  buf[offset + 1] = (v >>> 16) & 0xff;
  buf[offset + 2] = (v >>> 8) & 0xff;
  buf[offset + 3] = v & 0xff;
}

export function encodeU32(value: number): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(4);
  writeU32(out, 0, value);
  return out;
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

/** Length-prefixed compare that does not stop at the first mismatch. */
export function constantTimeEqualText(a: string, b: string): boolean {
  const ab = utf8(a);
  const bb = utf8(b);
  const n = Math.max(ab.length, bb.length);
  let diff = ab.length ^ bb.length;
  for (let i = 0; i < n; i++) {
    diff |= (ab[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

export function toHex(bytes: Uint8Array): string {
  let out = "";
  for (const b of bytes) {
    out += b.toString(16).padStart(2, "0");
  }
  return out;
}

/** Combine optional AbortSignal and timeoutMs into a single AbortSignal. */
export function combineSignal(signal?: AbortSignal, timeoutMs?: number): AbortSignal | undefined {
  const hasTimeout = timeoutMs !== undefined && Number.isFinite(timeoutMs);
  if (hasTimeout && timeoutMs <= 0) {
    return AbortSignal.abort(new SshError("ssh: timed out"));
  }
  const timeoutSignal = hasTimeout ? AbortSignal.timeout(timeoutMs) : undefined;
  if (signal && timeoutSignal) {
    return AbortSignal.any([signal, timeoutSignal]);
  }
  return signal ?? timeoutSignal;
}

export function abortError(signal: AbortSignal, label = "ssh: aborted"): SshError {
  const reason: unknown = signal.reason;
  if (reason instanceof SshError) {
    return reason;
  }
  if (reason instanceof DOMException && reason.name === "TimeoutError") {
    return new SshError("ssh: timed out");
  }
  if (reason instanceof Error && reason.message) {
    return new SshError(`${label}: ${reason.message}`);
  }
  return new SshError(label);
}

export function raceAbort<T>(
  promise: Promise<T>,
  signal?: AbortSignal,
  onAbort?: () => void,
): Promise<T> {
  if (!signal) {
    return promise;
  }
  if (signal.aborted) {
    onAbort?.();
    void promise.catch(() => undefined);
    return Promise.reject(abortError(signal));
  }
  return new Promise<T>((resolve, reject) => {
    const handleAbort = () => {
      onAbort?.();
      reject(abortError(signal));
    };
    signal.addEventListener("abort", handleAbort, { once: true });
    promise.then(
      (value) => {
        signal.removeEventListener("abort", handleAbort);
        resolve(value);
      },
      (error: unknown) => {
        signal.removeEventListener("abort", handleAbort);
        reject(error);
      },
    );
  });
}

/** Single-lane async mutex. Failures reject only the failing task's promise. */
export function createSerialQueue(): <T>(task: () => Promise<T>) => Promise<T> {
  let tail: Promise<void> = Promise.resolve();
  return <T>(task: () => Promise<T>): Promise<T> => {
    const run = tail.then(task, task);
    tail = run.then(
      () => undefined,
      () => undefined,
    );
    return run;
  };
}

const DEFAULT_SHRINK_THRESHOLD = 64 * 1024;

/**
 * Sliding-head byte buffer with amortized O(1) compaction and shrink-on-drain
 * so burst reads do not stay pinned for the lifetime of a Durable Object.
 */
export class ByteBuf {
  private buf: Uint8Array<ArrayBuffer> = new Uint8Array(0);
  private head = 0;
  private tail = 0;
  private readonly shrinkThreshold: number;

  constructor(shrinkThreshold = DEFAULT_SHRINK_THRESHOLD) {
    this.shrinkThreshold = shrinkThreshold;
  }

  get length(): number {
    return this.tail - this.head;
  }

  get capacity(): number {
    return this.buf.length;
  }

  push(chunk: Uint8Array): void {
    if (chunk.length === 0) {
      return;
    }
    const len = this.length;
    if (this.buf.length - this.tail < chunk.length) {
      // Only compact when at least half the buffer is reclaimable at the front (amortized O(1)).
      if (this.head >= this.buf.length >>> 1 && this.buf.length - len >= chunk.length) {
        if (len > 0) {
          this.buf.copyWithin(0, this.head, this.tail);
        }
        this.head = 0;
        this.tail = len;
      } else {
        const nextCap = Math.max(len + chunk.length, this.buf.length * 2, 4096);
        const next = new Uint8Array(nextCap);
        if (len > 0) {
          next.set(this.buf.subarray(this.head, this.tail), 0);
        }
        this.buf = next;
        this.head = 0;
        this.tail = len;
      }
    }
    this.buf.set(chunk, this.tail);
    this.tail += chunk.length;
  }

  peek(): Uint8Array<ArrayBuffer> {
    return this.buf.subarray(this.head, this.tail);
  }

  consume(n: number): void {
    this.head += n;
    if (this.head >= this.tail) {
      this.head = 0;
      this.tail = 0;
      if (this.buf.length > this.shrinkThreshold) {
        this.buf = new Uint8Array(0);
      }
    }
  }

  clear(): void {
    this.buf = new Uint8Array(0);
    this.head = 0;
    this.tail = 0;
  }
}

/** Single-buffer growable encoder with zero per-field allocations. */
export class Writer {
  private buf: Uint8Array<ArrayBuffer>;
  private pos = 0;

  constructor(initialCapacity = 64) {
    this.buf = new Uint8Array(Math.max(16, initialCapacity));
  }

  private ensure(extra: number): void {
    const needed = this.pos + extra;
    if (needed <= this.buf.length) {
      return;
    }
    const next = new Uint8Array(Math.max(needed, this.buf.length * 2));
    next.set(this.buf.subarray(0, this.pos), 0);
    this.buf = next;
  }

  get length(): number {
    return this.pos;
  }

  u8(n: number): this {
    this.ensure(1);
    this.buf[this.pos++] = n & 0xff;
    return this;
  }

  u32(n: number): this {
    this.ensure(4);
    writeU32(this.buf, this.pos, n);
    this.pos += 4;
    return this;
  }

  u32At(offset: number, n: number): this {
    writeU32(this.buf, offset, n);
    return this;
  }

  /** Big-endian uint64. Offsets past Number.MAX_SAFE_INTEGER are rejected. */
  u64(n: number): this {
    if (!Number.isSafeInteger(n) || n < 0) {
      throw new SshError("ssh: offset out of range");
    }
    this.ensure(8);
    writeU32(this.buf, this.pos, Math.floor(n / 2 ** 32));
    writeU32(this.buf, this.pos + 4, n);
    this.pos += 8;
    return this;
  }

  /** Big-endian uint64 from a non-negative bigint (0 to 2^64 - 1). */
  u64BigInt(n: bigint): this {
    if (n < 0n || n > 0xff_ff_ff_ff_ff_ff_ff_ffn) {
      throw new SshError("ssh: u64 out of range");
    }
    this.ensure(8);
    writeU32(this.buf, this.pos, Number(n >> 32n));
    writeU32(this.buf, this.pos + 4, Number(n & 0xff_ff_ff_ffn));
    this.pos += 8;
    return this;
  }

  bool(value: boolean): this {
    return this.u8(value ? 1 : 0);
  }

  raw(bytes: Uint8Array): this {
    if (bytes.length === 0) {
      return this;
    }
    this.ensure(bytes.length);
    this.buf.set(bytes, this.pos);
    this.pos += bytes.length;
    return this;
  }

  str(data: Uint8Array | string): this {
    if (typeof data === "string") {
      // Reserve 4-byte length prefix and encode UTF-8 directly when it fits cleanly.
      const maxBytes = data.length * 3;
      this.ensure(4 + maxBytes);
      const lenPos = this.pos;
      this.pos += 4;
      const { written } = textEncoder.encodeInto(data, this.buf.subarray(this.pos));
      writeU32(this.buf, lenPos, written);
      this.pos += written;
      return this;
    }
    this.ensure(4 + data.length);
    writeU32(this.buf, this.pos, data.length);
    this.pos += 4;
    if (data.length > 0) {
      this.buf.set(data, this.pos);
      this.pos += data.length;
    }
    return this;
  }

  names(list: ReadonlyArray<string>): this {
    return this.str(list.join(","));
  }

  /**
   * SSH mpint from an unsigned big-endian integer.
   * A set high bit is prefixed with 0x00 so the value stays positive.
   * Zero is an empty string.
   */
  mpint(unsigned: Uint8Array): this {
    let start = 0;
    while (start < unsigned.length && unsigned[start] === 0) {
      start++;
    }
    if (start === unsigned.length) {
      return this.u32(0);
    }
    const bodyLen = unsigned.length - start;
    const needsPad = (unsigned[start] & 0x80) !== 0;
    this.ensure(4 + bodyLen + (needsPad ? 1 : 0));
    writeU32(this.buf, this.pos, bodyLen + (needsPad ? 1 : 0));
    this.pos += 4;
    if (needsPad) {
      this.buf[this.pos++] = 0;
    }
    this.buf.set(unsigned.subarray(start), this.pos);
    this.pos += bodyLen;
    return this;
  }

  bytes(): Uint8Array<ArrayBuffer> {
    if (this.pos === this.buf.length) {
      return this.buf;
    }
    if (this.buf.length - this.pos <= 64 || this.pos * 2 >= this.buf.length) {
      return this.buf.subarray(0, this.pos);
    }
    return this.buf.slice(0, this.pos);
  }
}

export class Reader {
  buf: Uint8Array;
  offset: number;

  constructor(buf: Uint8Array, offset = 0) {
    this.buf = buf;
    this.offset = offset;
  }

  remaining(): number {
    return this.buf.length - this.offset;
  }

  skip(n: number): void {
    if (n < 0 || n > this.remaining()) {
      throw new SshError("ssh: truncated packet");
    }
    this.offset += n;
  }

  u8(): number {
    if (this.offset >= this.buf.length) {
      throw new SshError("ssh: truncated packet");
    }
    return this.buf[this.offset++];
  }

  u32(): number {
    if (this.remaining() < 4) {
      throw new SshError("ssh: truncated packet");
    }
    const n = readU32(this.buf, this.offset);
    this.offset += 4;
    return n;
  }

  u64(): number {
    const hi = this.u32();
    const lo = this.u32();
    const value = hi * 2 ** 32 + lo;
    if (!Number.isSafeInteger(value)) {
      throw new SshError("ssh: offset out of range");
    }
    return value;
  }

  u64BigInt(): bigint {
    const hi = BigInt(this.u32());
    const lo = BigInt(this.u32());
    return (hi << 32n) | lo;
  }

  bool(): boolean {
    return this.u8() !== 0;
  }

  /** Copies `n` bytes into a detached Uint8Array (byteOffset === 0). Use for small/retained fields. */
  take(n: number): Uint8Array<ArrayBuffer> {
    if (n < 0 || n > this.remaining()) {
      throw new SshError("ssh: truncated packet");
    }
    const out = copyBytes(this.buf.subarray(this.offset, this.offset + n));
    this.offset += n;
    return out;
  }

  /** Zero-copy view over `n` bytes. Use for temporary slices or large single-packet payloads. */
  takeView(n: number): Uint8Array {
    if (n < 0 || n > this.remaining()) {
      throw new SshError("ssh: truncated packet");
    }
    const out = this.buf.subarray(this.offset, this.offset + n);
    this.offset += n;
    return out;
  }

  str(): Uint8Array<ArrayBuffer> {
    return this.take(this.u32());
  }

  strView(): Uint8Array {
    return this.takeView(this.u32());
  }

  text(): string {
    return utf8Decode(this.strView());
  }

  names(): Array<string> {
    const value = this.text();
    return value.length === 0 ? [] : value.split(",");
  }
}
