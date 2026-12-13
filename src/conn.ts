import { ByteBuf, createSerialQueue, raceAbort, readU32, utf8, utf8Decode } from "./bytes.ts";
import type { PacketCipher } from "./cipher.ts";
import { SshError } from "./errors.ts";
import { decodeClearPacket, encodeClearParts, MAX_PACKET } from "./frame.ts";
import type { SshSocket } from "./socket.ts";
import type { TraceFn } from "./trace.ts";

const MAX_IDENT_LINE = 512;
const MAX_IDENT_LINES = 1024;
const DEFAULT_CLOSE_TIMEOUT_MS = 1000;

/** Internal signal that {@link Conn.wake} interrupted an idle {@link Conn.recvOrWake}. */
const WOKEN = Symbol("woken");

class WokenError extends Error {}

export type CloseOptions = {
  /** Skip waiting for queued writes to flush and abort the writable stream immediately. */
  force?: boolean;
  /** Max milliseconds to wait for graceful writer flush before aborting. Default 1000 ms. */
  timeoutMs?: number;
};

/**
 * One SSH transport. Identification strings are outside the packet layer;
 * everything after that is a framed packet, cleartext until NEWKEYS.
 */
export class Conn {
  private readonly socket: SshSocket;
  private readonly buf = new ByteBuf();
  private readonly inbound: Array<Uint8Array> = [];
  private readonly reader: ReadableStreamDefaultReader<Uint8Array>;
  private readonly writer: WritableStreamDefaultWriter<Uint8Array>;
  private readonly role: "client" | "server";
  private readonly trace?: TraceFn;
  private readonly queue = createSerialQueue();
  private outCipher: PacketCipher | null = null;
  private inCipher: PacketCipher | null = null;
  private failed: Error | null = null;
  private lockDepth = 0;
  private ended = false;
  /** Socket read that outlives an interrupted recv, so no bytes are ever dropped. */
  private pendingRead: Promise<ReadableStreamReadResult<Uint8Array>> | null = null;
  private wakeSignal: Promise<typeof WOKEN> | null = null;
  private wakeResolve: (() => void) | null = null;
  private wakePending = false;
  /** `Date.now()` of the last bytes received from the peer (any packet, during kex too). */
  lastActivity = Date.now();
  outSeq = 0;
  inSeq = 0;

  constructor(socket: SshSocket, role: "client" | "server", trace?: TraceFn) {
    this.socket = socket;
    this.role = role;
    this.trace = trace;
    // Prevent unhandled promise rejections when workerd rejects socket.closed on reset.
    void socket.closed.catch(() => undefined);
    this.reader = socket.readable.getReader();
    this.writer = socket.writable.getWriter();
  }

  get closed(): boolean {
    return this.ended;
  }

  get isSendBusy(): boolean {
    return this.lockDepth > 0;
  }

  get bufferCapacity(): number {
    return this.buf.capacity;
  }

  /** Mark the transport permanently failed so desynced frames can never be sent. */
  poison(error: unknown): Error {
    const err = error instanceof Error ? error : new SshError(String(error));
    if (!this.failed) {
      this.failed = err;
    }
    return this.failed;
  }

  private assertHealthy(): void {
    if (this.failed) {
      throw this.failed;
    }
    if (this.ended) {
      throw new SshError("ssh: connection closed");
    }
  }

  private async readChunk(signal?: AbortSignal): Promise<Uint8Array> {
    this.assertHealthy();
    if (!this.pendingRead) {
      this.pendingRead = this.reader.read();
      void this.pendingRead.catch(() => undefined);
    }
    const read = this.pendingRead;
    const result = await raceAbort(
      this.wakeSignal ? Promise.race([read, this.wakeSignal]) : read,
      signal,
      () => {
        void this.close({ force: true });
      },
    );
    if (result === WOKEN) {
      // Leave `pendingRead` in flight; the next recv picks it up. Partial frames stay in `buf`.
      throw new WokenError("woken");
    }
    this.pendingRead = null;
    const { done, value } = result;
    if (done || !value) {
      throw new SshError("ssh: connection closed");
    }
    this.lastActivity = Date.now();
    return value;
  }

  /**
   * Like {@link recv}, but resolves null if {@link wake} is called before a full packet
   * arrives. Lets a receive loop that owns the socket react to local events (a requested
   * rekey) without the peer sending anything. No bytes are lost: an in-flight read and any
   * partial frame are kept for the next call.
   */
  async recvOrWake(signal?: AbortSignal): Promise<Uint8Array | null> {
    if (this.wakePending) {
      this.wakePending = false;
      return null;
    }
    this.wakeSignal = new Promise((resolve) => {
      this.wakeResolve = () => resolve(WOKEN);
    });
    try {
      return await this.recv(signal);
    } catch (error) {
      if (error instanceof WokenError) {
        return null;
      }
      throw error;
    } finally {
      this.wakeSignal = null;
      this.wakeResolve = null;
    }
  }

  /** Interrupt the current (or next) {@link recvOrWake}. */
  wake(): void {
    if (this.wakeResolve) {
      this.wakeResolve();
    } else {
      this.wakePending = true;
    }
  }

  private async pull(signal?: AbortSignal): Promise<void> {
    this.buf.push(await this.readChunk(signal));
  }

  private async ensure(n: number, signal?: AbortSignal): Promise<void> {
    while (this.buf.length < n) {
      await this.pull(signal);
    }
  }

  async writeIdent(ident: string, signal?: AbortSignal): Promise<void> {
    this.assertHealthy();
    try {
      await raceAbort(this.writer.write(utf8(`${ident}\r\n`)), signal, () => {
        void this.close({ force: true });
      });
    } catch (error) {
      throw this.poison(error);
    }
  }

  /** Read the peer identification, collecting optional pre-banner greeting lines. */
  async readIdent(signal?: AbortSignal, onGreeting?: (greeting: string) => void): Promise<string> {
    let lines = 0;
    const greetingLines: Array<string> = [];
    while (true) {
      if (this.buf.length === 0) {
        await this.pull(signal);
      }
      const all = this.buf.peek();
      const nl = all.indexOf(0x0a);
      if (nl < 0) {
        if (all.length > MAX_IDENT_LINE) {
          throw new SshError("ssh: identification too long");
        }
        await this.pull(signal);
        continue;
      }
      if (nl > MAX_IDENT_LINE) {
        throw new SshError("ssh: identification too long");
      }
      const line = utf8Decode(all.subarray(0, nl)).replace(/\r$/, "");
      this.buf.consume(nl + 1);
      if (line.startsWith("SSH-2.0-") || line.startsWith("SSH-1.99-")) {
        if (onGreeting && greetingLines.length > 0) {
          onGreeting(greetingLines.join("\n"));
        }
        return line;
      }
      if (line.startsWith("SSH-")) {
        throw new SshError(`ssh: unsupported version ${line}`);
      }
      if (onGreeting) {
        greetingLines.push(line);
      }
      lines += 1;
      if (lines > MAX_IDENT_LINES) {
        throw new SshError("ssh: too many pre-banner lines");
      }
    }
  }

  install(ciphers: { out: PacketCipher; inn: PacketCipher }): void {
    this.outCipher = ciphers.out;
    this.inCipher = ciphers.inn;
  }

  /** Park an already-decrypted payload at the front of the next recv. */
  requeue(payload: Uint8Array): void {
    this.inbound.unshift(payload);
  }

  /** Park multiple already-decrypted payloads at the front, preserving their relative order. */
  requeueAll(payloads: ReadonlyArray<Uint8Array>): void {
    if (payloads.length === 0) {
      return;
    }
    this.inbound.unshift(...payloads);
  }

  /** OpenSSH strict kex: the packet after NEWKEYS is sequence 0. */
  resetSeq(): void {
    this.outSeq = 0;
    this.inSeq = 0;
  }

  /** Run an exclusive outbound task (rekey or packet write) without double-queuing. */
  withSendLock<T>(task: () => Promise<T>): Promise<T> {
    this.lockDepth += 1;
    return this.queue(async () => {
      try {
        return await task();
      } finally {
        this.lockDepth -= 1;
      }
    });
  }

  send(payload: Uint8Array, signal?: AbortSignal): Promise<void> {
    return this.withSendLock(() => this.sendUnlocked(payload, signal));
  }

  sendParts(
    parts: ReadonlyArray<Uint8Array>,
    payloadLen: number,
    signal?: AbortSignal,
  ): Promise<void> {
    return this.withSendLock(() => this.sendPartsUnlocked(parts, payloadLen, signal));
  }

  /** Caller must already hold `withSendLock`. */
  sendUnlocked(payload: Uint8Array, signal?: AbortSignal): Promise<void> {
    return this.sendPartsUnlocked([payload], payload.length, signal);
  }

  /** Caller must already hold `withSendLock`. Avoids intermediate payload concatenation. */
  async sendPartsUnlocked(
    parts: ReadonlyArray<Uint8Array>,
    payloadLen: number,
    signal?: AbortSignal,
  ): Promise<void> {
    this.assertHealthy();
    const seq = this.outSeq;
    const encrypted = this.outCipher !== null;
    try {
      const wire = this.outCipher
        ? await this.outCipher.sealParts(parts, payloadLen, seq)
        : encodeClearParts(parts, payloadLen, 8);
      this.outSeq = (this.outSeq + 1) >>> 0;
      if (this.trace) {
        let msg = 0;
        for (const part of parts) {
          if (part.length > 0) {
            msg = part[0];
            break;
          }
        }
        this.trace({
          type: "packet",
          role: this.role,
          dir: "out",
          msg,
          encrypted,
          seq,
          bytes: wire.length,
        });
      }
      await raceAbort(this.writer.write(wire), signal, () => {
        void this.close({ force: true });
      });
    } catch (error) {
      throw this.poison(error);
    }
  }

  async recv(signal?: AbortSignal): Promise<Uint8Array> {
    this.assertHealthy();
    const parked = this.inbound.shift();
    if (parked) {
      return parked;
    }
    if (!this.inCipher) {
      return this.recvClear(signal);
    }
    return this.recvSealed(signal);
  }

  private async recvClear(signal?: AbortSignal): Promise<Uint8Array> {
    if (this.buf.length === 0) {
      const chunk = await this.readChunk(signal);
      if (chunk.length >= 4) {
        const packetLen = readU32(chunk);
        if (packetLen < 5 || packetLen > MAX_PACKET) {
          throw this.poison(new SshError("ssh: bad packet length"));
        }
        const total = 4 + packetLen;
        if (chunk.length >= total) {
          const decoded = decodeClearPacket(chunk, 8);
          if (!decoded) {
            throw this.poison(new SshError("ssh: bad clear packet"));
          }
          if (chunk.length > decoded.total) {
            this.buf.push(chunk.subarray(decoded.total));
          }
          this.noteIn(decoded.payload, false, decoded.total);
          return decoded.payload;
        }
      }
      this.buf.push(chunk);
    }
    await this.ensure(4, signal);
    const packetLen = readU32(this.buf.peek());
    if (packetLen < 5 || packetLen > MAX_PACKET) {
      throw this.poison(new SshError("ssh: bad packet length"));
    }
    await this.ensure(4 + packetLen, signal);
    const decoded = decodeClearPacket(this.buf.peek(), 8);
    if (!decoded) {
      throw this.poison(new SshError("ssh: bad clear packet"));
    }
    this.buf.consume(decoded.total);
    this.noteIn(decoded.payload, false, decoded.total);
    return decoded.payload;
  }

  private async recvSealed(signal?: AbortSignal): Promise<Uint8Array> {
    const cipher = this.inCipher;
    if (!cipher) {
      throw this.poison(new SshError("ssh: cipher not installed"));
    }
    const frameTotal = async (wire: Uint8Array): Promise<number> => {
      try {
        return await cipher.frameTotal(wire);
      } catch (error) {
        throw this.poison(error);
      }
    };
    const open = async (wire: Uint8Array) => {
      let opened: { payload: Uint8Array<ArrayBuffer>; total: number } | null;
      try {
        opened = await cipher.open(wire, this.inSeq);
      } catch (error) {
        throw this.poison(error);
      }
      if (!opened) {
        throw this.poison(new SshError("ssh: bad sealed packet"));
      }
      return opened;
    };
    // Zero-copy fast path: open directly from socket chunk when ByteBuf is empty.
    let knownTotal: number | undefined;
    if (this.buf.length === 0) {
      const chunk = await this.readChunk(signal);
      if (chunk.length >= cipher.headLen) {
        knownTotal = await frameTotal(chunk);
        if (chunk.length >= knownTotal) {
          const opened = await open(chunk);
          if (chunk.length > opened.total) {
            this.buf.push(chunk.subarray(opened.total));
          }
          this.noteIn(opened.payload, true, opened.total);
          return opened.payload;
        }
      }
      this.buf.push(chunk);
    }
    if (knownTotal === undefined) {
      await this.ensure(cipher.headLen, signal);
      knownTotal = await frameTotal(this.buf.peek());
    }
    await this.ensure(knownTotal, signal);
    const opened = await open(this.buf.peek());
    this.buf.consume(opened.total);
    this.noteIn(opened.payload, true, opened.total);
    return opened.payload;
  }

  private noteIn(payload: Uint8Array, encrypted: boolean, bytes: number): void {
    const seq = this.inSeq;
    this.inSeq = (this.inSeq + 1) >>> 0;
    this.trace?.({
      type: "packet",
      role: this.role,
      dir: "in",
      msg: payload[0] ?? 0,
      encrypted,
      seq,
      bytes,
    });
  }

  /**
   * Tear the transport down now, even if another task holds the send lock (a kex waiting on
   * the peer). A farewell packet (e.g. DISCONNECT) is attempted only when the lock is free,
   * and for at most `farewellTimeoutMs`; it is never allowed to delay the close.
   */
  async abort(reason: unknown, farewell?: Uint8Array, farewellTimeoutMs = 250): Promise<void> {
    if (farewell && !this.failed && !this.ended && this.lockDepth === 0) {
      await waitWithTimeout(
        this.send(farewell).catch(() => undefined),
        farewellTimeoutMs,
      );
    }
    this.poison(reason);
    await this.close({ force: true });
  }

  async close(opts?: CloseOptions): Promise<void> {
    if (this.ended) {
      return;
    }
    this.ended = true;
    const force = opts?.force ?? this.failed !== null;
    const timeoutMs = opts?.timeoutMs ?? DEFAULT_CLOSE_TIMEOUT_MS;
    try {
      if (force) {
        const abortPromise = this.writer.abort(
          this.failed ?? new SshError("ssh: connection closed"),
        );
        void abortPromise.catch(() => undefined);
        await waitWithTimeout(abortPromise, Math.min(timeoutMs, 50));
      } else {
        const flushed = await waitWithTimeout(this.writer.close(), timeoutMs);
        if (!flushed) {
          const abortPromise = this.writer.abort(new SshError("ssh: close timed out"));
          void abortPromise.catch(() => undefined);
          await waitWithTimeout(abortPromise, Math.min(timeoutMs, 50));
        }
      }
    } catch {
      /* peer already gone */
    }
    try {
      this.writer.releaseLock();
    } catch {
      /* already released */
    }
    try {
      await waitWithTimeout(this.reader.cancel(), timeoutMs);
    } catch {
      /* already cancelled */
    }
    try {
      this.reader.releaseLock();
    } catch {
      /* already released */
    }
    try {
      await waitWithTimeout(Promise.resolve(this.socket.close()), timeoutMs);
    } catch {
      /* already closed */
    }
    this.buf.clear();
    this.inbound.length = 0;
  }
}

async function waitWithTimeout(promise: Promise<unknown>, timeoutMs: number): Promise<boolean> {
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    await promise.catch(() => undefined);
    return true;
  }
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const settled = await Promise.race([
      promise.then(
        () => true,
        () => true,
      ),
      new Promise<boolean>((resolve) => {
        timer = setTimeout(() => resolve(false), timeoutMs);
      }),
    ]);
    return settled;
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
  }
}
