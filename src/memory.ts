import { SshError } from "./errors.ts";
import type { SshSocket } from "./socket.ts";

function pipe(
  highWaterMark: number,
): WritableStream<Uint8Array> & { readable: ReadableStream<Uint8Array>; destroy(): void } {
  let controller!: ReadableStreamDefaultController<Uint8Array>;
  let closed = false;
  let drainWaiter: (() => void) | null = null;
  const wakeDrain = () => {
    const fn = drainWaiter;
    drainWaiter = null;
    fn?.();
  };
  const readable = new ReadableStream<Uint8Array>(
    {
      start(c) {
        controller = c;
      },
      pull() {
        wakeDrain();
      },
      cancel() {
        closed = true;
        wakeDrain();
      },
    },
    new CountQueuingStrategy({ highWaterMark }),
  );
  const writable = new WritableStream<Uint8Array>(
    {
      async write(chunk) {
        if (closed) {
          throw new SshError("ssh: connection closed");
        }
        while (!closed && controller.desiredSize !== null && controller.desiredSize <= 0) {
          await new Promise<void>((resolve) => {
            drainWaiter = resolve;
          });
        }
        if (closed) {
          throw new SshError("ssh: connection closed");
        }
        try {
          controller.enqueue(chunk.slice());
        } catch {
          closed = true;
          throw new SshError("ssh: connection closed");
        }
      },
      close() {
        closed = true;
        wakeDrain();
        try {
          controller.close();
        } catch {
          /* already closed */
        }
      },
      abort() {
        closed = true;
        wakeDrain();
        try {
          controller.error(new SshError("ssh: aborted"));
        } catch {
          /* already errored */
        }
      },
    },
    new CountQueuingStrategy({ highWaterMark: 1 }),
  );
  const destroy = () => {
    if (closed) {
      return;
    }
    closed = true;
    wakeDrain();
    try {
      controller.close();
    } catch {
      /* already closed */
    }
  };
  return Object.assign(writable, { readable, destroy });
}

export type SocketPair = { client: SshSocket; server: SshSocket };

export type SocketPairOptions = {
  /** Max queued chunks per direction before `writable.write()` applies backpressure. Default 64. */
  highWaterMark?: number;
};

/** In-process duplex pair with real write backpressure. */
export function createSocketPair(opts?: SocketPairOptions): SocketPair {
  const hwm = opts?.highWaterMark ?? 64;
  const c2s = pipe(hwm);
  const s2c = pipe(hwm);
  let resolveClientClosed!: () => void;
  let resolveServerClosed!: () => void;
  const clientClosed = new Promise<void>((resolve) => {
    resolveClientClosed = resolve;
  });
  const serverClosed = new Promise<void>((resolve) => {
    resolveServerClosed = resolve;
  });
  return {
    client: {
      readable: s2c.readable,
      writable: c2s,
      closed: clientClosed,
      close: async () => {
        c2s.destroy();
        s2c.destroy();
        await c2s.close().catch(() => undefined);
        await s2c.readable.cancel().catch(() => undefined);
        resolveClientClosed();
      },
    },
    server: {
      readable: c2s.readable,
      writable: s2c,
      closed: serverClosed,
      close: async () => {
        s2c.destroy();
        c2s.destroy();
        await s2c.close().catch(() => undefined);
        await c2s.readable.cancel().catch(() => undefined);
        resolveServerClosed();
      },
    },
  };
}
