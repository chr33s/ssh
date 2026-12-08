import { combineSignal, raceAbort, utf8Decode } from "./bytes.ts";
import { Client } from "./client.ts";
import type {
  ConnectOptions,
  ExecOptions,
  ExecResult,
  ShellOptions,
  ShellStream,
} from "./client.ts";
import { SshError } from "./errors.ts";
import { openTcp } from "./socket.ts";
import type { SshSocket } from "./socket.ts";

export type DialOptions = Omit<ConnectOptions, "trace"> & {
  hostname: string;
  port?: number;
};

export type ExecCommandOptions = DialOptions & {
  command: string;
  /** Reject if combined stdout + stderr exceeds this many bytes. */
  maxOutputBytes?: number;
};

export type ExecCommandResult = {
  stdout: string;
  stderr: string;
  code: number | null;
};

/**
 * One-shot exec inside a Worker fetch handler.
 * The TCP socket is created here and closed before the function returns,
 * which is the only lifetime `cloudflare:sockets` allows outside a Durable Object.
 * `hostKey` is required: this client will not trust a host it has not been shown.
 */
export async function execCommand(opts: ExecCommandOptions): Promise<ExecCommandResult> {
  const signal = combineSignal(opts.signal, opts.timeoutMs);
  const socket = await openTcp(opts.hostname, opts.port ?? 22, { signal });
  try {
    return await execOnSocket(socket, { ...opts, signal, timeoutMs: undefined });
  } finally {
    await Promise.resolve(socket.close()).catch(() => undefined);
  }
}

/**
 * Incremental UTF-8 decode from `execStream` to avoid holding raw chunks,
 * concatenated `Uint8Array`, and decoded strings simultaneously (cuts peak
 * memory on 128 MiB Workers isolates roughly in half).
 */
export async function execOnSocket(
  socket: SshSocket,
  opts: Omit<ExecCommandOptions, "hostname" | "port">,
): Promise<ExecCommandResult> {
  const signal = combineSignal(opts.signal, opts.timeoutMs);
  const client = await Client.connect(socket, { ...opts, signal, timeoutMs: undefined });
  try {
    const streamed = await client.execStream(opts.command, { signal });
    const budget = { used: 0, limit: opts.maxOutputBytes };
    const onAbort = () => {
      void streamed.close({ timeoutMs: 100 });
    };
    const [code, stdout, stderr] = await raceAbort(
      Promise.all([
        streamed.code,
        decodeStream(streamed.stdout, budget, onAbort),
        decodeStream(streamed.stderr, budget, onAbort),
      ]),
      signal,
      onAbort,
    );
    return { stdout, stderr, code };
  } finally {
    await client.close();
  }
}

async function decodeStream(
  stream: ReadableStream<Uint8Array>,
  budget: { used: number; limit?: number },
  onOverflow: () => void,
): Promise<string> {
  const decoder = new TextDecoder();
  const reader = stream.getReader();
  let text = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        text += decoder.decode();
        return text;
      }
      if (value.byteLength > 0) {
        budget.used += value.byteLength;
        if (budget.limit !== undefined && budget.used > budget.limit) {
          onOverflow();
          await reader.cancel().catch(() => undefined);
          throw new SshError(`ssh: command output exceeded limit (${budget.limit} bytes)`);
        }
        text += decoder.decode(value, { stream: true });
      }
    }
  } finally {
    reader.releaseLock();
  }
}

/**
 * Stream a remote file over an already-opened socket with no extra stream wrapper.
 * Closes the client and socket *before* closing the returned stream controller so
 * Workers `fetch()` finishes cleanup before reclaiming the request context, and
 * skips draining in-flight SFTP reads on `cancel()`.
 */
export async function sftpGetOnSocket(
  socket: SshSocket,
  opts: Omit<DialOptions, "hostname" | "port"> & { path: string },
): Promise<ReadableStream<Uint8Array>> {
  const signal = combineSignal(opts.signal, opts.timeoutMs);
  let client: Client | null = null;
  const shutdown = async () => {
    await client?.close().catch(() => undefined);
    await Promise.resolve(socket.close()).catch(() => undefined);
  };
  try {
    client = await Client.connect(socket, { ...opts, signal, timeoutMs: undefined });
    const sftp = await client.sftp({ signal });
    return await sftp.get(opts.path, {
      signal,
      drainOnCancel: false,
      onDone: shutdown,
    });
  } catch (error) {
    await shutdown();
    throw error;
  }
}

/**
 * Stream a remote file. The socket stays open until the stream ends or is cancelled.
 * Do not buffer the result: pipe it to the response or to object storage.
 */
export async function sftpGet(
  opts: DialOptions & { path: string },
): Promise<ReadableStream<Uint8Array>> {
  const signal = combineSignal(opts.signal, opts.timeoutMs);
  const socket = await openTcp(opts.hostname, opts.port ?? 22, { signal });
  return sftpGetOnSocket(socket, { ...opts, signal, timeoutMs: undefined });
}

/** Write a stream to `path`. Chunks are coalesced and pipelined; the body is not buffered. */
export async function sftpPut(
  opts: DialOptions & { path: string; body: ReadableStream<Uint8Array> },
): Promise<void> {
  const signal = combineSignal(opts.signal, opts.timeoutMs);
  const socket = await openTcp(opts.hostname, opts.port ?? 22, { signal });
  try {
    const client = await Client.connect(socket, { ...opts, signal, timeoutMs: undefined });
    try {
      const sftp = await client.sftp({ signal });
      await sftp.put(opts.path, opts.body, { signal });
      await sftp.close();
    } finally {
      await client.close();
    }
  } finally {
    await Promise.resolve(socket.close()).catch(() => undefined);
  }
}

/**
 * Interactive shells do not fit in `fetch`. Hold the socket on a Durable Object
 * while a WebSocket is attached. An open `cloudflare:sockets` socket keeps the
 * object alive only until eviction (about 15 minutes of wall clock) and does
 * not survive hibernation — the TCP handle is not serializable. Reconnect
 * starts a new SSH session. Inbound `tcpip-forward` cannot bind a port; expose
 * a Worker route that writes into the channel instead.
 */
export type ShellBridge = {
  socket: SshSocket | null;
  client: Client | null;
  attach(opts: DialOptions): Promise<void>;
  attachSocket(socket: SshSocket, opts: Omit<DialOptions, "hostname" | "port">): Promise<void>;
  run(command: string, opts?: ExecOptions): Promise<ExecResult>;
  shell(opts?: ShellOptions): Promise<ShellStream>;
  close(): Promise<void>;
};

export function createShellBridge(): ShellBridge {
  const bridge: ShellBridge = {
    socket: null,
    client: null,
    async attach(opts) {
      const signal = combineSignal(opts.signal, opts.timeoutMs);
      const socket = await openTcp(opts.hostname, opts.port ?? 22, { signal });
      try {
        await bridge.attachSocket(socket, { ...opts, signal, timeoutMs: undefined });
      } catch (error) {
        await Promise.resolve(socket.close()).catch(() => undefined);
        throw error;
      }
    },
    async attachSocket(socket, opts) {
      if (bridge.client || bridge.socket) {
        await bridge.close();
      }
      const client = await Client.connect(socket, opts);
      bridge.socket = socket;
      bridge.client = client;
      const clearIfCurrent = () => {
        if (bridge.socket === socket) {
          bridge.client = null;
          bridge.socket = null;
        }
      };
      void socket.closed.then(clearIfCurrent, clearIfCurrent);
      void client.closed.then(clearIfCurrent, clearIfCurrent);
    },
    async run(command, opts) {
      if (!bridge.client) {
        throw new SshError("ssh: session is not attached");
      }
      return bridge.client.exec(command, opts);
    },
    async shell(opts) {
      if (!bridge.client) {
        throw new SshError("ssh: session is not attached");
      }
      return bridge.client.shell(opts);
    },
    async close() {
      const client = bridge.client;
      const socket = bridge.socket;
      bridge.client = null;
      bridge.socket = null;
      await client?.close().catch(() => undefined);
      await Promise.resolve(socket?.close()).catch(() => undefined);
    },
  };
  return bridge;
}

export { utf8Decode };
