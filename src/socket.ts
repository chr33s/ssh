import type { connect } from "cloudflare:sockets";
import { combineSignal, raceAbort } from "./bytes.ts";
import { SshError } from "./errors.ts";

/** What an SSH transport needs. `cloudflare:sockets` already looks like this. */
export type SshSocket = {
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
  closed: Promise<void>;
  close(): Promise<void> | void;
};

export type OpenTcpOptions = {
  signal?: AbortSignal;
  timeoutMs?: number;
};

type CfConnect = typeof connect;

/**
 * `cloudflare:sockets` `connect`, or null outside workerd. Loaded on first dial with a
 * dynamic import, so no export condition or bundler setting is needed: bundlers leave
 * `cloudflare:*` external and Node only fails when a dial is attempted.
 */
let cfConnect: CfConnect | null | undefined;
async function loadConnect(): Promise<CfConnect | null> {
  if (cfConnect !== undefined) {
    return cfConnect;
  }
  try {
    const mod = await import("cloudflare:sockets");
    cfConnect = typeof mod.connect === "function" ? mod.connect : null;
  } catch {
    cfConnect = null;
  }
  return cfConnect;
}

/**
 * Dial from a Cloudflare Worker using `cloudflare:sockets`.
 * Sockets cannot be created in global scope, cannot dial private IPs,
 * localhost, or Cloudflare ranges, and cannot listen.
 */
export async function openTcp(
  hostname: string,
  port = 22,
  opts?: OpenTcpOptions,
): Promise<SshSocket> {
  if (!hostname) {
    throw new SshError("ssh: hostname required");
  }
  const connect = await loadConnect();
  if (typeof connect !== "function") {
    throw new SshError("ssh: cloudflare:sockets connect is unavailable");
  }
  const signal = combineSignal(opts?.signal, opts?.timeoutMs);
  if (signal?.aborted) {
    throw new SshError(
      signal.reason instanceof DOMException && signal.reason.name === "TimeoutError"
        ? "ssh: timed out"
        : "ssh: aborted",
    );
  }
  const socket = connect({ hostname, port }, { secureTransport: "off", allowHalfOpen: true });
  // Prevent unhandled promise rejections in workerd when a TCP socket resets or fails.
  void socket.closed.catch(() => undefined);
  try {
    await raceAbort(socket.opened, signal, () => {
      void socket.close().catch(() => undefined);
    });
  } catch (error) {
    await socket.close().catch(() => undefined);
    throw error;
  }
  return {
    readable: socket.readable,
    writable: socket.writable,
    closed: socket.closed,
    close: () => socket.close(),
  };
}
