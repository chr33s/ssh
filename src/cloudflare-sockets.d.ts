// The slice of `cloudflare:sockets` that `openTcp` uses.
declare module "cloudflare:sockets" {
  export type CfSocket = {
    readable: ReadableStream<Uint8Array>;
    writable: WritableStream<Uint8Array>;
    opened: Promise<{ remoteAddress?: string; localAddress?: string }>;
    closed: Promise<void>;
    close(): Promise<void>;
  };
  export function connect(
    address: { hostname: string; port: number },
    options?: { secureTransport?: "off" | "on" | "starttls"; allowHalfOpen?: boolean },
  ): CfSocket;
}
