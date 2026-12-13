// The slice of `cloudflare:workers` and the inbound-TCP runtime types the fixtures use.
declare module "cloudflare:workers" {
  export abstract class DurableObject<Env = unknown> {
    protected readonly ctx: DurableObjectState;
    protected readonly env: Env;
    constructor(ctx: DurableObjectState, env: Env);
  }
}

type DurableObjectState = {
  waitUntil(promise: Promise<unknown>): void;
};

/** A Workers `Socket` (inbound from a `connect` trigger, or returned by `stub.connect()`). */
type WorkersSocket = {
  readonly readable: ReadableStream<Uint8Array>;
  readonly writable: WritableStream<Uint8Array>;
  readonly closed: Promise<void>;
  close(): Promise<void>;
};

type DurableObjectStub = {
  connect(address: string): WorkersSocket;
};

type DurableObjectNamespace = {
  getByName(name: string): DurableObjectStub;
};
