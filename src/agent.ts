import { ByteBuf, equalBytes, Reader, readU32, Writer, writeU32 } from "./bytes.ts";
import { SshError } from "./errors.ts";
import { identityAlgorithms, signWithIdentity } from "./keys.ts";
import type { Identity } from "./keys.ts";
import type { SshSocket } from "./socket.ts";

/** OpenSSH ssh-agent protocol message numbers (draft-miller-ssh-agent). */
export const AGENT = {
  FAILURE: 5,
  SUCCESS: 6,
  REQUEST_IDENTITIES: 11,
  IDENTITIES_ANSWER: 12,
  SIGN_REQUEST: 13,
  SIGN_RESPONSE: 14,
} as const;

/** RSA signature flags in `SSH_AGENTC_SIGN_REQUEST` (RFC 8332). */
export const AGENT_SIGN_FLAGS = {
  RSA_SHA2_256: 0x02,
  RSA_SHA2_512: 0x04,
} as const;

const MAX_AGENT_MSG = 256 * 1024;

export type AgentIdentity = {
  blob: Uint8Array;
  comment?: string;
};

/**
 * Programmatic SSH agent interface for Cloudflare Workers (no local Unix socket needed).
 * Can be backed by in-memory {@link Identity} objects ({@link MemoryAgent}), a remote KMS,
 * or a Durable Object.
 */
export type SshAgent = {
  getIdentities(): Promise<ReadonlyArray<AgentIdentity>> | ReadonlyArray<AgentIdentity>;
  sign(
    publicBlob: Uint8Array,
    data: Uint8Array,
    flags?: number,
  ): Promise<Uint8Array<ArrayBuffer>> | Uint8Array<ArrayBuffer>;
};

/** In-memory {@link SshAgent} backed by one or more {@link Identity} instances. */
export class MemoryAgent implements SshAgent {
  private readonly entries: ReadonlyArray<{ identity: Identity; comment: string }>;

  constructor(identities: ReadonlyArray<Identity | { identity: Identity; comment?: string }>) {
    this.entries = identities.map((item) =>
      "identity" in item
        ? { identity: item.identity, comment: item.comment ?? "" }
        : { identity: item, comment: "" },
    );
  }

  getIdentities(): Array<AgentIdentity> {
    return this.entries.map(({ identity, comment }) => ({
      blob: identity.publicBlob,
      comment,
    }));
  }

  async sign(
    publicBlob: Uint8Array,
    data: Uint8Array,
    flags = 0,
  ): Promise<Uint8Array<ArrayBuffer>> {
    const match = this.entries.find((e) => equalBytes(e.identity.publicBlob, publicBlob));
    if (!match) {
      throw new SshError("ssh: agent key not found");
    }
    const algos = identityAlgorithms(match.identity);
    let algo = algos[0];
    if (match.identity.type === "ssh-rsa") {
      // Honour exactly what was asked (draft-miller-ssh-agent §4.5.1). Flags 0 means SHA-1
      // `ssh-rsa`, which is refused; an algorithm this key cannot produce is refused too, so
      // the requester gets AGENT_FAILURE rather than a signature it will reject.
      const wanted =
        (flags & AGENT_SIGN_FLAGS.RSA_SHA2_512) !== 0
          ? "rsa-sha2-512"
          : (flags & AGENT_SIGN_FLAGS.RSA_SHA2_256) !== 0
            ? "rsa-sha2-256"
            : null;
      if (!wanted || !algos.includes(wanted)) {
        throw new SshError(`ssh: agent cannot sign ${wanted ?? "ssh-rsa (SHA-1)"} with this key`);
      }
      algo = wanted;
    }
    return signWithIdentity(match.identity, algo, data);
  }
}

/**
 * Serve the OpenSSH `ssh-agent` wire protocol over an `auth-agent@openssh.com` forwarded
 * channel (or any `SshSocket`). Used automatically by `Client` when `agentForward` is enabled.
 */
export async function serveAgentChannel(agent: SshAgent, channel: SshSocket): Promise<void> {
  const reader = channel.readable.getReader();
  const writer = channel.writable.getWriter();
  const buf = new ByteBuf(MAX_AGENT_MSG + 4);
  const sendFrame = async (body: Uint8Array): Promise<void> => {
    const out = new Uint8Array(4 + body.length);
    writeU32(out, 0, body.length);
    out.set(body, 4);
    await writer.write(out);
  };
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (value.byteLength === 0) {
        continue;
      }
      buf.push(value);
      while (buf.length >= 4) {
        const view = buf.peek();
        const len = readU32(view, 0);
        if (len < 1 || len > MAX_AGENT_MSG) {
          throw new SshError("ssh: agent message too large");
        }
        if (view.length < 4 + len) {
          break;
        }
        const msg = view.subarray(4, 4 + len).slice();
        buf.consume(4 + len);
        const reply = await handleAgentMessage(agent, msg);
        await sendFrame(reply);
      }
    }
  } catch {
    /* channel closed or malformed agent request */
  } finally {
    buf.clear();
    try {
      reader.releaseLock();
    } catch {
      /* ignore */
    }
    try {
      await writer.close();
    } catch {
      /* ignore */
    }
    try {
      writer.releaseLock();
    } catch {
      /* ignore */
    }
    await Promise.resolve(channel.close()).catch(() => undefined);
  }
}

async function handleAgentMessage(
  agent: SshAgent,
  payload: Uint8Array,
): Promise<Uint8Array<ArrayBuffer>> {
  try {
    const r = new Reader(payload);
    const type = r.u8();
    if (type === AGENT.REQUEST_IDENTITIES) {
      const keys = await agent.getIdentities();
      const w = new Writer(64).u8(AGENT.IDENTITIES_ANSWER).u32(keys.length);
      for (const key of keys) {
        w.str(key.blob).str(key.comment ?? "");
      }
      return w.bytes();
    }
    if (type === AGENT.SIGN_REQUEST) {
      const blob = r.strView();
      const data = r.strView();
      const flags = r.remaining() >= 4 ? r.u32() : 0;
      const sig = await agent.sign(blob, data, flags);
      return new Writer(16 + sig.length).u8(AGENT.SIGN_RESPONSE).str(sig).bytes();
    }
  } catch {
    /* fall through to AGENT.FAILURE */
  }
  return Uint8Array.of(AGENT.FAILURE);
}
