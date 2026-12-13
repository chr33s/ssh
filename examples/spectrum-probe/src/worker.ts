// Spectrum → Worker connect(socket) → Durable Object → SshServer, instrumented to measure how
// long idle SSH sessions survive in production. See ../README.md for the test plan.
import { DurableObject } from "cloudflare:workers";
// In the repo this resolves to the source; in your own project import from "@chr33s/ssh".
import { parsePrivateKey, SshServer } from "../../../src/index.ts";
import type { Identity, ServerChannel } from "../../../src/index.ts";

type Env = {
  PROBE: DurableObjectNamespace<Probe>;
  /** OpenSSH/PKCS#8 private key (secret). Stable so clients can pin it. */
  HOST_KEY: string;
  /** One `ssh-ed25519 AAAA… comment` line (secret). */
  AUTHORIZED_KEY: string;
  /** Bearer token for GET /sessions (secret). */
  PROBE_TOKEN: string;
  /** Server keepalive interval in ms; "0" disables it (phase A of the plan). */
  SERVER_KEEPALIVE_MS?: string;
};

type SessionRow = {
  id: string;
  started: number;
  ended: number | null;
  user: string | null;
  command: string | null;
  outcome: string;
  keepalive_ms: number;
};

const MAX_IDLE_SECONDS = 4 * 60 * 60;

function decodeAuthorizedKey(line: string): Uint8Array {
  const b64 = line.trim().split(/\s+/)[1] ?? "";
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

export class Probe extends DurableObject<Env> {
  private hostKey: Promise<Identity> | null = null;
  private readonly authorized: Uint8Array;
  private readonly keepaliveMs: number;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.authorized = decodeAuthorizedKey(env.AUTHORIZED_KEY);
    this.keepaliveMs = Number(env.SERVER_KEEPALIVE_MS ?? "30000");
    ctx.storage.sql.exec(`CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY, started INTEGER, ended INTEGER, user TEXT, command TEXT,
      outcome TEXT, keepalive_ms INTEGER)`);
    // Rows left open by a previous instance mean that instance died mid-session (deploy/eviction).
    ctx.storage.sql.exec(
      "UPDATE sessions SET outcome = 'instance restarted', ended = ? WHERE ended IS NULL",
      Date.now(),
    );
  }

  private update(id: string, fields: Partial<SessionRow>): void {
    for (const [key, value] of Object.entries(fields)) {
      this.ctx.storage.sql.exec(`UPDATE sessions SET ${key} = ? WHERE id = ?`, value, id);
    }
  }

  /** Inbound TCP from the Worker. Stays pending for the whole SSH session. */
  async connect(socket: Socket): Promise<void> {
    this.hostKey ??= parsePrivateKey(this.env.HOST_KEY);
    const hostKey = await this.hostKey;
    const id = crypto.randomUUID();
    const started = Date.now();
    this.ctx.storage.sql.exec(
      "INSERT INTO sessions (id, started, outcome, keepalive_ms) VALUES (?, ?, 'connected', ?)",
      id,
      started,
      this.keepaliveMs,
    );

    let completed = false;
    let idleSince: number | null = null;
    const server = new SshServer({
      hostKeys: [hostKey],
      keepaliveIntervalMs: this.keepaliveMs,
      onAuth: async (ctx) => {
        if (ctx.method === "publickey" && (await ctx.verify(this.authorized))) {
          if (ctx.hasSignature) {
            this.update(id, { user: ctx.username, outcome: "authenticated" });
          }
          return { ok: true };
        }
        return { ok: false, methodsLeft: ["publickey"] };
      },
      onSession: (session) => {
        session.onExec = async (command, ch) => {
          this.update(id, { command, outcome: "running" });
          idleSince = Date.now();
          await runCommand(command, ch);
          completed = true;
          this.update(id, { outcome: "completed" });
        };
      },
    });

    try {
      await server.handle(socket);
    } finally {
      const ended = Date.now();
      if (!completed) {
        const idleFor = idleSince === null ? 0 : Math.round((ended - idleSince) / 1000);
        this.update(id, { outcome: `dropped after ${idleFor}s idle` });
      }
      this.update(id, { ended });
    }
  }

  async fetch(): Promise<Response> {
    const rows = this.ctx.storage.sql
      .exec<SessionRow>("SELECT * FROM sessions ORDER BY started DESC LIMIT 200")
      .toArray()
      .map((r) => ({
        ...r,
        seconds: r.ended === null ? null : Math.round((r.ended - r.started) / 1000),
      }));
    return Response.json(rows);
  }
}

/** `idle <seconds>`: send nothing, then report. Anything else echoes. */
async function runCommand(command: string, ch: ServerChannel): Promise<void> {
  const match = /^idle (\d+)$/.exec(command.trim());
  if (match) {
    const seconds = Math.min(Number(match[1]), MAX_IDLE_SECONDS);
    await new Promise<void>((resolve) => {
      setTimeout(resolve, seconds * 1000);
    });
    await ch.writeStdout(`alive after ${seconds}s\n`);
  } else {
    await ch.writeStdout(`${command}\n`);
  }
  await ch.exit(0);
}

export default {
  /** Spectrum (Worker origin) or `wrangler dev`'s TCP port delivers the raw socket here. */
  async connect(socket: Socket, env: Env): Promise<void> {
    const upstream = env.PROBE.getByName("probe").connect("probe:22");
    await Promise.all([
      socket.readable.pipeTo(upstream.writable),
      upstream.readable.pipeTo(socket.writable),
    ]).catch(() => undefined);
  },

  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname !== "/sessions") {
      return new Response("not found", { status: 404 });
    }
    if (request.headers.get("authorization") !== `Bearer ${env.PROBE_TOKEN}`) {
      return new Response("unauthorized", { status: 401 });
    }
    return env.PROBE.getByName("probe").fetch(request);
  },
} satisfies ExportedHandler<Env>;
