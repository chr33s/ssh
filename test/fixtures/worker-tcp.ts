// Inbound SSH on Cloudflare: Spectrum → Worker `connect(socket)` → Durable Object → SshServer.
import { DurableObject } from "cloudflare:workers";
import { generateEd25519, SshServer } from "../../src/index.ts";
import type { Identity } from "../../src/index.ts";

type Env = { SSH: DurableObjectNamespace };

export class SshHost extends DurableObject<Env> {
  private server: Promise<SshServer> | null = null;
  private sessions = 0;

  private getServer(): Promise<SshServer> {
    // Production: load a persistent host key (e.g. from a secret or DO storage) instead.
    this.server ??= generateEd25519().then((hostKey: Identity) => this.createServer(hostKey));
    return this.server;
  }

  private createServer(hostKey: Identity): SshServer {
    return new SshServer({
      hostKeys: [hostKey],
      banner: "workerd durable object\n",
      onAuth: (ctx) => ({ ok: ctx.method === "password" && ctx.password === "analyzer" }),
      onSession: (session, conn) => {
        session.onExec = async (command, ch) => {
          this.sessions += 1;
          await ch.writeStdout(`do:${conn.username}:${command}:${this.sessions}`);
          await ch.writeStderr("do-err");
          await ch.exit(0);
        };
        session.onShell = async (ch) => {
          // Echo stdin back until the client half-closes.
          for await (const chunk of ch.stdin) {
            await ch.writeStdout(chunk);
          }
          await ch.exit(0);
        };
      },
    });
  }

  /** Inbound socket from the Worker; the promise must stay pending for the whole SSH session. */
  async connect(socket: WorkersSocket): Promise<void> {
    const server = await this.getServer();
    await server.handle(socket);
  }
}

export default {
  /** Spectrum (or `wrangler dev`'s `connect` trigger) delivers the raw TCP socket here. */
  async connect(socket: WorkersSocket, env: Env): Promise<void> {
    const upstream = env.SSH.getByName("default").connect("ssh-host:22");
    await Promise.all([
      socket.readable.pipeTo(upstream.writable),
      upstream.readable.pipeTo(socket.writable),
    ]).catch(() => undefined);
  },
  fetch(): Response {
    return new Response("ssh over tcp only", { status: 404 });
  },
};
