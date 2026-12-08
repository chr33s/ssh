import { Client, execCommand, openTcp, sftpGet, sftpPut } from "../../src/index.ts";

type RequestPayload = {
  hostname: string;
  port: number;
  username: string;
  password: string;
  command?: string;
  path?: string;
};

function isRequestPayload(value: unknown): value is RequestPayload {
  return (
    typeof value === "object" &&
    value !== null &&
    "hostname" in value &&
    typeof value.hostname === "string" &&
    "port" in value &&
    typeof value.port === "number" &&
    "username" in value &&
    typeof value.username === "string" &&
    "password" in value &&
    typeof value.password === "string"
  );
}

export default {
  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const port = Number(url.searchParams.get("port") ?? "0");
    const hostname = url.searchParams.get("hostname") ?? "127.0.0.1";
    const username = url.searchParams.get("username") ?? "ada";
    const password = url.searchParams.get("password") ?? "analyzer";

    if (url.pathname === "/exec") {
      const raw: unknown = await request.json();
      if (!isRequestPayload(raw)) {
        return new Response("invalid payload", { status: 400 });
      }
      const result = await execCommand({
        hostname: raw.hostname,
        port: raw.port,
        username: raw.username,
        password: raw.password,
        command: raw.command ?? "uname",
        hostKey: (info) => info.fingerprint.startsWith("SHA256:"),
        timeoutMs: 5000,
      });
      return Response.json(result);
    }

    if (url.pathname === "/sftp-get") {
      const path = url.searchParams.get("path") ?? "/hello.bin";
      const stream = await sftpGet({
        hostname,
        port,
        username,
        password,
        path,
        hostKey: () => true,
        timeoutMs: 5000,
      });
      return new Response(stream);
    }

    if (url.pathname === "/sftp-put") {
      const path = url.searchParams.get("path") ?? "/upload.bin";
      if (!request.body) {
        return new Response("missing body", { status: 400 });
      }
      await sftpPut({
        hostname,
        port,
        username,
        password,
        path,
        body: request.body,
        hostKey: () => true,
        timeoutMs: 5000,
      });
      return new Response("ok");
    }

    if (url.pathname === "/multiplex") {
      const socket = await openTcp(hostname, port, { timeoutMs: 5000 });
      const client = await Client.connect(socket, {
        username,
        password,
        hostKey: () => true,
        timeoutMs: 5000,
      });
      try {
        const [a, b] = await Promise.all([client.exec("first"), client.exec("second")]);
        const dec = new TextDecoder();
        return Response.json({
          a: dec.decode(a.stdout),
          b: dec.decode(b.stdout),
        });
      } finally {
        await client.close();
      }
    }

    if (url.pathname === "/dial-fail") {
      try {
        await openTcp(hostname, port, { timeoutMs: 2000 });
        return new Response("unexpectedly connected", { status: 500 });
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        return Response.json({ error: message }, { status: 502 });
      }
    }

    return new Response("not found", { status: 404 });
  },
};
