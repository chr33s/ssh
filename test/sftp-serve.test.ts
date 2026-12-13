import assert from "node:assert/strict";
import { test } from "node:test";
import { utf8, utf8Decode } from "../src/bytes.ts";
import { Client } from "../src/client.ts";
import { SshError } from "../src/errors.ts";
import { generateEd25519 } from "../src/keys.ts";
import { createSocketPair } from "../src/memory.ts";
import { SshServer } from "../src/server.ts";
import { serveSftp } from "../src/sftp-serve.ts";
import type { SftpServerHandler } from "../src/sftp-serve.ts";
import { FX, FXF } from "../src/sftp.ts";
import type { SftpAttrs } from "../src/sftp.ts";

type Node =
  | { kind: "file"; data: Uint8Array; attrs: SftpAttrs }
  | { kind: "dir"; attrs: SftpAttrs }
  | { kind: "link"; target: string; attrs: SftpAttrs };

const key = (h: Uint8Array) => utf8Decode(h);
/** Collapse duplicate and trailing slashes ("/pub/" → "/pub"). */
const norm = (path: string): string => path.replaceAll(/\/+/g, "/").replace(/(.)\/$/, "$1");
const parent = (p: string) => p.slice(0, p.lastIndexOf("/")) || "/";
/** Clients send permission bits only; keep the node's own file-type bits. */
function merge(target: SftpAttrs, patch: SftpAttrs): SftpAttrs {
  const type = (target.permissions ?? 0) & 0o17_0000;
  Object.assign(target, patch);
  if (patch.permissions !== undefined) {
    target.permissions = type | (patch.permissions & 0o7777);
  }
  return target;
}

type MemoryFs = { handler: SftpServerHandler; nodes: Map<string, Node> };

/** A tiny in-memory POSIX-ish filesystem behind {@link SftpServerHandler}. */
export function memoryFs(): MemoryFs {
  const nodes = new Map<string, Node>([["/", { kind: "dir", attrs: { permissions: 0o4_0755 } }]]);
  const handles = new Map<
    string,
    { path: string; dir?: boolean; listed?: boolean; flags: number }
  >();
  let next = 0;
  const open = (path: string, flags: number, dir = false) => {
    const h = `h${next++}`;
    handles.set(h, { path, flags, dir });
    return utf8(h);
  };
  const handleOf = (h: Uint8Array) => {
    const entry = handles.get(key(h));
    if (!entry) {
      throw new SshError("bad handle", FX.FAILURE);
    }
    return entry;
  };
  const resolve = (path: string): string => {
    let cur = norm(path);
    for (let i = 0; i < 8; i++) {
      const n = nodes.get(cur);
      if (n?.kind !== "link") {
        return cur;
      }
      cur = n.target;
    }
    return cur;
  };
  const get = (path: string, follow = true): Node => {
    const n = nodes.get(follow ? resolve(path) : norm(path));
    if (!n) {
      throw new SshError(`no such file: ${path}`, FX.NO_SUCH_FILE);
    }
    return n;
  };
  const file = (path: string) => {
    const n = get(path);
    if (n.kind !== "file") {
      throw new SshError("not a file", FX.FAILURE);
    }
    return n;
  };
  const attrsOf = (n: Node): SftpAttrs =>
    n.kind === "file"
      ? { ...n.attrs, size: n.data.length }
      : n.kind === "link"
        ? { ...n.attrs, size: n.target.length }
        : { ...n.attrs, size: 0 };

  const handler: SftpServerHandler = {
    open(path, flags, attrs) {
      const existing = nodes.get(resolve(path));
      if (!existing) {
        if ((flags & FXF.CREAT) === 0) {
          throw new SshError("no such file", FX.NO_SUCH_FILE);
        }
        nodes.set(path, {
          kind: "file",
          data: new Uint8Array(0),
          attrs: merge({ permissions: 0o10_0644 }, { ...attrs, size: undefined }),
        });
      } else if ((flags & FXF.CREAT) !== 0 && (flags & FXF.EXCL) !== 0) {
        throw new SshError("exists", FX.FAILURE);
      } else if ((flags & FXF.TRUNC) !== 0 && existing.kind === "file") {
        existing.data = new Uint8Array(0);
      }
      return open(resolve(path), flags);
    },
    close(h) {
      if (!handles.delete(key(h))) {
        throw new SshError("bad handle", FX.FAILURE);
      }
    },
    read(h, offset, length) {
      const n = file(handleOf(h).path);
      return offset >= n.data.length ? null : n.data.subarray(offset, offset + length);
    },
    write(h, offset, data) {
      const entry = handleOf(h);
      const n = file(entry.path);
      const at = (entry.flags & FXF.APPEND) !== 0 ? n.data.length : offset;
      const grown = new Uint8Array(Math.max(n.data.length, at + data.length));
      grown.set(n.data);
      grown.set(data, at);
      n.data = grown;
    },
    fstat: (h) => attrsOf(get(handleOf(h).path)),
    fsetstat(h, attrs) {
      merge(get(handleOf(h).path).attrs, attrs);
    },
    opendir(path) {
      if (get(path).kind !== "dir") {
        throw new SshError("not a directory", FX.FAILURE);
      }
      return open(resolve(path), 0, true);
    },
    readdir(h) {
      const entry = handleOf(h);
      if (entry.listed) {
        return null;
      }
      entry.listed = true;
      const prefix = entry.path === "/" ? "/" : `${entry.path}/`;
      return [...nodes].flatMap(([p, n]) =>
        p !== entry.path && p.startsWith(prefix) && !p.slice(prefix.length).includes("/")
          ? [{ filename: p.slice(prefix.length), attrs: attrsOf(n) }]
          : [],
      );
    },
    stat: (path) => attrsOf(get(path)),
    lstat: (path) => attrsOf(get(path, false)),
    setstat(path, attrs) {
      merge(get(path).attrs, attrs);
    },
    remove(path) {
      if (get(path, false).kind === "dir" || !nodes.delete(path)) {
        throw new SshError("cannot remove", FX.FAILURE);
      }
    },
    mkdir(rawPath, attrs) {
      const path = norm(rawPath);
      if (nodes.has(path)) {
        throw new SshError("exists", FX.FAILURE);
      }
      get(parent(path));
      nodes.set(path, { kind: "dir", attrs: merge({ permissions: 0o4_0755 }, attrs) });
    },
    rmdir(path) {
      if (get(path).kind !== "dir" || [...nodes.keys()].some((p) => p.startsWith(`${path}/`))) {
        throw new SshError("not empty", FX.FAILURE);
      }
      nodes.delete(path);
    },
    rename(oldPath, newPath) {
      if (nodes.has(newPath)) {
        throw new SshError("target exists", FX.FAILURE);
      }
      nodes.set(newPath, get(oldPath, false));
      nodes.delete(oldPath);
    },
    posixRename(oldPath, newPath) {
      nodes.set(newPath, get(oldPath, false));
      nodes.delete(oldPath);
    },
    realpath: (path) => (path === "." || path === "" ? "/" : resolve(path)),
    readlink(path) {
      const n = get(path, false);
      if (n.kind !== "link") {
        throw new SshError("not a link", FX.FAILURE);
      }
      return n.target;
    },
    symlink(linkPath, targetPath) {
      nodes.set(linkPath, { kind: "link", target: targetPath, attrs: { permissions: 0o12_0777 } });
    },
    statvfs: () => ({
      bsize: 4096n,
      frsize: 4096n,
      blocks: 1000n,
      bfree: 500n,
      bavail: 400n,
      files: 100n,
      ffree: 50n,
      favail: 40n,
      fsid: 7n,
      flag: 0n,
      namemax: 255n,
    }),
    extended: (name, data) => (name === "echo@example.com" ? data : null),
  };
  return { handler, nodes };
}

async function withSftpServer(
  handler: SftpServerHandler,
  body: (ssh: Client) => Promise<void>,
): Promise<void> {
  const server = new SshServer({
    hostKeys: [await generateEd25519()],
    onAuth: () => ({ ok: true }),
    onSession: (session, conn) => {
      session.onSubsystem = (name, ch) =>
        name === "sftp" ? serveSftp(ch, handler, { clientIdent: conn.clientIdent }) : ch.exit(1);
    },
  });
  const { client, server: srvSock } = createSocketPair();
  const served = server.handle(srvSock);
  const ssh = await Client.connect(client, { username: "ada", password: "x", hostKey: () => true });
  try {
    await body(ssh);
  } finally {
    await ssh.close();
    await served;
  }
}

void test("serveSftp: SftpClient against an in-memory handler", async () => {
  const { handler, nodes } = memoryFs();
  await withSftpServer(handler, async (ssh) => {
    const sftp = await ssh.sftp();
    try {
      // Large pipelined put/get round-trips through READ/WRITE.
      const big = new Uint8Array(300 * 1024).map((_, i) => (i * 31) & 0xff);
      await sftp.writeFile("/big.bin", big);
      assert.deepEqual(await sftp.readFile("/big.bin"), big);
      const chunks: Array<Uint8Array> = [];
      for await (const c of await sftp.get("/big.bin")) {
        chunks.push(c);
      }
      assert.equal(
        chunks.reduce((n, c) => n + c.length, 0),
        big.length,
      );

      await sftp.appendFile("/big.bin", "tail");
      assert.equal((await sftp.stat("/big.bin")).size, big.length + 4);

      // Directories, listing with generated longnames, rename, links.
      await sftp.mkdir("/docs");
      await sftp.writeFile("/docs/a.txt", "alpha");
      await sftp.rename("/docs/a.txt", "/docs/b.txt");
      await sftp.posixRename("/docs/b.txt", "/docs/c.txt");
      await sftp.symlink("/docs/c.txt", "/docs/link");
      assert.equal(await sftp.readlink("/docs/link"), "/docs/c.txt");
      assert.equal(utf8Decode(await sftp.readFile("/docs/link")), "alpha");
      assert.equal((await sftp.lstat("/docs/link")).isSymbolicLink(), true);
      const listing = await sftp.list("/docs");
      assert.deepEqual(listing.map((e) => e.filename).sort(), ["c.txt", "link"]);
      const c = listing.find((e) => e.filename === "c.txt");
      assert.match(c?.longname ?? "", /^-rw-r--r-- .* 5 .* c\.txt$/);
      assert.equal(await sftp.realpath("."), "/");

      // Metadata and status codes.
      await sftp.chmod("/docs/c.txt", 0o600);
      assert.equal(((await sftp.stat("/docs/c.txt")).permissions ?? 0) & 0o777, 0o600);
      assert.equal(await sftp.exists("/nope"), false);
      await assert.rejects(
        () => sftp.stat("/nope"),
        (e: unknown) => e instanceof SshError && e.code === FX.NO_SUCH_FILE,
      );
      await assert.rejects(() => sftp.rmdir("/docs"), /not empty/);
      assert.equal((await sftp.statvfs("/")).namemax, 255n);
      // Not implemented by the handler → OP_UNSUPPORTED.
      await assert.rejects(
        () => sftp.hardlink("/docs/c.txt", "/docs/d"),
        (e: unknown) => e instanceof SshError && e.code === FX.OP_UNSUPPORTED,
      );

      await sftp.unlink("/docs/link");
      await sftp.unlink("/docs/c.txt");
      await sftp.rmdir("/docs");
      assert.deepEqual([...nodes.keys()].sort(), ["/", "/big.bin"]);
    } finally {
      await sftp.close();
    }
  });
});

void test("serveSftp: unsupported handler methods, handle validation, and OpenSSH symlink order", async () => {
  // Empty handler: every operation is OP_UNSUPPORTED, but the session still works.
  await withSftpServer({}, async (ssh) => {
    const sftp = await ssh.sftp();
    await assert.rejects(
      () => sftp.stat("/"),
      (e: unknown) => e instanceof SshError && e.code === FX.OP_UNSUPPORTED,
    );
    await sftp.close();
  });

  // A handler returning an oversized handle gets FAILURE instead of a malformed packet.
  await withSftpServer({ opendir: () => new Uint8Array(300) }, async (ssh) => {
    const sftp = await ssh.sftp();
    await assert.rejects(() => sftp.opendir("/"), /invalid handle/);
    await sftp.close();
  });

  // OpenSSH clients put the target first; the handler always sees (linkPath, targetPath).
  const seen: Array<[string, string]> = [];
  const { Writer } = await import("../src/bytes.ts");
  const { FXP, frameBody, FxpFramer, parseFxp } = await import("../src/sftp.ts");
  const { readable, writable } = new TransformStream<Uint8Array, Uint8Array>();
  const replies: Array<Uint8Array> = [];
  const serving = serveSftp(
    {
      stdin: readable,
      writeStdout: async (d) => {
        replies.push(typeof d === "string" ? utf8(d) : d);
      },
      writeStderr: async () => undefined,
      exit: async () => undefined,
      exitSignal: async () => undefined,
      eof: async () => undefined,
      close: async () => undefined,
    },
    { symlink: (link, target) => void seen.push([link, target]) },
    { clientIdent: "SSH-2.0-OpenSSH_10.5" },
  );
  const w = writable.getWriter();
  await w.write(
    frameBody(new Writer(64).u8(FXP.SYMLINK).u32(9).str("/target").str("/link").bytes()),
  );
  await w.close();
  await serving;
  assert.deepEqual(seen, [["/link", "/target"]]);
  const framer = new FxpFramer();
  framer.push(replies[0]);
  const reply = parseFxp(framer.next() ?? new Uint8Array(0));
  assert.equal(reply.type, FXP.STATUS);
  assert.equal(reply.code, FX.OK);
});
