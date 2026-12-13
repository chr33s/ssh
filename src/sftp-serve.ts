import { Reader, Writer } from "./bytes.ts";
import { SshError } from "./errors.ts";
import type { ServerChannel } from "./server.ts";
import {
  frameBody,
  FX,
  FXP,
  FxpFramer,
  MAX_FXP,
  parseFxp,
  statusPacket,
  writeAttrs,
} from "./sftp.ts";
import type { Fxp, SftpAttrs, SftpStatVfs } from "./sftp.ts";

type Awaitable<T> = T | Promise<T>;

/** One directory entry returned by {@link SftpServerHandler.readdir}. */
export type SftpServerEntry = {
  filename: string;
  /** `ls -l` style line. Generated from `attrs` when omitted. */
  longname?: string;
  attrs: SftpAttrs;
};

/**
 * Callbacks behind an SFTP v3 server (the equivalent of ssh2's server-side SFTP events).
 *
 * Handles are opaque bytes you choose (at most 256). A missing method answers
 * `SSH_FX_OP_UNSUPPORTED`. Returning normally answers `SSH_FX_OK` (or the data for
 * read-style calls). Throw `new SshError(message, FX.NO_SUCH_FILE)` (any `FX` code) to answer
 * with that status; any other thrown error answers `SSH_FX_FAILURE`.
 * Requests are handled one at a time, in arrival order.
 *
 * Attributes from clients (`open`, `mkdir`, `setstat`) usually carry permission bits without
 * the file-type bits (`0o170000`); keep your own type bits when applying them. `stat` results
 * need the type bits, or clients such as OpenSSH `sftp` treat directories as plain entries.
 */
export type SftpServerHandler = {
  open?(path: string, flags: number, attrs: SftpAttrs): Awaitable<Uint8Array>;
  close?(handle: Uint8Array): Awaitable<void>;
  /** Return the bytes read, or null at end of file. May return fewer than `length` bytes. */
  read?(handle: Uint8Array, offset: number, length: number): Awaitable<Uint8Array | null>;
  write?(handle: Uint8Array, offset: number, data: Uint8Array): Awaitable<void>;
  fstat?(handle: Uint8Array): Awaitable<SftpAttrs>;
  fsetstat?(handle: Uint8Array, attrs: SftpAttrs): Awaitable<void>;
  opendir?(path: string): Awaitable<Uint8Array>;
  /** Return the next batch of entries, or null when the directory is exhausted. */
  readdir?(handle: Uint8Array): Awaitable<ReadonlyArray<SftpServerEntry> | null>;
  stat?(path: string): Awaitable<SftpAttrs>;
  lstat?(path: string): Awaitable<SftpAttrs>;
  setstat?(path: string, attrs: SftpAttrs): Awaitable<void>;
  remove?(path: string): Awaitable<void>;
  mkdir?(path: string, attrs: SftpAttrs): Awaitable<void>;
  rmdir?(path: string): Awaitable<void>;
  rename?(oldPath: string, newPath: string): Awaitable<void>;
  realpath?(path: string): Awaitable<string>;
  readlink?(path: string): Awaitable<string>;
  /** Arguments are normalised: OpenSSH clients send them reversed on the wire. */
  symlink?(linkPath: string, targetPath: string): Awaitable<void>;
  /** OpenSSH `posix-rename@openssh.com` (advertised when implemented). */
  posixRename?(oldPath: string, newPath: string): Awaitable<void>;
  /** OpenSSH `hardlink@openssh.com` (advertised when implemented). */
  hardlink?(oldPath: string, newPath: string): Awaitable<void>;
  /** OpenSSH `fsync@openssh.com` (advertised when implemented). */
  fsync?(handle: Uint8Array): Awaitable<void>;
  /** OpenSSH `statvfs@openssh.com` (advertised when implemented). */
  statvfs?(path: string): Awaitable<SftpStatVfs>;
  /**
   * Any other `SSH_FXP_EXTENDED` request. Return the `SSH_FXP_EXTENDED_REPLY` payload,
   * `undefined` for a plain `SSH_FX_OK`, or null for `SSH_FX_OP_UNSUPPORTED`.
   */
  extended?(name: string, data: Uint8Array): Awaitable<Uint8Array | null | undefined>;
  /** Extra `name → version` pairs to advertise in `SSH_FXP_VERSION`. */
  extensions?: Readonly<Record<string, string>>;
};

export type ServeSftpOptions = {
  /**
   * The client's identification string, used for quirks. Defaults to `channel.clientIdent`,
   * which `SshServer` fills in, so it is only needed for channels from elsewhere.
   */
  clientIdent?: string;
  /**
   * Wire order of the two `SSH_FXP_SYMLINK` paths. `"openssh"` is (target, link), `"standard"`
   * is the draft's (link, target). By default it is guessed from the client's identification
   * string: OpenSSH, Paramiko and Go clients always send the OpenSSH order.
   */
  symlinkOrder?: "openssh" | "standard";
};

/** Clients known to send `SSH_FXP_SYMLINK` as (target, link) whatever the server is. */
const OPENSSH_SYMLINK_ORDER = /OpenSSH|paramiko|^SSH-2\.0-Go\b/i;

const MAX_HANDLE = 256;
/** Largest READ payload that still fits one SFTP packet. */
const MAX_READ = MAX_FXP - 64;

/**
 * Serve SFTP v3 on an accepted `sftp` subsystem channel until the client closes it.
 *
 * ```ts
 * session.onSubsystem = (name, channel) =>
 *   name === "sftp" ? serveSftp(channel, handler) : channel.exit(1);
 * ```
 */
export async function serveSftp(
  channel: ServerChannel,
  handler: SftpServerHandler,
  opts: ServeSftpOptions = {},
): Promise<void> {
  const clientIdent = opts.clientIdent ?? channel.clientIdent ?? "";
  const openSshClient =
    opts.symlinkOrder === undefined
      ? OPENSSH_SYMLINK_ORDER.test(clientIdent)
      : opts.symlinkOrder === "openssh";
  const framer = new FxpFramer();
  const reader = channel.stdin.getReader();
  try {
    while (true) {
      let body = framer.next();
      while (!body) {
        const { done, value } = await reader.read();
        if (done) {
          return;
        }
        framer.push(value);
        body = framer.next();
      }
      let reply: Uint8Array;
      try {
        reply = await answer(parseFxp(body), handler, openSshClient);
      } catch (error) {
        // A malformed request fails on its own (SSH_FX_BAD_MESSAGE), not the whole session.
        // Without even a request id there is nothing to answer, so give up on the stream.
        if (body.length < 5 || body[0] === FXP.INIT) {
          throw error;
        }
        const id = new DataView(body.buffer, body.byteOffset, body.byteLength).getUint32(1);
        const detail = error instanceof Error ? error.message : "malformed request";
        reply = statusPacket(id, FX.BAD_MESSAGE, `bad request: ${detail}`);
      }
      try {
        await channel.writeStdout(reply);
      } catch {
        return;
      }
    }
  } finally {
    reader.releaseLock();
    framer.clear();
    await channel.close().catch(() => undefined);
  }
}

async function answer(
  msg: Fxp,
  handler: SftpServerHandler,
  openSshClient: boolean,
): Promise<Uint8Array> {
  if (msg.type === FXP.INIT) {
    const w = new Writer(256).u8(FXP.VERSION).u32(3);
    for (const [name, version] of advertisedExtensions(handler)) {
      w.str(name).str(version);
    }
    return frameBody(w.bytes());
  }
  try {
    return await dispatch(msg, handler, openSshClient);
  } catch (error) {
    if (error instanceof SshError && error.code !== undefined) {
      return statusPacket(msg.id, error.code, error.message);
    }
    return statusPacket(msg.id, FX.FAILURE, error instanceof Error ? error.message : "failure");
  }
}

function advertisedExtensions(handler: SftpServerHandler): Array<[string, string]> {
  const out: Array<[string, string]> = [];
  if (handler.posixRename) {
    out.push(["posix-rename@openssh.com", "1"]);
  }
  if (handler.hardlink) {
    out.push(["hardlink@openssh.com", "1"]);
  }
  if (handler.fsync) {
    out.push(["fsync@openssh.com", "1"]);
  }
  if (handler.statvfs) {
    out.push(["statvfs@openssh.com", "2"]);
  }
  for (const [name, version] of Object.entries(handler.extensions ?? {})) {
    out.push([name, version]);
  }
  return out;
}

const unsupported = (id: number) => statusPacket(id, FX.OP_UNSUPPORTED, "unsupported");
const ok = (id: number) => statusPacket(id, FX.OK, "");

function need<T>(value: T | undefined, what: string): T {
  if (value === undefined) {
    throw new SshError(`bad request: missing ${what}`, FX.BAD_MESSAGE);
  }
  return value;
}

async function dispatch(
  msg: Fxp,
  h: SftpServerHandler,
  openSshClient: boolean,
): Promise<Uint8Array> {
  const { id } = msg;
  switch (msg.type) {
    case FXP.OPEN:
      return h.open
        ? handlePacket(id, await h.open(need(msg.path, "path"), msg.flags ?? 0, msg.attrs ?? {}))
        : unsupported(id);
    case FXP.OPENDIR:
      return h.opendir
        ? handlePacket(id, await h.opendir(need(msg.path, "path")))
        : unsupported(id);
    case FXP.CLOSE:
      if (!h.close) {
        return unsupported(id);
      }
      await h.close(need(msg.handle, "handle"));
      return ok(id);
    case FXP.READ: {
      if (!h.read) {
        return unsupported(id);
      }
      const length = Math.min(need(msg.len, "length"), MAX_READ);
      const data = await h.read(need(msg.handle, "handle"), need(msg.offset, "offset"), length);
      // An empty read of a non-empty request is end of file too: an empty SSH_FXP_DATA would
      // have clients that re-request short reads ask for the same offset forever.
      if (data === null || (data.length === 0 && length > 0)) {
        return statusPacket(id, FX.EOF, "eof");
      }
      const chunk = data.length > length ? data.subarray(0, length) : data;
      return packet(new Writer(13 + chunk.length).u8(FXP.DATA).u32(id).str(chunk));
    }
    case FXP.WRITE:
      if (!h.write) {
        return unsupported(id);
      }
      await h.write(need(msg.handle, "handle"), need(msg.offset, "offset"), need(msg.data, "data"));
      return ok(id);
    case FXP.FSTAT:
      return h.fstat ? attrsPacket(id, await h.fstat(need(msg.handle, "handle"))) : unsupported(id);
    case FXP.STAT:
      return h.stat ? attrsPacket(id, await h.stat(need(msg.path, "path"))) : unsupported(id);
    case FXP.LSTAT:
      return h.lstat ? attrsPacket(id, await h.lstat(need(msg.path, "path"))) : unsupported(id);
    case FXP.FSETSTAT:
      if (!h.fsetstat) {
        return unsupported(id);
      }
      await h.fsetstat(need(msg.handle, "handle"), msg.attrs ?? {});
      return ok(id);
    case FXP.SETSTAT:
      if (!h.setstat) {
        return unsupported(id);
      }
      await h.setstat(need(msg.path, "path"), msg.attrs ?? {});
      return ok(id);
    case FXP.READDIR: {
      if (!h.readdir) {
        return unsupported(id);
      }
      const entries = await h.readdir(need(msg.handle, "handle"));
      if (entries === null) {
        return statusPacket(id, FX.EOF, "eof");
      }
      const w = new Writer(64 + entries.length * 64).u8(FXP.NAME).u32(id).u32(entries.length);
      for (const entry of entries) {
        w.str(entry.filename).str(entry.longname ?? longname(entry.filename, entry.attrs));
        writeAttrs(w, entry.attrs);
      }
      return packet(w);
    }
    case FXP.REMOVE:
      if (!h.remove) {
        return unsupported(id);
      }
      await h.remove(need(msg.path, "path"));
      return ok(id);
    case FXP.MKDIR:
      if (!h.mkdir) {
        return unsupported(id);
      }
      await h.mkdir(need(msg.path, "path"), msg.attrs ?? {});
      return ok(id);
    case FXP.RMDIR:
      if (!h.rmdir) {
        return unsupported(id);
      }
      await h.rmdir(need(msg.path, "path"));
      return ok(id);
    case FXP.RENAME:
      if (!h.rename) {
        return unsupported(id);
      }
      await h.rename(need(msg.path, "path"), need(msg.targetPath, "target"));
      return ok(id);
    case FXP.REALPATH:
      return h.realpath
        ? namePacket(id, await h.realpath(need(msg.path, "path")))
        : unsupported(id);
    case FXP.READLINK:
      return h.readlink
        ? namePacket(id, await h.readlink(need(msg.path, "path")))
        : unsupported(id);
    case FXP.SYMLINK: {
      if (!h.symlink) {
        return unsupported(id);
      }
      const first = need(msg.path, "path");
      const second = need(msg.targetPath, "target");
      // Draft order is (linkpath, targetpath); OpenSSH clients send (targetpath, linkpath).
      await (openSshClient ? h.symlink(second, first) : h.symlink(first, second));
      return ok(id);
    }
    case FXP.EXTENDED:
      return extendedRequest(
        id,
        need(msg.extName, "extension"),
        msg.extData ?? new Uint8Array(0),
        h,
      );
    default:
      return unsupported(id);
  }
}

async function extendedRequest(
  id: number,
  name: string,
  data: Uint8Array,
  h: SftpServerHandler,
): Promise<Uint8Array> {
  const r = new Reader(data);
  if (name === "posix-rename@openssh.com" && h.posixRename) {
    await h.posixRename(r.text(), r.text());
    return ok(id);
  }
  if (name === "hardlink@openssh.com" && h.hardlink) {
    await h.hardlink(r.text(), r.text());
    return ok(id);
  }
  if (name === "fsync@openssh.com" && h.fsync) {
    await h.fsync(r.str());
    return ok(id);
  }
  if (name === "statvfs@openssh.com" && h.statvfs) {
    const v = await h.statvfs(r.text());
    const w = new Writer(96).u8(FXP.EXTENDED_REPLY).u32(id);
    for (const n of [
      v.bsize,
      v.frsize,
      v.blocks,
      v.bfree,
      v.bavail,
      v.files,
      v.ffree,
      v.favail,
      v.fsid,
      v.flag,
      v.namemax,
    ]) {
      w.u64BigInt(n);
    }
    return packet(w);
  }
  if (h.extended) {
    const result = await h.extended(name, data);
    if (result === null) {
      return unsupported(id);
    }
    if (result === undefined) {
      return ok(id);
    }
    return packet(new Writer(5 + result.length).u8(FXP.EXTENDED_REPLY).u32(id).raw(result));
  }
  return unsupported(id);
}

function packet(w: Writer): Uint8Array<ArrayBuffer> {
  return frameBody(w.bytes());
}

function handlePacket(id: number, handle: Uint8Array): Uint8Array<ArrayBuffer> {
  if (handle.length === 0 || handle.length > MAX_HANDLE) {
    throw new SshError("handler returned an invalid handle", FX.FAILURE);
  }
  return packet(new Writer(9 + handle.length).u8(FXP.HANDLE).u32(id).str(handle));
}

function attrsPacket(id: number, attrs: SftpAttrs): Uint8Array<ArrayBuffer> {
  return packet(writeAttrs(new Writer(48).u8(FXP.ATTRS).u32(id), attrs));
}

function namePacket(id: number, name: string): Uint8Array<ArrayBuffer> {
  const w = new Writer(32 + name.length * 6).u8(FXP.NAME).u32(id).u32(1).str(name).str(name);
  return packet(writeAttrs(w, {}));
}

const FILE_TYPES: ReadonlyArray<[number, string]> = [
  [0o04_0000, "d"],
  [0o12_0000, "l"],
  [0o02_0000, "c"],
  [0o06_0000, "b"],
  [0o01_0000, "p"],
  [0o14_0000, "s"],
];
const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/** OpenSSH-style `ls -l` line for READDIR when the handler gives no longname. */
function longname(filename: string, attrs: SftpAttrs): string {
  const mode = attrs.permissions ?? 0;
  const type = FILE_TYPES.find(([bits]) => (mode & 0o17_0000) === bits)?.[1] ?? "-";
  let perms = "";
  for (const shift of [6, 3, 0]) {
    const bits = (mode >> shift) & 7;
    perms += (bits & 4 ? "r" : "-") + (bits & 2 ? "w" : "-") + (bits & 1 ? "x" : "-");
  }
  const when = new Date((attrs.mtime ?? 0) * 1000);
  const date = `${MONTHS[when.getUTCMonth()]} ${String(when.getUTCDate()).padStart(2)} ${String(
    when.getUTCHours(),
  ).padStart(2, "0")}:${String(when.getUTCMinutes()).padStart(2, "0")}`;
  const owner = String(attrs.uid ?? 0).padEnd(8);
  const group = String(attrs.gid ?? 0).padEnd(8);
  return `${type}${perms}    1 ${owner} ${group} ${String(attrs.size ?? 0).padStart(8)} ${date} ${filename}`;
}
