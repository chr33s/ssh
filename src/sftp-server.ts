import { encodeU32, Reader, readU32, Writer } from "./bytes.ts";
import { addWindow, CHANNEL_MAX_PACKET, channelDataHeader, windowAdjust } from "./channels.ts";
import type { Conn } from "./conn.ts";
import { SshError } from "./errors.ts";
import { MSG } from "./messages.ts";
import { serverRekey } from "./server-rekey.ts";
import type { KexState } from "./server-rekey.ts";
import {
  frameBody,
  FX,
  FXF_APPEND,
  FXF_CREAT,
  FXF_EXCL,
  FXF_READ,
  FXF_TRUNC,
  FXF_WRITE,
  FXP,
  FxpFramer,
  parseFxp,
  readAttrs,
  statusPacket,
  writeAttrs,
} from "./sftp.ts";
import type { Fxp, SftpAttrs } from "./sftp.ts";

type GrowableFile = {
  buf: Uint8Array<ArrayBuffer>;
  len: number;
  attrs: SftpAttrs;
};

type OpenHandle = {
  path: string;
  flags: number;
};

const SERVER_EXTENSIONS: ReadonlyArray<[string, string]> = [
  ["posix-rename@openssh.com", "1"],
  ["statvfs@openssh.com", "2"],
  ["fstatvfs@openssh.com", "2"],
  ["hardlink@openssh.com", "1"],
  ["fsync@openssh.com", "1"],
  ["lsetstat@openssh.com", "1"],
  ["expand-path@openssh.com", "1"],
  ["copy-data", "1"],
  ["limits@openssh.com", "1"],
];

/** In-memory SFTP v3 responder for loopback tests. Not part of the production client entrypoint. */
export async function runSftpServer(
  conn: Conn,
  theirId: number,
  theirWindow: number,
  theirPacket: number,
  files: Map<string, Uint8Array>,
  kex?: KexState,
): Promise<void> {
  const handles = new Map<number, OpenHandle>();
  // Directory handles: the directory path, or null once its one READDIR batch was sent.
  const dirHandles = new Map<number, string | null>();
  const buffers = new Map<string, GrowableFile>();
  const dirs = new Map<string, SftpAttrs>();
  const symlinks = new Map<string, { target: string; attrs: SftpAttrs }>();
  for (const [path, bytes] of files) {
    const copy = new Uint8Array(bytes.length);
    copy.set(bytes);
    buffers.set(path, { buf: copy, len: copy.length, attrs: { permissions: 0o10_0644 } });
  }
  const flushFile = (path: string) => {
    const entry = buffers.get(path);
    if (entry) {
      files.set(path, entry.buf.subarray(0, entry.len).slice());
    }
  };
  const resolveLink = (path: string): string => {
    let cur = path;
    for (let i = 0; i < 8; i++) {
      const link = symlinks.get(cur);
      if (!link) {
        break;
      }
      cur = link.target;
    }
    return cur;
  };
  const attrsOf = (path: string, follow: boolean): SftpAttrs | null => {
    if (!follow) {
      const link = symlinks.get(path);
      if (link) {
        return { ...link.attrs, size: link.target.length };
      }
    }
    const resolved = follow ? resolveLink(path) : path;
    const file = buffers.get(resolved);
    if (file) {
      return { ...file.attrs, size: file.len };
    }
    const dir = dirs.get(trimDir(resolved));
    if (dir) {
      return { ...dir, size: 0 };
    }
    return null;
  };

  let nextHandle = 1;
  const framer = new FxpFramer();
  let window = theirWindow;
  const packetCap = Math.min(
    theirPacket > 0 ? theirPacket : CHANNEL_MAX_PACKET,
    CHANNEL_MAX_PACKET,
  );
  const localWindow = 1024 * 1024;
  let localLeft = localWindow;

  const sendFxp = async (packet: Uint8Array): Promise<void> => {
    let off = 0;
    while (off < packet.length) {
      while (window < 1) {
        await readPacket();
      }
      const n = Math.min(packet.length - off, window, packetCap);
      const piece = packet.subarray(off, off + n);
      window -= n;
      await conn.sendParts([channelDataHeader(theirId, n), piece], 9 + n);
      off += n;
    }
  };

  const sendAttrs = async (id: number, attrs: SftpAttrs): Promise<void> => {
    const w = new Writer(48).u32(0).u8(FXP.ATTRS).u32(id);
    writeAttrs(w, attrs);
    w.u32At(0, w.length - 4);
    await sendFxp(w.bytes());
  };

  const sendSingleName = async (id: number, name: string, attrs: SftpAttrs = {}): Promise<void> => {
    const w = new Writer(48 + name.length * 2)
      .u32(0)
      .u8(FXP.NAME)
      .u32(id)
      .u32(1)
      .str(name)
      .str(name);
    writeAttrs(w, attrs);
    w.u32At(0, w.length - 4);
    await sendFxp(w.bytes());
  };

  const sendStatVfs = async (id: number): Promise<void> => {
    const w = new Writer(97)
      .u32(0)
      .u8(FXP.EXTENDED_REPLY)
      .u32(id)
      .u64BigInt(4096n)
      .u64BigInt(4096n)
      .u64BigInt(1_000_000n)
      .u64BigInt(500_000n)
      .u64BigInt(450_000n)
      .u64BigInt(100_000n)
      .u64BigInt(90_000n)
      .u64BigInt(85_000n)
      .u64BigInt(0x12_34_56_78_9a_bc_de_f0n)
      .u64BigInt(0n)
      .u64BigInt(255n);
    w.u32At(0, w.length - 4);
    await sendFxp(w.bytes());
  };

  const readPacket = async (): Promise<void> => {
    const payload = await conn.recv();
    const type = payload[0];
    if (type === MSG.IGNORE || type === MSG.DEBUG) {
      return;
    }
    const r = new Reader(payload);
    const kind = r.u8();
    if (kind === MSG.CHANNEL_WINDOW_ADJUST) {
      r.u32();
      window = addWindow(window, r.u32());
      return;
    }
    if (kind === MSG.KEXINIT && kex) {
      await serverRekey(conn, kex, payload);
      return;
    }
    if (kind === MSG.DISCONNECT || kind === MSG.CHANNEL_CLOSE || kind === MSG.CHANNEL_EOF) {
      throw new SshError("ssh: connection closed");
    }
    if (kind === MSG.CHANNEL_DATA) {
      r.u32();
      const data = r.strView();
      localLeft -= data.length;
      if (localLeft < localWindow >>> 1) {
        const add = localWindow - localLeft;
        await conn.send(windowAdjust(theirId, add));
        localLeft += add;
      }
      framer.push(data);
    }
  };

  const nextFxp = async (): Promise<Fxp | null> => {
    while (true) {
      const body = framer.next();
      if (body) {
        return parseFxp(body);
      }
      try {
        await readPacket();
      } catch (error) {
        if (error instanceof SshError && /connection closed/.test(error.message)) {
          return null;
        }
        throw error;
      }
    }
  };

  try {
    while (true) {
      const msg = await nextFxp();
      if (!msg) {
        return;
      }
      if (msg.type === FXP.INIT) {
        const w = new Writer(256).u8(FXP.VERSION).u32(3);
        for (const [k, v] of SERVER_EXTENSIONS) {
          w.str(k).str(v);
        }
        await sendFxp(frameBody(w.bytes()));
        continue;
      }
      if (msg.type === FXP.OPEN && msg.path !== undefined && msg.flags !== undefined) {
        const flags = msg.flags;
        const target = resolveLink(msg.path);
        if ((flags & FXF_READ) === 0 && (flags & FXF_WRITE) === 0) {
          await sendFxp(statusPacket(msg.id, FX.FAILURE, "bad flags"));
          continue;
        }
        if ((flags & FXF_CREAT) !== 0 && (flags & FXF_EXCL) !== 0 && buffers.has(target)) {
          await sendFxp(statusPacket(msg.id, FX.FAILURE, "already exists"));
          continue;
        }
        if ((flags & FXF_WRITE) !== 0) {
          const existing = buffers.get(target);
          if (!existing) {
            if ((flags & FXF_CREAT) === 0) {
              await sendFxp(statusPacket(msg.id, FX.NO_SUCH_FILE, "missing"));
              continue;
            }
            const attrs: SftpAttrs = { permissions: 0o10_0644 };
            applyAttrs(attrs, msg.attrs);
            buffers.set(target, { buf: new Uint8Array(0), len: 0, attrs });
            files.set(target, new Uint8Array(0));
          } else if ((flags & FXF_TRUNC) !== 0) {
            existing.buf = new Uint8Array(0);
            existing.len = 0;
            applyAttrs(existing.attrs, msg.attrs);
            files.set(target, new Uint8Array(0));
          }
        } else if (!buffers.has(target)) {
          await sendFxp(statusPacket(msg.id, FX.NO_SUCH_FILE, "missing"));
          continue;
        }
        const id = nextHandle++;
        handles.set(id, { path: target, flags });
        const w = new Writer(17).u32(0).u8(FXP.HANDLE).u32(msg.id).str(encodeU32(id));
        w.u32At(0, w.length - 4);
        await sendFxp(w.bytes());
        continue;
      }
      if (msg.type === FXP.OPENDIR && msg.path !== undefined) {
        const id = nextHandle++;
        dirHandles.set(id, msg.path);
        const w = new Writer(17).u32(0).u8(FXP.HANDLE).u32(msg.id).str(encodeU32(id));
        w.u32At(0, w.length - 4);
        await sendFxp(w.bytes());
        continue;
      }
      if ((msg.type === FXP.STAT || msg.type === FXP.LSTAT) && msg.path !== undefined) {
        const attrs = attrsOf(msg.path, msg.type === FXP.STAT);
        if (!attrs) {
          await sendFxp(statusPacket(msg.id, FX.NO_SUCH_FILE, "missing"));
        } else {
          await sendAttrs(msg.id, attrs);
        }
        continue;
      }
      if (msg.type === FXP.SETSTAT && msg.path !== undefined) {
        const resolved = resolveLink(msg.path);
        const file = buffers.get(resolved);
        const dir = dirs.get(trimDir(resolved));
        if (file) {
          applyAttrs(file.attrs, msg.attrs);
          if (msg.attrs?.size !== undefined && msg.attrs.size < file.len) {
            file.len = msg.attrs.size;
            flushFile(resolved);
          }
          await sendFxp(statusPacket(msg.id, FX.OK, ""));
        } else if (dir) {
          applyAttrs(dir, msg.attrs);
          await sendFxp(statusPacket(msg.id, FX.OK, ""));
        } else {
          await sendFxp(statusPacket(msg.id, FX.NO_SUCH_FILE, "missing"));
        }
        continue;
      }
      if (msg.type === FXP.REMOVE && msg.path !== undefined) {
        if (symlinks.delete(msg.path) || buffers.delete(msg.path)) {
          files.delete(msg.path);
          await sendFxp(statusPacket(msg.id, FX.OK, ""));
        } else {
          await sendFxp(statusPacket(msg.id, FX.NO_SUCH_FILE, "missing"));
        }
        continue;
      }
      if (msg.type === FXP.MKDIR && msg.path !== undefined) {
        const key = trimDir(msg.path);
        if (dirs.has(key) || buffers.has(msg.path)) {
          await sendFxp(statusPacket(msg.id, FX.FAILURE, "already exists"));
        } else {
          const attrs: SftpAttrs = { permissions: 0o04_0755 };
          applyAttrs(attrs, msg.attrs);
          dirs.set(key, attrs);
          await sendFxp(statusPacket(msg.id, FX.OK, ""));
        }
        continue;
      }
      if (msg.type === FXP.RMDIR && msg.path !== undefined) {
        const key = trimDir(msg.path);
        if (dirs.delete(key)) {
          await sendFxp(statusPacket(msg.id, FX.OK, ""));
        } else {
          await sendFxp(statusPacket(msg.id, FX.NO_SUCH_FILE, "missing"));
        }
        continue;
      }
      if (msg.type === FXP.RENAME && msg.path !== undefined && msg.targetPath !== undefined) {
        const entry = buffers.get(msg.path);
        if (!entry) {
          await sendFxp(statusPacket(msg.id, FX.NO_SUCH_FILE, "missing"));
        } else if (buffers.has(msg.targetPath)) {
          await sendFxp(statusPacket(msg.id, FX.FAILURE, "target exists"));
        } else {
          buffers.delete(msg.path);
          files.delete(msg.path);
          buffers.set(msg.targetPath, entry);
          flushFile(msg.targetPath);
          await sendFxp(statusPacket(msg.id, FX.OK, ""));
        }
        continue;
      }
      if (msg.type === FXP.REALPATH && msg.path !== undefined) {
        const canonical = resolveLink(canonicalizePath(msg.path));
        await sendSingleName(msg.id, canonical, attrsOf(canonical, true) ?? {});
        continue;
      }
      if (msg.type === FXP.READLINK && msg.path !== undefined) {
        const link = symlinks.get(msg.path);
        if (!link) {
          await sendFxp(statusPacket(msg.id, FX.NO_SUCH_FILE, "not a symlink"));
        } else {
          await sendSingleName(msg.id, link.target);
        }
        continue;
      }
      if (msg.type === FXP.SYMLINK && msg.path !== undefined && msg.targetPath !== undefined) {
        // Standard draft order: linkPath = msg.path, targetPath = msg.targetPath.
        symlinks.set(msg.path, { target: msg.targetPath, attrs: { permissions: 0o12_0777 } });
        await sendFxp(statusPacket(msg.id, FX.OK, ""));
        continue;
      }
      if (msg.type === FXP.EXTENDED && msg.extName !== undefined && msg.extData) {
        const er = new Reader(msg.extData);
        if (msg.extName === "posix-rename@openssh.com") {
          const oldPath = er.text();
          const newPath = er.text();
          const entry = buffers.get(oldPath);
          if (!entry) {
            await sendFxp(statusPacket(msg.id, FX.NO_SUCH_FILE, "missing"));
          } else {
            buffers.delete(oldPath);
            files.delete(oldPath);
            buffers.set(newPath, entry);
            flushFile(newPath);
            await sendFxp(statusPacket(msg.id, FX.OK, ""));
          }
          continue;
        }
        if (msg.extName === "statvfs@openssh.com") {
          er.text();
          await sendStatVfs(msg.id);
          continue;
        }
        if (msg.extName === "fstatvfs@openssh.com") {
          const h = er.strView();
          const hId = h.byteLength >= 4 ? readU32(h, 0) : 0;
          if (!handles.has(hId)) {
            await sendFxp(statusPacket(msg.id, FX.FAILURE, "bad handle"));
          } else {
            await sendStatVfs(msg.id);
          }
          continue;
        }
        if (msg.extName === "hardlink@openssh.com") {
          const oldPath = er.text();
          const newPath = er.text();
          const entry = buffers.get(oldPath);
          if (!entry) {
            await sendFxp(statusPacket(msg.id, FX.NO_SUCH_FILE, "missing"));
          } else {
            buffers.set(newPath, entry);
            flushFile(newPath);
            await sendFxp(statusPacket(msg.id, FX.OK, ""));
          }
          continue;
        }
        if (msg.extName === "fsync@openssh.com") {
          const h = er.strView();
          const hId = h.byteLength >= 4 ? readU32(h, 0) : 0;
          const open = handles.get(hId);
          if (!open) {
            await sendFxp(statusPacket(msg.id, FX.FAILURE, "bad handle"));
          } else {
            flushFile(open.path);
            await sendFxp(statusPacket(msg.id, FX.OK, ""));
          }
          continue;
        }
        if (msg.extName === "lsetstat@openssh.com") {
          const p = er.text();
          const attrs = readAttrs(er);
          const link = symlinks.get(p);
          const file = buffers.get(p);
          if (link) {
            applyAttrs(link.attrs, attrs);
            await sendFxp(statusPacket(msg.id, FX.OK, ""));
          } else if (file) {
            applyAttrs(file.attrs, attrs);
            await sendFxp(statusPacket(msg.id, FX.OK, ""));
          } else {
            await sendFxp(statusPacket(msg.id, FX.NO_SUCH_FILE, "missing"));
          }
          continue;
        }
        if (msg.extName === "expand-path@openssh.com") {
          const p = er.text();
          const expanded =
            p === "~" ? "/home/ada" : p.startsWith("~/") ? `/home/ada/${p.slice(2)}` : p;
          await sendSingleName(msg.id, canonicalizePath(expanded));
          continue;
        }
        if (msg.extName === "copy-data") {
          const srcH = er.strView();
          const srcOff = er.u64();
          const len = er.u64();
          const dstH = er.strView();
          const dstOff = er.u64();
          const srcOpen = handles.get(srcH.byteLength >= 4 ? readU32(srcH, 0) : 0);
          const dstOpen = handles.get(dstH.byteLength >= 4 ? readU32(dstH, 0) : 0);
          const srcEntry = srcOpen ? buffers.get(srcOpen.path) : undefined;
          const dstEntry = dstOpen ? buffers.get(dstOpen.path) : undefined;
          if (!srcEntry || !dstEntry) {
            await sendFxp(statusPacket(msg.id, FX.FAILURE, "bad handle"));
          } else {
            const avail = Math.max(0, srcEntry.len - srcOff);
            const copyLen = len === 0 ? avail : Math.min(len, avail);
            const slice = srcEntry.buf.subarray(srcOff, srcOff + copyLen);
            const end = dstOff + slice.length;
            if (end > dstEntry.buf.length) {
              const grown = new Uint8Array(Math.max(end, dstEntry.buf.length * 2, 4096));
              if (dstEntry.len > 0) {
                grown.set(dstEntry.buf.subarray(0, dstEntry.len), 0);
              }
              dstEntry.buf = grown;
            }
            dstEntry.buf.set(slice, dstOff);
            if (end > dstEntry.len) {
              dstEntry.len = end;
            }
            if (dstOpen) {
              flushFile(dstOpen.path);
            }
            await sendFxp(statusPacket(msg.id, FX.OK, ""));
          }
          continue;
        }
        if (msg.extName === "limits@openssh.com") {
          const w = new Writer(41)
            .u32(0)
            .u8(FXP.EXTENDED_REPLY)
            .u32(msg.id)
            .u64BigInt(262_144n)
            .u64BigInt(261_120n)
            .u64BigInt(261_120n)
            .u64BigInt(1024n);
          w.u32At(0, w.length - 4);
          await sendFxp(w.bytes());
          continue;
        }
        await sendFxp(statusPacket(msg.id, FX.OP_UNSUPPORTED, "unsupported extension"));
        continue;
      }

      const handleId = msg.handle && msg.handle.byteLength >= 4 ? readU32(msg.handle, 0) : 0;
      if (msg.type === FXP.READDIR) {
        const dir = dirHandles.get(handleId);
        if (dir === undefined) {
          await sendFxp(statusPacket(msg.id, FX.FAILURE, "bad handle"));
        } else if (dir === null) {
          await sendFxp(statusPacket(msg.id, FX.EOF, "eof"));
        } else {
          dirHandles.set(handleId, null);
          const names = [...buffers].filter(([name]) => parentOf(name) === trimDir(dir));
          const w = new Writer(64).u32(0).u8(FXP.NAME).u32(msg.id).u32(names.length);
          for (const [name, entry] of names) {
            const base = name.slice(name.lastIndexOf("/") + 1);
            w.str(base).str(base);
            writeAttrs(w, { ...entry.attrs, size: entry.len });
          }
          w.u32At(0, w.length - 4);
          await sendFxp(w.bytes());
        }
        continue;
      }
      const open = handles.get(handleId);
      const path = open?.path;
      if (msg.type === FXP.FSTAT) {
        if (path === undefined) {
          await sendFxp(statusPacket(msg.id, FX.FAILURE, "bad handle"));
        } else {
          const attrs = attrsOf(path, true);
          if (!attrs) {
            await sendFxp(statusPacket(msg.id, FX.NO_SUCH_FILE, "missing"));
          } else {
            await sendAttrs(msg.id, attrs);
          }
        }
        continue;
      }
      if (msg.type === FXP.FSETSTAT) {
        const entry = path !== undefined ? buffers.get(path) : undefined;
        if (!entry || path === undefined) {
          await sendFxp(statusPacket(msg.id, FX.FAILURE, "bad handle"));
        } else {
          applyAttrs(entry.attrs, msg.attrs);
          if (msg.attrs?.size !== undefined && msg.attrs.size < entry.len) {
            entry.len = msg.attrs.size;
            flushFile(path);
          }
          await sendFxp(statusPacket(msg.id, FX.OK, ""));
        }
        continue;
      }
      if (
        msg.type === FXP.READ &&
        path !== undefined &&
        msg.offset !== undefined &&
        msg.len !== undefined
      ) {
        const entry = buffers.get(path);
        const fileLen = entry?.len ?? 0;
        if (!entry || msg.offset >= fileLen) {
          await sendFxp(statusPacket(msg.id, FX.EOF, "eof"));
          continue;
        }
        const data = entry.buf.subarray(msg.offset, Math.min(fileLen, msg.offset + msg.len));
        const w = new Writer(13 + data.length).u32(0).u8(FXP.DATA).u32(msg.id).str(data);
        w.u32At(0, w.length - 4);
        await sendFxp(w.bytes());
        continue;
      }
      if (
        msg.type === FXP.WRITE &&
        open &&
        path !== undefined &&
        msg.offset !== undefined &&
        msg.data
      ) {
        let entry = buffers.get(path);
        if (!entry) {
          entry = { buf: new Uint8Array(0), len: 0, attrs: { permissions: 0o10_0644 } };
          buffers.set(path, entry);
        }
        const writeAt = (open.flags & FXF_APPEND) !== 0 ? entry.len : msg.offset;
        const end = writeAt + msg.data.length;
        if (end > entry.buf.length) {
          const grown = new Uint8Array(Math.max(end, entry.buf.length * 2, 4096));
          if (entry.len > 0) {
            grown.set(entry.buf.subarray(0, entry.len), 0);
          }
          entry.buf = grown;
        }
        entry.buf.set(msg.data, writeAt);
        if (end > entry.len) {
          entry.len = end;
        }
        await sendFxp(statusPacket(msg.id, FX.OK, ""));
        continue;
      }
      if (msg.type === FXP.CLOSE && dirHandles.delete(handleId)) {
        await sendFxp(statusPacket(msg.id, FX.OK, ""));
        continue;
      }
      if (msg.type === FXP.CLOSE) {
        if (path !== undefined) {
          flushFile(path);
        }
        handles.delete(handleId);
        await sendFxp(statusPacket(msg.id, FX.OK, ""));
        continue;
      }
      await sendFxp(statusPacket(msg.id, FX.OP_UNSUPPORTED, "unsupported"));
    }
  } catch (error) {
    if (error instanceof SshError && /connection closed/.test(error.message)) {
      return;
    }
    throw error;
  } finally {
    for (const path of buffers.keys()) {
      flushFile(path);
    }
    framer.clear();
  }
}

function applyAttrs(target: SftpAttrs, patch?: SftpAttrs): void {
  if (!patch) {
    return;
  }
  if (patch.permissions !== undefined) {
    const fileType = (target.permissions ?? 0) & 0o17_0000;
    target.permissions =
      (patch.permissions & 0o17_0000) !== 0
        ? patch.permissions
        : fileType + (patch.permissions & 0o7777);
  }
  if (patch.uid !== undefined) {
    target.uid = patch.uid;
  }
  if (patch.gid !== undefined) {
    target.gid = patch.gid;
  }
  if (patch.atime !== undefined) {
    target.atime = patch.atime;
  }
  if (patch.mtime !== undefined) {
    target.mtime = patch.mtime;
  }
}

/** `dir` without trailing slashes; `.` and the empty path are the root of relative names. */
function trimDir(dir: string): string {
  const trimmed = dir.replace(/\/+$/, "");
  return trimmed === "." ? "" : trimmed === "" && dir.startsWith("/") ? "/" : trimmed;
}

/** Directory of a file path in the same form as {@link trimDir}. */
function parentOf(path: string): string {
  const at = path.lastIndexOf("/");
  return at < 0 ? "" : at === 0 ? "/" : path.slice(0, at);
}

/** Resolve `.` and `..` segments into a clean POSIX path. */
function canonicalizePath(path: string): string {
  const parts = path.split("/");
  const out: Array<string> = [];
  for (const part of parts) {
    if (!part || part === ".") {
      continue;
    }
    if (part === "..") {
      out.pop();
    } else {
      out.push(part);
    }
  }
  return `/${out.join("/")}`;
}
