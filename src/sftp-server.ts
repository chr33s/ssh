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
  FXF_READ,
  FXF_TRUNC,
  FXF_WRITE,
  FXP,
  FxpFramer,
  parseFxp,
  statusPacket,
  writeAttrs,
} from "./sftp.ts";
import type { Fxp } from "./sftp.ts";

type GrowableFile = {
  buf: Uint8Array<ArrayBuffer>;
  len: number;
};

/** In-memory SFTP v3 responder for loopback tests. Not part of the production client entrypoint. */
export async function runSftpServer(
  conn: Conn,
  theirId: number,
  theirWindow: number,
  theirPacket: number,
  files: Map<string, Uint8Array>,
  kex?: KexState,
): Promise<void> {
  const handles = new Map<number, string>();
  // Directory handles: the directory path, or null once its one READDIR batch was sent.
  const dirHandles = new Map<number, string | null>();
  const buffers = new Map<string, GrowableFile>();
  for (const [path, bytes] of files) {
    const copy = new Uint8Array(bytes.length);
    copy.set(bytes);
    buffers.set(path, { buf: copy, len: copy.length });
  }
  const flushFile = (path: string) => {
    const entry = buffers.get(path);
    if (entry) {
      files.set(path, entry.buf.subarray(0, entry.len).slice());
    }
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
        await sendFxp(frameBody(new Writer(5).u8(FXP.VERSION).u32(3).bytes()));
        continue;
      }
      if (msg.type === FXP.OPEN && msg.path !== undefined && msg.flags !== undefined) {
        const flags = msg.flags;
        if ((flags & FXF_READ) === 0 && (flags & FXF_WRITE) === 0) {
          await sendFxp(statusPacket(msg.id, FX.FAILURE, "bad flags"));
          continue;
        }
        if ((flags & FXF_WRITE) !== 0) {
          if (!buffers.has(msg.path) || (flags & FXF_TRUNC) !== 0) {
            buffers.set(msg.path, { buf: new Uint8Array(0), len: 0 });
            files.set(msg.path, new Uint8Array(0));
          }
        } else if (!buffers.has(msg.path)) {
          await sendFxp(statusPacket(msg.id, FX.NO_SUCH_FILE, "missing"));
          continue;
        }
        const id = nextHandle++;
        handles.set(id, msg.path);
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
            writeAttrs(w, { size: entry.len, permissions: 0o10_0644 });
          }
          w.u32At(0, w.length - 4);
          await sendFxp(w.bytes());
        }
        continue;
      }
      const path = handles.get(handleId);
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
      if (msg.type === FXP.WRITE && path !== undefined && msg.offset !== undefined && msg.data) {
        let entry = buffers.get(path);
        if (!entry) {
          entry = { buf: new Uint8Array(0), len: 0 };
          buffers.set(path, entry);
        }
        const end = msg.offset + msg.data.length;
        if (end > entry.buf.length) {
          const grown = new Uint8Array(Math.max(end, entry.buf.length * 2, 4096));
          if (entry.len > 0) {
            grown.set(entry.buf.subarray(0, entry.len), 0);
          }
          entry.buf = grown;
        }
        entry.buf.set(msg.data, msg.offset);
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
      await sendFxp(statusPacket(msg.id, FX.FAILURE, "unsupported"));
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
