import { promises as fsp, createReadStream } from "node:fs";
import type { Dirent } from "node:fs";
import * as path from "node:path";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import type { AppConfig } from "../config.js";
import { getTask } from "../db/tasks.js";
import { exploration } from "../db/exploration.js";
import { writeErr, writeJSON } from "../http.js";

// Per-task workspace file surface (mirrors server/task_files.go). Files live
// under <dataDir>/tasks/<id>. All access is confined to that root: traversal,
// absolute paths, backslashes, drive letters and NUL bytes are rejected up
// front, and symlinks are never followed.

export interface TaskFilesDeps {
  pool: Db;
  config: AppConfig;
}

const MAX_TASK_FILES = 2000;
const MAX_READ_BYTES = 2 * 1024 * 1024;

function pathId(v: string | undefined): number | null {
  const n = Number.parseInt(v ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function idParam(req: FastifyRequest): number | null {
  return pathId((req.params as { id?: string }).id);
}

/** Rejects nonportable/traversal paths instead of silently cleaning them. */
function taskFilePath(raw: string): string | null {
  if (raw === "") return ".";
  if (raw.includes("\\") || raw.includes(":") || raw.includes("\u0000")) return null;
  if (raw.startsWith("/")) return null;
  for (const seg of raw.split("/")) {
    if (seg === "" || seg === "." || seg === "..") return null;
  }
  return raw;
}

function taskRoot(config: AppConfig, id: number): string {
  return path.join(config.dataDir, "tasks", String(id));
}

/** Resolves rel under root and asserts the result stays inside root. */
function resolveWithin(root: string, rel: string): string | null {
  const abs = path.resolve(root, rel);
  const prefix = root.endsWith(path.sep) ? root : root + path.sep;
  if (abs !== root && !abs.startsWith(prefix)) return null;
  return abs;
}

interface TaskFileEntry {
  name: string;
  path: string;
  dir: boolean;
  size: number;
  mtime: number;
  symlink: boolean;
  intent_id?: number;
  intent_title?: string;
  intent_state?: string;
}

function baseEntry(rel: string, info: { isDirectory(): boolean; isSymbolicLink(): boolean; size: number; mtimeMs: number }): TaskFileEntry {
  return {
    name: path.posix.basename(rel),
    path: rel,
    dir: info.isDirectory(),
    size: info.size,
    mtime: Math.floor(info.mtimeMs),
    symlink: info.isSymbolicLink(),
  };
}

function isNotExist(err: unknown): boolean {
  return (err as NodeJS.ErrnoException)?.code === "ENOENT";
}

export function taskFilesRoutes(app: FastifyInstance, deps: TaskFilesDeps): void {
  const { pool, config } = deps;

  async function resolveTask(req: FastifyRequest, reply: FastifyReply) {
    const id = idParam(req);
    if (id === null) {
      writeErr(reply, 400, "invalid id");
      return null;
    }
    const t = await getTask(pool, id);
    if (!t) {
      writeErr(reply, 404, "task not found");
      return null;
    }
    const rel = taskFilePath((req.query as { path?: string }).path ?? "");
    if (rel === null) {
      writeErr(reply, 403, "taskFiles.invalidPath");
      return null;
    }
    return { t, id, rel, root: taskRoot(config, id) };
  }

  // --- listing -------------------------------------------------------------
  app.get("/api/tasks/:id/files", async (req: FastifyRequest, reply: FastifyReply) => {
    const ctx = await resolveTask(req, reply);
    if (!ctx) return;
    const out = { path: ctx.rel === "." ? "" : ctx.rel, entries: [] as TaskFileEntry[], total: 0, size: 0, truncated: false, missing: false };
    const abs = resolveWithin(ctx.root, ctx.rel);
    if (abs === null) return writeErr(reply, 403, "taskFiles.invalidPath");
    let st;
    try {
      st = await fsp.lstat(abs);
    } catch (err) {
      if (isNotExist(err) && ctx.rel === ".") {
        out.missing = true;
        return writeJSON(reply, 200, out);
      }
      return writeErr(reply, 404, "taskFiles.unavailable");
    }
    if (!st.isDirectory()) return writeErr(reply, 400, "taskFiles.notDirectory");
    let dirents: Dirent[];
    try {
      dirents = await fsp.readdir(abs, { withFileTypes: true });
    } catch (err) {
      return writeErr(reply, isNotExist(err) ? 404 : 403, "taskFiles.unavailable");
    }
    const store = exploration(pool, ctx.t.explorationId);
    for (const d of dirents) {
      const rel = path.posix.join(ctx.rel === "." ? "" : ctx.rel, d.name) || d.name;
      let info;
      try {
        info = await fsp.lstat(path.join(abs, d.name));
      } catch {
        continue;
      }
      const entry = baseEntry(rel, info);
      if (ctx.rel === "." && entry.dir && /^i\d+$/.test(d.name)) {
        const gid = Number.parseInt(d.name.slice(1), 10);
        if (Number.isFinite(gid)) {
          const node = await store.getNode(gid);
          if (node && node.kind === "intent") {
            const p = (node.payload ?? {}) as Record<string, unknown>;
            entry.intent_id = gid;
            entry.intent_state = node.state;
            entry.intent_title =
              (typeof p.summary === "string" && p.summary) ||
              (typeof p.title === "string" && p.title) ||
              "";
          }
        }
      }
      out.entries.push(entry);
    }
    out.entries.sort((a, b) => (a.dir !== b.dir ? (a.dir ? -1 : 1) : a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    out.total = out.entries.length;
    out.size = out.entries.reduce((s, e) => s + e.size, 0);
    return writeJSON(reply, 200, out);
  });

  // --- all (bounded recent scan) ------------------------------------------
  app.get("/api/tasks/:id/files/all", async (req: FastifyRequest, reply: FastifyReply) => {
    const ctx = await resolveTask(req, reply);
    if (!ctx) return;
    let rootStat;
    try {
      rootStat = await fsp.lstat(ctx.root);
    } catch (err) {
      if (isNotExist(err)) return writeJSON(reply, 200, { path: "", entries: [], total: 0, size: 0, truncated: false, missing: true });
      return writeErr(reply, 403, "taskFiles.unavailable");
    }
    if (!rootStat.isDirectory()) return writeErr(reply, 400, "taskFiles.notDirectory");
    const all: TaskFileEntry[] = [];
    let total = 0;
    let size = 0;
    async function walk(dir: string, rel: string): Promise<void> {
      let dirents: Dirent[];
      try {
        dirents = await fsp.readdir(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const d of dirents) {
        const abs = path.join(dir, d.name);
        const r = path.posix.join(rel, d.name);
        let info;
        try {
          info = await fsp.lstat(abs);
        } catch {
          continue;
        }
        if (info.isSymbolicLink()) continue;
        if (info.isDirectory()) {
          await walk(abs, r);
        } else if (info.isFile()) {
          total++;
          size += info.size;
          all.push(baseEntry(r, info));
        }
      }
    }
    await walk(ctx.root, "");
    all.sort((a, b) => (b.mtime > a.mtime ? 1 : b.mtime < a.mtime ? -1 : a.path < b.path ? -1 : 1));
    const entries = all.slice(0, MAX_TASK_FILES);
    return writeJSON(reply, 200, { path: "", entries, total, size, truncated: total > MAX_TASK_FILES, missing: false });
  });

  // --- serve single file (read / download / preview) ----------------------
  async function serve(req: FastifyRequest, reply: FastifyReply, as: "read" | "download" | "preview") {
    const ctx = await resolveTask(req, reply);
    if (!ctx) return;
    if (ctx.rel === ".") return writeErr(reply, 400, "taskFiles.notFile");
    const abs = resolveWithin(ctx.root, ctx.rel);
    if (abs === null) return writeErr(reply, 403, "taskFiles.invalidPath");
    let st;
    try {
      st = await fsp.lstat(abs);
    } catch (err) {
      return writeErr(reply, isNotExist(err) ? 404 : 403, "taskFiles.unavailable");
    }
    if (st.isSymbolicLink()) return writeErr(reply, 403, "taskFiles.denied");
    if (!st.isFile()) return writeErr(reply, 400, "taskFiles.notFile");
    const baseName = path.posix.basename(ctx.rel);
    if (as === "read") {
      if (st.size > MAX_READ_BYTES) return writeErr(reply, 413, "taskFiles.tooLarge");
      let buf: Buffer;
      try {
        buf = await fsp.readFile(abs);
      } catch {
        return writeErr(reply, 403, "taskFiles.unavailable");
      }
      reply.header("X-Content-Type-Options", "nosniff");
      reply.header("Cache-Control", "no-store");
      return reply.type("text/plain; charset=utf-8").send(buf);
    }
    if (as === "preview") {
      const types: Record<string, string> = { ".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp", ".gif": "image/gif" };
      const want = types[path.extname(ctx.rel).toLowerCase()] ?? "";
      if (want === "") return writeErr(reply, 415, "taskFiles.notImage");
      reply.header("X-Content-Type-Options", "nosniff");
      reply.header("Cache-Control", "no-store");
      reply.header("Content-Disposition", `inline; filename="${baseName.replace(/"/g, "")}"`);
      return reply.type(want).send(createReadStream(abs));
    }
    reply.header("X-Content-Type-Options", "nosniff");
    reply.header("Cache-Control", "no-store");
    reply.header("Content-Disposition", `attachment; filename="${baseName.replace(/"/g, "")}"`);
    reply.header("Content-Length", st.size);
    return reply.type("application/octet-stream").send(createReadStream(abs));
  }

  app.get("/api/tasks/:id/files/read", (req, reply) => serve(req, reply, "read"));
  app.get("/api/tasks/:id/files/download", (req, reply) => serve(req, reply, "download"));
  app.get("/api/tasks/:id/files/preview", (req, reply) => serve(req, reply, "preview"));

  // --- archive (zip of a directory subtree) -------------------------------
  app.get("/api/tasks/:id/files/archive", async (req: FastifyRequest, reply: FastifyReply) => {
    const ctx = await resolveTask(req, reply);
    if (!ctx) return;
    const abs = resolveWithin(ctx.root, ctx.rel);
    if (abs === null) return writeErr(reply, 403, "taskFiles.invalidPath");
    let st;
    try {
      st = await fsp.lstat(abs);
    } catch (err) {
      return writeErr(reply, isNotExist(err) ? 404 : 403, "taskFiles.unavailable");
    }
    if (!st.isDirectory()) return writeErr(reply, 400, "taskFiles.notDirectory");
    const files: { name: string; data: Buffer; mtime: number }[] = [];
    async function collect(dir: string, rel: string): Promise<void> {
      let dirents: Dirent[];
      try {
        dirents = await fsp.readdir(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const d of dirents) {
        if (taskFilePath(d.name) === null) continue;
        const a = path.join(dir, d.name);
        const r = rel === "" ? d.name : `${rel}/${d.name}`;
        let info;
        try {
          info = await fsp.lstat(a);
        } catch {
          continue;
        }
        if (info.isSymbolicLink()) continue;
        if (info.isDirectory()) await collect(a, r);
        else if (info.isFile()) {
          try {
            files.push({ name: r, data: await fsp.readFile(a), mtime: info.mtimeMs });
          } catch {
            /* skip unreadable file */
          }
        }
      }
    }
    await collect(abs, "");
    const label = ctx.rel === "." ? `task-${ctx.id}` : path.posix.basename(ctx.rel);
    const buf = buildStoredZip(files);
    reply.header("X-Content-Type-Options", "nosniff");
    reply.header("Cache-Control", "no-store");
    reply.header("Content-Disposition", `attachment; filename="${label.replace(/"/g, "")}.zip"`);
    return reply.type("application/zip").send(buf);
  });
}

// --- minimal STORE (uncompressed) ZIP writer ------------------------------
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    const byte = buf[i] ?? 0;
    c = (CRC_TABLE[(c ^ byte) & 0xff] ?? 0) ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function dosDateTime(ms: number): { time: number; date: number } {
  const d = new Date(Number.isFinite(ms) ? ms : Date.now());
  const time = (d.getHours() << 11) | (d.getMinutes() << 5) | Math.floor(d.getSeconds() / 2);
  const date = ((d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
  return { time: time & 0xffff, date: date & 0xffff };
}

function buildStoredZip(entries: { name: string; data: Buffer; mtime: number }[]): Buffer {
  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;
  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, "utf8");
    const crc = crc32(e.data);
    const { time, date } = dosDateTime(e.mtime);
    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4); // version needed
    lh.writeUInt16LE(0x0800, 6); // UTF-8 flag
    lh.writeUInt16LE(0, 8); // method STORE
    lh.writeUInt16LE(time, 10);
    lh.writeUInt16LE(date, 12);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(e.data.length, 18);
    lh.writeUInt32LE(e.data.length, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    lh.writeUInt16LE(0, 28);
    localParts.push(lh, nameBuf, e.data);

    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4); // version made by
    ch.writeUInt16LE(20, 6); // version needed
    ch.writeUInt16LE(0x0800, 8);
    ch.writeUInt16LE(0, 10);
    ch.writeUInt16LE(time, 12);
    ch.writeUInt16LE(date, 14);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(e.data.length, 20);
    ch.writeUInt32LE(e.data.length, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt16LE(0, 30); // extra len
    ch.writeUInt16LE(0, 32); // comment len
    ch.writeUInt16LE(0, 34); // disk start
    ch.writeUInt16LE(0, 36); // internal attrs
    ch.writeUInt32LE(0, 38); // external attrs
    ch.writeUInt32LE(offset, 42);
    centralParts.push(ch, nameBuf);

    offset += lh.length + nameBuf.length + e.data.length;
  }
  const central = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(central.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);
  return Buffer.concat([...localParts, central, eocd]);
}
