import { promises as fsp, createReadStream, createWriteStream } from "node:fs";
import { pipeline } from "node:stream/promises";
import * as path from "node:path";
import { isUtf8 } from "node:buffer";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import type { AppConfig } from "../config.js";
import { getBool } from "../db/settings.js";
import { writeErr, writeJSON } from "../http.js";

// Global workspace file manager (mirrors server/workspace.go). The workspace root
// is <dataDir>, where agents write artifacts (tasks/, sessions/, findings/…). Every
// path climbs are neutralised: a rooted copy is cleaned so ".." can never escape
// the root. All routes sit behind auth (registered after the JWT hook).

export interface WorkspaceDeps {
  config: AppConfig;
  pool: Db;
}

const MAX_WORKSPACE_READ = 2 << 20; // 2 MiB inline cap; larger files download instead
const SETTING_SCREENSHOT_TIMESTAMP = "browser_screenshot_timestamp_enabled";

interface WsEntry {
  name: string;
  path: string;
  dir: boolean;
  size: number;
  mtime: number; // unix millis
}

/** Resolves a user path to an absolute path inside the workspace root, or null. */
function wsResolve(config: AppConfig, raw: string): string | null {
  const base = path.resolve(config.dataDir);
  const trimmed = raw.trim();
  const rel = trimmed.startsWith("/") ? trimmed.slice(1) : trimmed;
  // Clean a rooted copy so ".." collapses instead of climbing above "/", then
  // resolve under base ("." prefix keeps it relative so it can never escape).
  const clean = path.posix.normalize("/" + rel);
  const abs = path.resolve(base, "." + clean);
  if (abs !== base && !abs.startsWith(base + path.sep)) return null;
  return abs;
}

/** Renders an absolute path back as a workspace-relative path (forward slashes). */
function wsRel(config: AppConfig, abs: string): string {
  const base = path.resolve(config.dataDir);
  const rel = path.relative(base, abs);
  if (rel === "" || rel === ".") return "";
  return rel.split(path.sep).join("/");
}

function sanitizeFilename(name: string): string {
  return name.replace(/["\\\n\r]/g, "");
}

function setFileDisposition(kind: string, name: string): string {
  const safe = sanitizeFilename(name);
  const encoded = encodeURIComponent(name).replace(/['()]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  return `${kind}; filename="${safe}"; filename*=UTF-8''${encoded}`;
}

/** report screenshots use CST (+08:00) labels regardless of container TZ. */
function reportScreenshotTimestamp(d: Date): string {
  const cst = new Date(d.getTime() + 8 * 60 * 60 * 1000);
  const p = (n: number, w = 2) => String(n).padStart(w, "0");
  return (
    `${cst.getUTCFullYear()}-${p(cst.getUTCMonth() + 1)}-${p(cst.getUTCDate())} ` +
    `${p(cst.getUTCHours())}:${p(cst.getUTCMinutes())}:${p(cst.getUTCSeconds())}`
  );
}

function isNotExist(err: unknown): boolean {
  return (err as NodeJS.ErrnoException)?.code === "ENOENT";
}

/** Mirrors writeTextFile: inline text when safe, else {binary}/{too_large}. */
async function writeTextFile(
  reply: FastifyReply,
  relPath: string,
  abs: string,
  size: number,
): Promise<void> {
  const result: Record<string, unknown> = { path: relPath, size, binary: false };
  if (size > MAX_WORKSPACE_READ) {
    result.too_large = true;
    result.binary = true;
    return writeJSON(reply, 200, result);
  }
  let data: Buffer;
  try {
    const fh = await fsp.open(abs, "r");
    try {
      const buf = Buffer.alloc(MAX_WORKSPACE_READ + 1);
      const { bytesRead } = await fh.read(buf, 0, MAX_WORKSPACE_READ + 1, 0);
      data = buf.subarray(0, bytesRead);
    } finally {
      await fh.close();
    }
  } catch {
    return writeErr(reply, 500, "taskFiles.failed");
  }
  result.size = data.length;
  if (data.length > MAX_WORKSPACE_READ) {
    result.too_large = true;
    result.binary = true;
  } else if (data.includes(0) || !isUtf8(data)) {
    result.binary = true;
  } else {
    result.content = data.toString("utf8");
  }
  return writeJSON(reply, 200, result);
}

const CONTENT_TYPES: Record<string, string> = {
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".gif": "image/gif",
};

export function workspaceRoutes(app: FastifyInstance, deps: WorkspaceDeps): void {
  const { config, pool } = deps;

  // GET /api/workspace/list?path=<rel>
  app.get("/api/workspace/list", async (req: FastifyRequest, reply: FastifyReply) => {
    const abs = wsResolve(config, (req.query as { path?: string }).path ?? "");
    if (abs === null) return writeErr(reply, 400, "非法路径");
    let st;
    try {
      st = await fsp.stat(abs);
    } catch {
      return writeErr(reply, 404, "路径不存在");
    }
    if (!st.isDirectory()) return writeErr(reply, 400, "不是目录");
    let dirents;
    try {
      dirents = await fsp.readdir(abs, { withFileTypes: true });
    } catch (e) {
      return writeErr(reply, 500, (e as Error).message);
    }
    const out: WsEntry[] = [];
    for (const d of dirents) {
      let info;
      try {
        info = await fsp.stat(path.join(abs, d.name));
      } catch {
        continue;
      }
      out.push({
        name: d.name,
        path: wsRel(config, path.join(abs, d.name)),
        dir: info.isDirectory(),
        size: info.size,
        mtime: Math.floor(info.mtimeMs),
      });
    }
    out.sort((a, b) => {
      if (a.dir !== b.dir) return a.dir ? -1 : 1;
      return a.name.toLowerCase() < b.name.toLowerCase() ? -1 : a.name.toLowerCase() > b.name.toLowerCase() ? 1 : 0;
    });
    return writeJSON(reply, 200, { path: wsRel(config, abs), entries: out });
  });

  // GET /api/workspace/read?path=<rel>
  app.get("/api/workspace/read", async (req: FastifyRequest, reply: FastifyReply) => {
    const abs = wsResolve(config, (req.query as { path?: string }).path ?? "");
    if (abs === null) return writeErr(reply, 400, "非法路径");
    let st;
    try {
      st = await fsp.stat(abs);
    } catch {
      return writeErr(reply, 404, "文件不存在");
    }
    if (st.isDirectory()) return writeErr(reply, 400, "是目录，不能作为文件读取");
    return writeTextFile(reply, wsRel(config, abs), abs, st.size);
  });

  // POST /api/workspace/write {path, content}
  app.post("/api/workspace/write", async (req: FastifyRequest, reply: FastifyReply) => {
    const body = req.body;
    const in_ = body && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>) : {};
    const rel = typeof in_.path === "string" ? in_.path : "";
    const content = typeof in_.content === "string" ? in_.content : "";
    const abs = wsResolve(config, rel);
    if (abs === null || abs === path.resolve(config.dataDir)) return writeErr(reply, 400, "非法路径");
    try {
      const st = await fsp.stat(abs);
      if (st.isDirectory()) return writeErr(reply, 400, "目标是目录");
    } catch {
      /* does not exist yet */
    }
    try {
      await fsp.mkdir(path.dirname(abs), { recursive: true });
      await fsp.writeFile(abs, content, "utf8");
    } catch (e) {
      return writeErr(reply, 500, (e as Error).message);
    }
    return writeJSON(reply, 200, { ok: true, path: wsRel(config, abs) });
  });

  // POST /api/workspace/mkdir {path}
  app.post("/api/workspace/mkdir", async (req: FastifyRequest, reply: FastifyReply) => {
    const body = req.body;
    const in_ = body && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>) : {};
    const rel = typeof in_.path === "string" ? in_.path : "";
    const abs = wsResolve(config, rel);
    if (abs === null || abs === path.resolve(config.dataDir)) return writeErr(reply, 400, "非法路径");
    try {
      await fsp.mkdir(abs, { recursive: true });
    } catch (e) {
      return writeErr(reply, 500, (e as Error).message);
    }
    return writeJSON(reply, 200, { ok: true, path: wsRel(config, abs) });
  });

  // DELETE /api/workspace/delete?path=<rel>
  app.delete("/api/workspace/delete", async (req: FastifyRequest, reply: FastifyReply) => {
    const abs = wsResolve(config, (req.query as { path?: string }).path ?? "");
    if (abs === null) return writeErr(reply, 400, "非法路径");
    if (abs === path.resolve(config.dataDir)) return writeErr(reply, 400, "不能删除工作区根目录");
    try {
      await fsp.stat(abs);
    } catch {
      return writeErr(reply, 404, "路径不存在");
    }
    try {
      await fsp.rm(abs, { recursive: true, force: true });
    } catch (e) {
      return writeErr(reply, 500, (e as Error).message);
    }
    return writeJSON(reply, 200, { ok: true });
  });

  // GET /api/workspace/download?path=<rel>
  app.get("/api/workspace/download", async (req: FastifyRequest, reply: FastifyReply) => {
    const abs = wsResolve(config, (req.query as { path?: string }).path ?? "");
    if (abs === null) return writeErr(reply, 400, "非法路径");
    let st;
    try {
      st = await fsp.stat(abs);
    } catch {
      return writeErr(reply, 404, "文件不存在");
    }
    if (st.isDirectory()) return writeErr(reply, 404, "文件不存在");
    reply.header("X-Content-Type-Options", "nosniff");
    reply.header("Content-Disposition", setFileDisposition("attachment", path.basename(abs)));
    reply.header("Content-Length", st.size);
    return reply.type("application/octet-stream").send(createReadStream(abs));
  });

  // GET /api/workspace/preview?path=<rel> — inline image for report Markdown.
  app.get("/api/workspace/preview", async (req: FastifyRequest, reply: FastifyReply) => {
    const rawPath = ((req.query as { path?: string }).path ?? "").trim();
    let abs = wsResolve(config, rawPath);
    let ok = abs !== null;
    if (path.isAbsolute(rawPath)) {
      const base = path.resolve(config.dataDir);
      const candidate = path.normalize(rawPath);
      ok = candidate === base || candidate.startsWith(base + path.sep);
      if (ok) abs = candidate;
    }
    if (!ok || abs === null) return writeErr(reply, 400, "非法路径");
    let st;
    try {
      st = await fsp.stat(abs);
    } catch {
      st = null;
    }
    if ((!st || st.isDirectory()) && !path.isAbsolute(rawPath)) {
      const fallback = await findSessionPreview(config, rawPath);
      if (fallback) {
        abs = fallback;
        try {
          st = await fsp.stat(abs);
        } catch {
          st = null;
        }
      }
    }
    if (!st || st.isDirectory()) return writeErr(reply, 404, "文件不存在");
    const ext = path.extname(abs).toLowerCase();
    if (!CONTENT_TYPES[ext]) return writeErr(reply, 415, "仅支持图片预览");
    if (await getBool(pool, SETTING_SCREENSHOT_TIMESTAMP, false)) {
      const rawRel = rawPath.replace(/^\/+/, "").split(path.sep).join("/");
      const rel = wsRel(config, abs);
      if (
        rawRel.startsWith("findings/screenshots/") ||
        rel.startsWith("findings/screenshots/") ||
        rel.includes("/findings/screenshots/")
      ) {
        reply.header("X-Report-Screenshot-Timestamp", reportScreenshotTimestamp(st.mtime));
      }
    }
    reply.header("X-Content-Type-Options", "nosniff");
    reply.header("Content-Disposition", `inline; filename="${sanitizeFilename(path.basename(abs))}"`);
    return reply.type(CONTENT_TYPES[ext]!).send(createReadStream(abs));
  });

  // POST /api/workspace/upload?path=<dir> — multipart "file" fields (one or more).
  app.post("/api/workspace/upload", async (req: FastifyRequest, reply: FastifyReply) => {
    const dirAbs = wsResolve(config, (req.query as { path?: string }).path ?? "");
    if (dirAbs === null) return writeErr(reply, 400, "非法路径");
    let st;
    try {
      st = await fsp.stat(dirAbs);
    } catch {
      return writeErr(reply, 400, "目标目录不存在");
    }
    if (!st.isDirectory()) return writeErr(reply, 400, "目标目录不存在");
    let saved = 0;
    try {
      for await (const part of req.files()) {
        if (part.fieldname !== "file") {
          part.file.resume();
          continue;
        }
        const name = path.basename(part.filename ?? "");
        if (name === "" || name === "." || name === "..") {
          part.file.resume();
          continue;
        }
        const dest = path.join(dirAbs, name);
        await pipeline(part.file, createWriteStream(dest));
        saved += 1;
      }
    } catch (e) {
      return writeErr(reply, 400, "解析上传失败或超出大小限制：" + (e as Error).message);
    }
    if (saved === 0) return writeErr(reply, 400, "缺少上传文件(表单字段 file)");
    return writeJSON(reply, 200, { uploaded: saved });
  });
}

/** Resolves a portable findings/screenshots path in the newest session dir. */
async function findSessionPreview(config: AppConfig, rawPath: string): Promise<string | null> {
  const rel = path.normalize(rawPath.replace(/^\/+/, ""));
  const prefix = "findings" + path.sep + "screenshots" + path.sep;
  if (rel === "." || !rel.startsWith(prefix) || rel.includes(".." + path.sep)) return null;
  const base = path.join(path.resolve(config.dataDir), "sessions");
  let sessionDirs: string[];
  try {
    sessionDirs = await fsp.readdir(base);
  } catch {
    return null;
  }
  let newest: string | null = null;
  let newestTime = 0;
  for (const sd of sessionDirs) {
    const candidate = path.join(base, sd, rel);
    try {
      const info = await fsp.stat(candidate);
      if (info.isDirectory()) continue;
      const t = info.mtimeMs;
      if (newest === null || t > newestTime) {
        newest = candidate;
        newestTime = t;
      }
    } catch {
      continue;
    }
  }
  return newest;
}
