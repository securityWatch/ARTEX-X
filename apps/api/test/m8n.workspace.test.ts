import { afterEach, describe, expect, it } from "vitest";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";

// M8n: global workspace file manager (mirrors server/workspace.go): list / read /
// preview / download / upload / write / mkdir / delete, confined to <dataDir>.

const tmpDirs: string[] = [];

function newDataDir(): string {
  const d = mkdtempSync(join(tmpdir(), "artex-x-m8n-"));
  tmpDirs.push(d);
  return d;
}

afterEach(() => {
  // temp dirs are left to the OS; nothing to close
});

function makeStubPool() {
  const settings = new Map<string, string>();
  const handle = async (text: string, params: unknown[]) => {
    const t = text.replace(/\s+/g, " ").trim();
    const empty = { rows: [], rowCount: 0 };
    if (t.startsWith("SELECT value FROM settings WHERE key = $1")) {
      const v = settings.get(String(params[0]));
      return v === undefined ? empty : { rows: [{ value: v }], rowCount: 1 };
    }
    if (t.startsWith("INSERT INTO settings(key, value)")) {
      const key = String(params[0]);
      const val = String(params[1]);
      if (t.includes("RETURNING key")) {
        if (settings.has(key)) return empty;
        settings.set(key, val);
        return { rows: [{ key }], rowCount: 1 };
      }
      settings.set(key, val);
      return { rows: [], rowCount: 1 };
    }
    return empty;
  };
  const pool = {
    query: (text: string, params: unknown[] = []) => handle(text, params),
    connect: () => ({ query: (text: string, params: unknown[] = []) => handle(text, params), release: () => {} }),
  };
  return pool as unknown as Db;
}

function makeConfig(dataDir: string): AppConfig {
  return {
    httpAddr: ":0",
    httpPort: 0,
    dataDir,
    skillDir: join(dataDir, "skills"),
    baseDir: join(dataDir, "base"),
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

async function withApp(
  dataDir: string,
  fn: (auth: Record<string, string>, inj: FastifyInstance["inject"], dir: string) => Promise<void>,
) {
  const app = await buildApp(makeConfig(dataDir), { pool: makeStubPool(), jwtKey });
  await app.ready();
  const init = await app.inject({ method: "POST", url: "/api/auth/init", payload: { password: "password123" } });
  const token = init.json().token as string;
  const auth = { authorization: `Bearer ${token}` };
  try {
    await fn(auth, app.inject.bind(app), dataDir);
  } finally {
    await app.close();
  }
}

function multipartBody(boundary: string, filename: string, content: string): Buffer {
  return Buffer.concat([
    Buffer.from(`--${boundary}\r\n`),
    Buffer.from(`Content-Disposition: form-data; name="file"; filename="${filename}"\r\n`),
    Buffer.from("Content-Type: text/plain\r\n\r\n"),
    Buffer.from(content),
    Buffer.from(`\r\n--${boundary}--\r\n`),
  ]);
}

describe("M8n workspace routes", () => {
  it("writes, lists, reads and reports binary/too-large", async () => {
    const dir = newDataDir();
    await withApp(dir, async (auth, inj) => {
      // empty root lists fine
      const root = await inj({ method: "GET", url: "/api/workspace/list", headers: auth });
      expect(root.statusCode).toBe(200);
      expect(root.json()).toEqual({ path: "", entries: [] });

      // write a text file (auto-creates parent dirs)
      const w = await inj({
        method: "POST",
        url: "/api/workspace/write",
        headers: auth,
        payload: { path: "notes/hello.txt", content: "hello world" },
      });
      expect(w.statusCode).toBe(200);
      expect(w.json()).toEqual({ ok: true, path: "notes/hello.txt" });

      // read it back inline
      const r = await inj({ method: "GET", url: "/api/workspace/read?path=notes/hello.txt", headers: auth });
      expect(r.statusCode).toBe(200);
      expect(r.json()).toMatchObject({ path: "notes/hello.txt", binary: false, content: "hello world" });

      // list root: notes dir first
      const listed = await inj({ method: "GET", url: "/api/workspace/list", headers: auth });
      expect(listed.json().entries).toHaveLength(1);
      expect(listed.json().entries[0]).toMatchObject({ name: "notes", dir: true });
      expect(typeof listed.json().entries[0].mtime).toBe("number");

      // binary file (NUL bytes) → binary:true, no content
      writeFileSync(join(dir, "blob.bin"), Buffer.from([0x00, 0x01, 0x02, 0xff]));
      const bin = await inj({ method: "GET", url: "/api/workspace/read?path=blob.bin", headers: auth });
      expect(bin.statusCode).toBe(200);
      expect(bin.json().binary).toBe(true);
      expect(bin.json().content).toBeUndefined();

      // oversize file → too_large:true
      writeFileSync(join(dir, "big.txt"), Buffer.alloc(2 * 1024 * 1024 + 10, 0x41));
      const big = await inj({ method: "GET", url: "/api/workspace/read?path=big.txt", headers: auth });
      expect(big.statusCode).toBe(200);
      expect(big.json().too_large).toBe(true);
      expect(big.json().binary).toBe(true);
    });
  });

  it("validates paths and confines traversal to the workspace root", async () => {
    const dir = newDataDir();
    await withApp(dir, async (auth, inj) => {
      // writing the root itself is rejected
      expect((await inj({ method: "POST", url: "/api/workspace/write", headers: auth, payload: { path: "", content: "x" } })).statusCode).toBe(400);
      expect((await inj({ method: "POST", url: "/api/workspace/mkdir", headers: auth, payload: { path: "." } })).statusCode).toBe(400);

      // reading a nonexistent file / dir mismatch
      expect((await inj({ method: "GET", url: "/api/workspace/read?path=nope.txt", headers: auth })).statusCode).toBe(404);
      mkdirSync(join(dir, "sub"));
      expect((await inj({ method: "GET", url: "/api/workspace/read?path=sub", headers: auth })).statusCode).toBe(400);
      expect((await inj({ method: "GET", url: "/api/workspace/list?path=missing", headers: auth })).statusCode).toBe(404);

      // traversal ".." collapses to the root and never escapes: it maps to
      // <root>/etc/hostname, which does not exist → 404 (the real /etc/hostname
      // is never served).
      const trav = await inj({ method: "GET", url: "/api/workspace/read?path=../../../../etc/hostname", headers: auth });
      expect(trav.statusCode).toBe(404);

      // writing "../escape.txt" lands inside the root, not above it
      const esc = await inj({ method: "POST", url: "/api/workspace/write", headers: auth, payload: { path: "../escape.txt", content: "x" } });
      expect(esc.statusCode).toBe(200);
      expect(esc.json().path).toBe("escape.txt");
      expect(existsSync(join(dir, "escape.txt"))).toBe(true);
      expect(existsSync(join(dir, "..", "escape.txt"))).toBe(false);
    });
  });

  it("downloads files and previews images (incl. session fallback)", async () => {
    const dir = newDataDir();
    writeFileSync(join(dir, "report.txt"), "downloaded-bytes");
    const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00]);
    writeFileSync(join(dir, "shot.png"), png);
    // session-portable screenshot used by reports
    mkdirSync(join(dir, "sessions", "s1", "findings", "screenshots"), { recursive: true });
    writeFileSync(join(dir, "sessions", "s1", "findings", "screenshots", "finding-1.png"), png);

    await withApp(dir, async (auth, inj) => {
      const dl = await inj({ method: "GET", url: "/api/workspace/download?path=report.txt", headers: auth });
      expect(dl.statusCode).toBe(200);
      expect(dl.headers["content-disposition"]).toContain("attachment");
      expect(dl.headers["content-disposition"]).toContain("report.txt");
      expect(dl.body).toBe("downloaded-bytes");

      // downloading a directory → 404
      expect((await inj({ method: "GET", url: "/api/workspace/download?path=.", headers: auth })).statusCode).toBe(404);

      const prev = await inj({ method: "GET", url: "/api/workspace/preview?path=shot.png", headers: auth });
      expect(prev.statusCode).toBe(200);
      expect(prev.headers["content-type"]).toContain("image/png");
      expect(prev.headers["content-disposition"]).toContain("inline");

      // non-image → 415
      expect((await inj({ method: "GET", url: "/api/workspace/preview?path=report.txt", headers: auth })).statusCode).toBe(415);

      // session fallback: the file only exists under sessions/*/findings/screenshots
      const fb = await inj({ method: "GET", url: "/api/workspace/preview?path=findings/screenshots/finding-1.png", headers: auth });
      expect(fb.statusCode).toBe(200);
      expect(fb.headers["content-type"]).toContain("image/png");
    });
  });

  it("uploads multipart files into a workspace directory", async () => {
    const dir = newDataDir();
    mkdirSync(join(dir, "uploads"));
    await withApp(dir, async (auth, inj) => {
      const boundary = "----artex-xBoundary";
      const up = await inj({
        method: "POST",
        url: "/api/workspace/upload?path=uploads",
        headers: { ...auth, "content-type": `multipart/form-data; boundary=${boundary}` },
        payload: multipartBody(boundary, "client.txt", "uploaded content"),
      });
      expect(up.statusCode).toBe(200);
      expect(up.json()).toEqual({ uploaded: 1 });
      expect(readFileSync(join(dir, "uploads", "client.txt"), "utf8")).toBe("uploaded content");

      // uploading to a missing dir → 400
      const miss = await inj({
        method: "POST",
        url: "/api/workspace/upload?path=nope",
        headers: { ...auth, "content-type": `multipart/form-data; boundary=${boundary}` },
        payload: multipartBody(boundary, "x.txt", "x"),
      });
      expect(miss.statusCode).toBe(400);
    });
  });

  it("creates and deletes files and directory trees", async () => {
    const dir = newDataDir();
    await withApp(dir, async (auth, inj) => {
      const mk = await inj({ method: "POST", url: "/api/workspace/mkdir", headers: auth, payload: { path: "a/b" } });
      expect(mk.statusCode).toBe(200);
      expect(statSync(join(dir, "a", "b")).isDirectory()).toBe(true);

      writeFileSync(join(dir, "a", "b", "f.txt"), "x");

      // delete the whole "a" tree
      const del = await inj({ method: "DELETE", url: "/api/workspace/delete?path=a", headers: auth });
      expect(del.statusCode).toBe(200);
      expect(del.json()).toEqual({ ok: true });
      expect(existsSync(join(dir, "a"))).toBe(false);

      // deleting the root is refused; deleting a missing path is 404
      expect((await inj({ method: "DELETE", url: "/api/workspace/delete?path=", headers: auth })).statusCode).toBe(400);
      expect((await inj({ method: "DELETE", url: "/api/workspace/delete?path=ghost", headers: auth })).statusCode).toBe(404);
    });
  });
});
