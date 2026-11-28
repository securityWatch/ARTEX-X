import { describe, expect, it } from "vitest";
import { createServer, type Server } from "node:http";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";

// M8g: request repeater (POST /api/repeater/send). Validation runs without a DB;
// the success/error paths send real requests to a loopback echo server, which
// requires the ARTEX_X_REPEATER_ALLOW_LOCAL guard to be lifted for the request.

function makeStubPool() {
  const settings = new Map<string, string>();
  const handle = async (text: string, params: unknown[]) => {
    const t = text.replace(/\s+/g, " ").trim();
    const empty = { rows: [], rowCount: 0 };
    if (t.startsWith("SELECT value FROM settings WHERE key = $1")) {
      const v = settings.get(String(params[0]));
      return { rows: v === undefined ? [] : [{ value: v }], rowCount: v === undefined ? 0 : 1 };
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
    if (t.includes("FROM agents WHERE key=$1")) return empty;
    return empty;
  };
  const pool = {
    query: (text: string, params: unknown[] = []) => handle(text, params),
    connect: () => ({ query: (text: string, params: unknown[] = []) => handle(text, params), release: () => {} }),
  };
  return pool as unknown as Db;
}

function makeConfig(): AppConfig {
  return {
    httpAddr: ":0",
    httpPort: 0,
    dataDir: "/tmp/artex-x-m8g-data",
    skillDir: "/tmp/artex-x-m8g-skills",
    baseDir: "/tmp/artex-x-m8g-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

function startEcho(): Promise<{ server: Server; port: number }> {
  return new Promise((resolve) => {
    const server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        res.statusCode = 200;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ method: req.method, body: Buffer.concat(chunks).toString("utf8"), path: req.url }));
      });
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      resolve({ server, port });
    });
  });
}

describe("M8g repeater routes", () => {
  async function withApp(fn: (auth: Record<string, string>, inj: FastifyInstance["inject"]) => Promise<void>) {
    const app = await buildApp(makeConfig(), { pool: makeStubPool(), jwtKey });
    await app.ready();
    const init = await app.inject({ method: "POST", url: "/api/auth/init", payload: { password: "password123" } });
    const token = init.json().token as string;
    const auth = { authorization: `Bearer ${token}` };
    try {
      await fn(auth, app.inject.bind(app));
    } finally {
      await app.close();
    }
  }

  it("validates the request before sending", async () => {
    delete process.env.ARTEX_X_REPEATER_ALLOW_LOCAL;
    await withApp(async (auth, inj) => {
      const badMethod = await inj({ method: "POST", url: "/api/repeater/send", headers: auth, payload: { method: "TRACE", url: "http://example.com/" } });
      expect(badMethod.statusCode).toBe(400);
      expect(badMethod.json().error).toBe("不支持的 HTTP 方法");

      const badVer = await inj({ method: "POST", url: "/api/repeater/send", headers: auth, payload: { url: "http://example.com/", http_version: "HTTP/3" } });
      expect(badVer.statusCode).toBe(400);
      expect(badVer.json().error).toBe("当前支持 HTTP/1.1 和 HTTP/2.0");

      const noUrl = await inj({ method: "POST", url: "/api/repeater/send", headers: auth, payload: { method: "GET" } });
      expect(noUrl.statusCode).toBe(400);
      expect(noUrl.json().error).toBe("url 必填");

      const relUrl = await inj({ method: "POST", url: "/api/repeater/send", headers: auth, payload: { url: "example.com" } });
      expect(relUrl.statusCode).toBe(400);
      expect(relUrl.json().error).toBe("仅支持绝对 http/https URL");

      const loopback = await inj({ method: "POST", url: "/api/repeater/send", headers: auth, payload: { url: "http://127.0.0.1:9/" } });
      expect(loopback.statusCode).toBe(400);
      expect(loopback.json().error).toContain("拒绝访问本机");
    });
  });

  it("sends the request to an allowed local target", async () => {
    const { server, port } = await startEcho();
    process.env.ARTEX_X_REPEATER_ALLOW_LOCAL = "1";
    try {
      await withApp(async (auth, inj) => {
        const post = await inj({
          method: "POST",
          url: "/api/repeater/send",
          headers: auth,
          payload: { method: "POST", url: `http://127.0.0.1:${port}/echo?x=1`, headers: { "X-Test": "1" }, body: "hello" },
        });
        expect(post.statusCode).toBe(200);
        const out = post.json();
        expect(out.status).toBe(200);
        expect(out.body).toContain("hello");
        expect(out.headers["Content-Type"]).toEqual(["application/json"]);
        expect(typeof out.elapsed_ms).toBe("number");
        expect(out.url).toContain("127.0.0.1");

        const get = await inj({ method: "POST", url: "/api/repeater/send", headers: auth, payload: { url: `http://127.0.0.1:${port}/` } });
        expect(get.statusCode).toBe(200);
        expect(JSON.parse(get.json().body).method).toBe("GET");
      });
    } finally {
      delete process.env.ARTEX_X_REPEATER_ALLOW_LOCAL;
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it("reports a network error inline", async () => {
    process.env.ARTEX_X_REPEATER_ALLOW_LOCAL = "1";
    try {
      await withApp(async (auth, inj) => {
        const res = await inj({ method: "POST", url: "/api/repeater/send", headers: auth, payload: { url: "http://127.0.0.1:1/" } });
        expect(res.statusCode).toBe(200);
        const out = res.json();
        expect(out.status).toBe(0);
        expect(typeof out.error).toBe("string");
        expect(out.error.length).toBeGreaterThan(0);
      });
    } finally {
      delete process.env.ARTEX_X_REPEATER_ALLOW_LOCAL;
    }
  });
});
