import { afterEach, describe, expect, it } from "vitest";
import { createServer, type Server } from "node:http";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";
import { deepSeekSearchProbe, setSearchEndpointsForTest, webSearchProbe } from "../src/subsystems/websearch/probe.js";

// M8l: web-search connectivity probe + POST /api/settings/web-search/test.
// Providers are exercised against a loopback mock via setSearchEndpointsForTest;
// the route runs through a stub pool with the same endpoint override.

function startMock(): Promise<{ server: Server; port: number }> {
  return new Promise((resolve) => {
    const server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const path = (req.url ?? "").split("?")[0];
        res.setHeader("Content-Type", "application/json");
        if (path === "/brave") {
          res.end(JSON.stringify({ web: { results: [{ title: "T1", url: "http://a", description: "D1" }, { title: "T2", url: "http://b", description: "D2" }] } }));
          return;
        }
        if (path === "/tavily") {
          res.end(JSON.stringify({ results: [{ title: "TV", url: "http://tv", content: "C" }] }));
          return;
        }
        if (path === "/keenable") {
          res.end(JSON.stringify({ results: [{ title: "K", url: "http://k", snippet: "S" }, { title: "K2", url: "", snippet: "x" }] }));
          return;
        }
        if (path === "/deepseek") {
          res.end(JSON.stringify({ results: [{ a: 1 }, { a: 2 }, { a: 3 }] }));
          return;
        }
        if (path === "/deepseek-err") {
          res.statusCode = 401;
          res.end(JSON.stringify({ error: "unauthorized" }));
          return;
        }
        if (path === "/ddgs") {
          res.setHeader("Content-Type", "text/html");
          res.end(
            [
              '<html><body><div class="result">',
              '<a class="result__a" href="//duckduckgo.com/l/?uddg=http%3A%2F%2Fexample.com%2F&rut=x">Example&nbsp;Title</a>',
              '<div class="result__snippet">A snippet about example</div>',
              "</div></body></html>",
            ].join(""),
          );
          return;
        }
        res.statusCode = 404;
        res.end("{}");
      });
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      resolve({ server, port: typeof addr === "object" && addr ? addr.port : 0 });
    });
  });
}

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
    dataDir: "/tmp/artex-x-m8l-data",
    skillDir: "/tmp/artex-x-m8l-skills",
    baseDir: "/tmp/artex-x-m8l-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

afterEach(() => setSearchEndpointsForTest(null));

describe("M8l web-search providers", () => {
  it("parses brave, tavily, keenable and ddgs responses", async () => {
    const { server, port } = await startMock();
    const base = `http://127.0.0.1:${port}`;
    setSearchEndpointsForTest({
      brave: `${base}/brave`,
      tavily: `${base}/tavily`,
      keenablePublic: `${base}/keenable`,
      keenableKeyed: `${base}/keenable`,
      ddgs: `${base}/ddgs`,
      deepseek: `${base}/deepseek`,
    });
    try {
      const brave = await webSearchProbe({ backend: "brave-free", braveKey: "k", tavilyKey: "", proxy: "" }, "q", 5);
      expect(brave).toHaveLength(2);
      expect(brave[0]).toMatchObject({ title: "T1", url: "http://a", description: "D1", position: 1 });

      const tavily = await webSearchProbe({ backend: "tavily", braveKey: "", tavilyKey: "k", proxy: "" }, "q", 5);
      expect(tavily).toHaveLength(1);
      expect(tavily[0]).toMatchObject({ title: "TV", url: "http://tv", description: "C" });

      const keenable = await webSearchProbe({ backend: "keenable", braveKey: "", tavilyKey: "", proxy: "" }, "q", 5);
      // the empty-URL row is skipped
      expect(keenable).toHaveLength(1);
      expect(keenable[0]).toMatchObject({ title: "K", url: "http://k", description: "S" });

      const ddgs = await webSearchProbe({ backend: "ddgs", braveKey: "", tavilyKey: "", proxy: "" }, "q", 5);
      expect(ddgs).toHaveLength(1);
      expect(ddgs[0]!.url).toBe("http://example.com/");
      expect(ddgs[0]!.title).toBe("Example Title");
      expect(ddgs[0]!.description).toContain("snippet about example");
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it("errors on a missing keyed backend key", async () => {
    await expect(webSearchProbe({ backend: "brave-free", braveKey: "", tavilyKey: "", proxy: "" }, "q", 3)).rejects.toThrow(/Brave Search API key/);
    await expect(webSearchProbe({ backend: "tavily", braveKey: "", tavilyKey: "", proxy: "" }, "q", 3)).rejects.toThrow(/Tavily API key/);
    await expect(webSearchProbe({ backend: "bogus", braveKey: "", tavilyKey: "", proxy: "" }, "q", 3)).rejects.toThrow(/unknown backend/);
  });

  it("probes deepseek and surfaces HTTP errors", async () => {
    const { server, port } = await startMock();
    const base = `http://127.0.0.1:${port}`;
    setSearchEndpointsForTest({ deepseek: `${base}/deepseek` });
    try {
      expect(await deepSeekSearchProbe("k", "", "q", 3)).toBe(3);
      await expect(deepSeekSearchProbe("", "", "q", 3)).rejects.toThrow(/required/);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }

    const { server: s2, port: p2 } = await startMock();
    setSearchEndpointsForTest({ deepseek: `http://127.0.0.1:${p2}/deepseek-err` });
    try {
      await expect(deepSeekSearchProbe("k", "", "q", 3)).rejects.toThrow(/HTTP 401/);
    } finally {
      await new Promise<void>((r) => s2.close(() => r()));
    }
  });
});

describe("M8l web-search test route", () => {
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

  it("reports success for a working backend", async () => {
    const { server, port } = await startMock();
    setSearchEndpointsForTest({ brave: `http://127.0.0.1:${port}/brave` });
    try {
      await withApp(async (auth, inj) => {
        const res = await inj({
          method: "POST",
          url: "/api/settings/web-search/test",
          headers: auth,
          payload: { web_search_backend: "brave-free", brave_search_api_key: "k" },
        });
        expect(res.statusCode).toBe(200);
        expect(res.json()).toEqual({ ok: true, count: 2, backend: "brave-free" });
      });
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it("reports the error inline for a bad backend or missing key", async () => {
    await withApp(async (auth, inj) => {
      const badBackend = await inj({
        method: "POST",
        url: "/api/settings/web-search/test",
        headers: auth,
        payload: { web_search_backend: "bogus" },
      });
      expect(badBackend.statusCode).toBe(200);
      expect(badBackend.json().ok).toBe(false);
      expect(badBackend.json().backend).toBe("bogus");
      expect(badBackend.json().error).toContain("unknown backend");

      const noKey = await inj({
        method: "POST",
        url: "/api/settings/web-search/test",
        headers: auth,
        payload: { web_search_backend: "tavily" },
      });
      expect(noKey.statusCode).toBe(200);
      expect(noKey.json().ok).toBe(false);
      expect(noKey.json().error).toContain("Tavily API key");
    });
  });
});
