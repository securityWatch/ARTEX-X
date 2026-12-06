import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";

// M8c-1 offline tests: MCP client-server management (list / save / delete /
// cached tools) against a stub pg pool. Live discovery is deferred.

function makeStubPool() {
  const settings = new Map<string, string>();
  const servers = [
    {
      id: "1",
      name: "ScopeSentry",
      transport: "http",
      command: "",
      args: [],
      env: { "X-API-Key": "" },
      url: "http://10.0.0.5/mcp",
      enabled: true,
      insecure: false,
    },
  ];
  const toolNames: Record<string, string[]> = { "1": ["search_assets", "get_asset"] };
  const toolDetails: Record<string, Array<{ tool_name: string; description: string }>> = {
    "1": [
      { tool_name: "get_asset", description: "Fetch one asset" },
      { tool_name: "search_assets", description: "Search assets" },
    ],
  };
  const handle = async (text: string, params: unknown[]) => {
    const t = text.replace(/\s+/g, " ").trim();
    if (t.startsWith("SELECT value FROM settings WHERE key = $1")) {
      const v = settings.get(String(params[0]));
      return { rows: v === undefined ? [] : [{ value: v }], rowCount: v === undefined ? 0 : 1 };
    }
    if (t.startsWith("INSERT INTO settings(key, value)")) {
      const key = String(params[0]);
      const val = String(params[1]);
      if (t.includes("RETURNING key")) {
        if (settings.has(key)) return { rows: [], rowCount: 0 };
        settings.set(key, val);
        return { rows: [{ key }], rowCount: 1 };
      }
      settings.set(key, val);
      return { rows: [], rowCount: 1 };
    }
    if (t.includes("FROM mcp_servers ORDER BY id")) {
      return { rows: servers, rowCount: servers.length };
    }
    if (t.includes("COALESCE(description,'') AS description") && t.includes("FROM mcp_tools_cache")) {
      return { rows: toolDetails[String(params[0])] ?? [], rowCount: 1 };
    }
    if (t.includes("SELECT tool_name FROM mcp_tools_cache")) {
      return { rows: (toolNames[String(params[0])] ?? []).map((n) => ({ tool_name: n })), rowCount: 1 };
    }
    if (t.startsWith("INSERT INTO mcp_servers")) {
      return { rows: [{ id: "9" }], rowCount: 1 };
    }
    if (t.startsWith("UPDATE mcp_servers")) {
      return { rows: [], rowCount: 1 };
    }
    if (t.startsWith("DELETE FROM agent_visibility") || t.startsWith("DELETE FROM mcp_servers")) {
      return { rows: [], rowCount: 1 };
    }
    return { rows: [], rowCount: 0 };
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
    dataDir: "/tmp/artex-x-m8c-data",
    skillDir: "/tmp/artex-x-m8c-skills",
    baseDir: "/tmp/artex-x-m8c-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

describe("M8c-1 MCP client-server routes", () => {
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

  it("lists servers with cached tool names", async () => {
    await withApp(async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/mcp", headers: auth });
      expect(res.statusCode).toBe(200);
      const servers = res.json().servers as Array<Record<string, unknown>>;
      expect(servers).toHaveLength(1);
      expect(servers[0]).toMatchObject({ id: 1, name: "ScopeSentry", transport: "http", url: "http://10.0.0.5/mcp" });
      expect(servers[0].tools).toEqual(["search_assets", "get_asset"]);
    });
  });

  it("validates and saves servers", async () => {
    await withApp(async (auth, inj) => {
      const noName = await inj({ method: "POST", url: "/api/mcp", headers: auth, payload: { transport: "http" } });
      expect(noName.statusCode).toBe(400);

      const badTransport = await inj({ method: "POST", url: "/api/mcp", headers: auth, payload: { name: "X", transport: "ws" } });
      expect(badTransport.statusCode).toBe(400);

      const ok = await inj({
        method: "POST",
        url: "/api/mcp",
        headers: auth,
        payload: { name: "GitHub", transport: "http", url: "https://mcp.example.com", enabled: true },
      });
      expect(ok.statusCode).toBe(200);
      expect(ok.json()).toEqual({ id: 9 });
    });
  });

  it("returns cached tools and deletes servers", async () => {
    await withApp(async (auth, inj) => {
      const tools = await inj({ method: "GET", url: "/api/mcp/1/tools", headers: auth });
      expect(tools.statusCode).toBe(200);
      expect(tools.json().tools).toEqual([
        { name: "get_asset", description: "Fetch one asset" },
        { name: "search_assets", description: "Search assets" },
      ]);

      const del = await inj({ method: "DELETE", url: "/api/mcp/1", headers: auth });
      expect(del.statusCode).toBe(200);
      expect(del.json()).toEqual({ deleted: 1 });

      const refresh = await inj({ method: "POST", url: "/api/mcp/1/refresh", headers: auth });
      expect(refresh.statusCode).toBe(501);
    });
  });
});
