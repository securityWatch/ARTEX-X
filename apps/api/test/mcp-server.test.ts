import Fastify, { type FastifyInstance } from "fastify";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { mcpServerRoutes } from "../src/routes/mcpServer.js";
import type { Db } from "../src/db/pool.js";
import type { Manager } from "../src/engine/manager.js";

const TOKEN = "artex-x_mcp_testtoken";

function makePool(opts: { enabled?: boolean; scopes?: string[] } = {}): Db {
  const settings = new Map<string, string>([
    ["mcp_server_enabled", opts.enabled === false ? "false" : "true"],
    ["mcp_server_access", JSON.stringify({ allowed_ips: [], trusted_proxies: [] })],
  ]);
  const tokenRow = {
    id: "1",
    name: "test",
    token_prefix: TOKEN.slice(0, 18),
    scopes: opts.scopes ?? ["read"],
    company_ids: [],
    max_active_tasks: 0,
    max_tasks_per_hour: 0,
    expires_at: null,
    last_used_at: null,
    revoked_at: null,
    created_at: new Date().toISOString(),
  };
  const handle = async (text: string, params: unknown[]) => {
    const t = text.replace(/\s+/g, " ").trim();
    if (t.startsWith("SELECT value FROM settings WHERE key = $1")) {
      const value = settings.get(String(params[0]));
      return { rows: value === undefined ? [] : [{ value }], rowCount: value === undefined ? 0 : 1 };
    }
    if (t.includes("FROM api_tokens WHERE token_hash=$1")) {
      return { rows: [tokenRow], rowCount: 1 };
    }
    if (t.startsWith("UPDATE api_tokens SET last_used_at")) return { rows: [], rowCount: 1 };
    return { rows: [], rowCount: 0 };
  };
  return {
    query: (text: string, params: unknown[] = []) => handle(text, params),
    connect: () => ({
      query: (text: string, params: unknown[] = []) => handle(text, params),
      release: () => {},
    }),
  } as unknown as Db;
}

async function makeApp(pool: Db): Promise<FastifyInstance> {
  const app = Fastify();
  mcpServerRoutes(app, { pool, manager: {} as Manager });
  await app.ready();
  return app;
}

describe("MCP server endpoint", () => {
  let app: FastifyInstance;
  beforeAll(async () => {
    app = await makeApp(makePool());
  });
  afterAll(async () => {
    await app.close();
  });

  const rpc = (method: string, params: Record<string, unknown> = {}, id: number | null = 1) => ({
    jsonrpc: "2.0",
    ...(id === null ? {} : { id }),
    method,
    params,
  });
  const auth = { authorization: `Bearer ${TOKEN}` };

  it("is disabled by default", async () => {
    const closed = await makeApp(makePool({ enabled: false }));
    await closed.ready();
    const res = await closed.inject({ method: "POST", url: "/mcp", payload: rpc("initialize") });
    expect(res.statusCode).toBe(404);
    await closed.close();
  });

  it("requires a valid API token", async () => {
    const res = await app.inject({ method: "POST", url: "/mcp", payload: rpc("initialize") });
    expect(res.statusCode).toBe(401);
  });

  it("initializes and lists only tools allowed by the token scope", async () => {
    const init = await app.inject({ method: "POST", url: "/mcp", headers: auth, payload: rpc("initialize") });
    expect(init.statusCode).toBe(200);
    expect(init.json().result.serverInfo).toMatchObject({ name: "artex-x" });
    const list = await app.inject({ method: "POST", url: "/mcp", headers: auth, payload: rpc("tools/list") });
    expect(list.statusCode).toBe(200);
    const names = (list.json().result.tools as Array<{ name: string }>).map((t) => t.name);
    expect(names).toContain("list_tasks");
    expect(names).toContain("list_findings");
    expect(names).not.toContain("create_task");
  });

  it("acknowledges notifications and enforces tool scopes", async () => {
    const notified = await app.inject({
      method: "POST",
      url: "/mcp",
      headers: auth,
      payload: rpc("notifications/initialized", {}, null),
    });
    expect(notified.statusCode).toBe(202);
    const denied = await app.inject({
      method: "POST",
      url: "/mcp",
      headers: auth,
      payload: rpc("tools/call", { name: "create_task", arguments: { goal: "x" } }),
    });
    expect(denied.statusCode).toBe(200);
    expect(denied.json().result.isError).toBe(true);
    expect(denied.json().result.content[0].text).toContain("task:create");
  });
});
