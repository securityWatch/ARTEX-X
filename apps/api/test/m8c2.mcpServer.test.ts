import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";
import { normalizeAccessConfig } from "../src/subsystems/mcp/access.js";

// M8c-2 offline tests: exposed MCP server admin surface (settings/allowlist,
// access tokens, audit) against a stub pg pool.

function makeStubPool() {
  const settings = new Map<string, string>();
  const now = new Date("2026-01-01T00:00:00Z");
  let createdRow: Record<string, unknown> | null = null;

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
    if (t.startsWith("INSERT INTO api_tokens")) {
      createdRow = {
        id: "1",
        name: String(params[0]),
        token_prefix: String(params[2]),
        scopes: JSON.parse(String(params[3])),
        company_ids: JSON.parse(String(params[4])),
        max_active_tasks: Number(params[5]),
        max_tasks_per_hour: Number(params[6]),
        expires_at: (params[7] as unknown) ?? null,
        last_used_at: null,
        revoked_at: null,
        created_at: now,
      };
      return { rows: [createdRow], rowCount: 1 };
    }
    if (t.includes("FROM api_tokens ORDER BY id DESC")) {
      return { rows: createdRow ? [createdRow] : [], rowCount: createdRow ? 1 : 0 };
    }
    if (t.startsWith("UPDATE api_tokens SET revoked_at")) {
      return { rows: [], rowCount: params[0] === 1 ? 1 : 0 };
    }
    if (t.startsWith("DELETE FROM api_tokens")) {
      return { rows: [], rowCount: params[0] === 1 ? 1 : 0 };
    }
    if (t.includes("FROM companies WHERE id = $1")) {
      if (params[0] === 1) {
        return { rows: [{ id: "1", name: "Acme", nkey: "acme", logo: null, created_at: now, updated_at: now }], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    }
    if (t.includes("FROM mcp_audit_log")) {
      return {
        rows: [
          { id: "1", token_id: "1", token_name: "t", tool: "search", args: "{}", ok: true, result: "ok", remote_addr: "10.0.0.1", duration_ms: "5", created_at: now },
        ],
        rowCount: 1,
      };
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
    dataDir: "/tmp/artex-x-m8c2-data",
    skillDir: "/tmp/artex-x-m8c2-skills",
    baseDir: "/tmp/artex-x-m8c2-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

describe("MCP access config", () => {
  it("canonicalises and validates IP/CIDR entries", () => {
    const cfg = normalizeAccessConfig({ allowed_ips: ["10.1.2.3/8", "192.168.0.0/16", "10.0.0.0/8"], trusted_proxies: ["127.0.0.1"] });
    expect(cfg.allowed_ips).toEqual(["10.0.0.0/8", "192.168.0.0/16"]); // masked + deduped
    expect(cfg.trusted_proxies).toEqual(["127.0.0.1"]);
    expect(() => normalizeAccessConfig({ allowed_ips: ["not-an-ip"], trusted_proxies: [] })).toThrow(/来源白名单/);
    expect(() => normalizeAccessConfig({ allowed_ips: [], trusted_proxies: ["10.0.0.0/99"] })).toThrow(/可信代理/);
  });
});

describe("M8c-2 exposed MCP server routes", () => {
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

  it("reads and updates server settings", async () => {
    await withApp(async (auth, inj) => {
      const initial = await inj({ method: "GET", url: "/api/mcp-server/settings", headers: auth });
      expect(initial.statusCode).toBe(200);
      expect(initial.json()).toMatchObject({ enabled: false, path: "/mcp", allowed_ips: [], trusted_proxies: [] });

      const empty = await inj({ method: "PUT", url: "/api/mcp-server/settings", headers: auth, payload: {} });
      expect(empty.statusCode).toBe(400);

      const badIp = await inj({ method: "PUT", url: "/api/mcp-server/settings", headers: auth, payload: { allowed_ips: ["not-an-ip"] } });
      expect(badIp.statusCode).toBe(400);

      const ok = await inj({
        method: "PUT",
        url: "/api/mcp-server/settings",
        headers: auth,
        payload: { enabled: true, allowed_ips: ["10.1.2.3/8"], trusted_proxies: ["127.0.0.1"] },
      });
      expect(ok.statusCode).toBe(200);
      expect(ok.json()).toMatchObject({ enabled: true, allowed_ips: ["10.0.0.0/8"], trusted_proxies: ["127.0.0.1"] });
    });
  });

  it("creates, lists, revokes and deletes tokens", async () => {
    await withApp(async (auth, inj) => {
      const noScope = await inj({ method: "POST", url: "/api/mcp-server/tokens", headers: auth, payload: { name: "t" } });
      expect(noScope.statusCode).toBe(400);

      const badDays = await inj({
        method: "POST",
        url: "/api/mcp-server/tokens",
        headers: auth,
        payload: { name: "t", scopes: ["read"], expires_in_days: 5000 },
      });
      expect(badDays.statusCode).toBe(400);

      const badCompany = await inj({
        method: "POST",
        url: "/api/mcp-server/tokens",
        headers: auth,
        payload: { name: "t", scopes: ["read"], company_ids: [999] },
      });
      expect(badCompany.statusCode).toBe(400);

      const ok = await inj({
        method: "POST",
        url: "/api/mcp-server/tokens",
        headers: auth,
        payload: { name: "CI token", scopes: ["task:control", "read"], company_ids: [1], max_active_tasks: 5 },
      });
      expect(ok.statusCode).toBe(201);
      const body = ok.json();
      expect(String(body.token)).toMatch(/^artex-x_mcp_/);
      expect(body.item).toMatchObject({ id: 1, name: "CI token", scopes: ["read", "task:control"], company_ids: [1], max_active_tasks: 5 });

      const list = await inj({ method: "GET", url: "/api/mcp-server/tokens", headers: auth });
      expect(list.statusCode).toBe(200);
      expect(list.json().tokens).toHaveLength(1);

      const revoke = await inj({ method: "POST", url: "/api/mcp-server/tokens/1/revoke", headers: auth });
      expect(revoke.statusCode).toBe(200);
      expect(revoke.json()).toEqual({ ok: true });

      const revokeMissing = await inj({ method: "POST", url: "/api/mcp-server/tokens/9/revoke", headers: auth });
      expect(revokeMissing.statusCode).toBe(404);

      const del = await inj({ method: "DELETE", url: "/api/mcp-server/tokens/1", headers: auth });
      expect(del.statusCode).toBe(200);
      const delMissing = await inj({ method: "DELETE", url: "/api/mcp-server/tokens/9", headers: auth });
      expect(delMissing.statusCode).toBe(404);
    });
  });

  it("lists audit entries", async () => {
    await withApp(async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/mcp-server/audit", headers: auth });
      expect(res.statusCode).toBe(200);
      const entries = res.json().entries as Array<Record<string, unknown>>;
      expect(entries[0]).toMatchObject({ token_id: 1, tool: "search", ok: true, duration_ms: 5 });
    });
  });
});
