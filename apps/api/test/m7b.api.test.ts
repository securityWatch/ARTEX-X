import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";

// M7b–e offline tests: agents/prompts/wrapup/vars/visibility, triggers, tools +
// custom tools, and the commands/tool-stats surface against a stub pg pool (no
// real DB, no network). Auth flows through /api/auth/init like the M7 suite. The
// stub serves two canned agents (a builtin "worker" and a custom "myagent") and
// one canned tool ("dup") so duplicate/builtin/validation branches are reached;
// every other query returns no rows.

function makeStubPool() {
  const settings = new Map<string, string>();
  const agentsByKey: Record<string, Record<string, unknown>> = {
    worker: { id: "4", key: "worker", name: "Worker", description: "", role: "worker", builtin: true, enabled: true, llm_profile_id: null },
    myagent: { id: "9", key: "myagent", name: "My Agent", description: "", role: "assistant", builtin: false, enabled: true, llm_profile_id: null },
  };
  const toolsByKey: Record<string, Record<string, unknown>> = {
    dup: { key: "dup", system: false, description: "d", schema: {}, agents: [], enabled: true, kind: "command", exec: {}, deferred: false },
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
    if (t.includes("FROM agents WHERE key=")) {
      const row = agentsByKey[String(params[0])];
      return row ? { rows: [row], rowCount: 1 } : { rows: [], rowCount: 0 };
    }
    if (t.includes("FROM tools WHERE key=")) {
      const row = toolsByKey[String(params[0])];
      return row ? { rows: [row], rowCount: 1 } : { rows: [], rowCount: 0 };
    }
    return { rows: [], rowCount: 0 };
  };
  const pool = {
    query: (text: string, params: unknown[] = []) => handle(text, params),
    connect: () => ({ query: (text: string, params: unknown[] = []) => handle(text, params), release: () => {} }),
  };
  return { pool: pool as unknown as Db };
}

function makeConfig(): AppConfig {
  return {
    httpAddr: ":0",
    httpPort: 0,
    dataDir: "/tmp/artex-x-m7b-data",
    skillDir: "/tmp/artex-x-m7b-skills",
    baseDir: "/tmp/artex-x-m7b-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

describe("M7b-e agents / tools / commands routes", () => {
  async function withApp(fn: (auth: Record<string, string>, inj: FastifyInstance["inject"]) => Promise<void>) {
    const { pool } = makeStubPool();
    const app = await buildApp(makeConfig(), { pool, jwtKey });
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

  it("lists agents empty and returns the composite for a known key", async () => {
    await withApp(async (auth, inj) => {
      const list = await inj({ method: "GET", url: "/api/agents", headers: auth });
      expect(list.statusCode).toBe(200);
      expect(list.json()).toEqual({ agents: [] });

      const one = await inj({ method: "GET", url: "/api/agents/worker", headers: auth });
      expect(one.statusCode).toBe(200);
      const body = one.json();
      expect(body.agent.key).toBe("worker");
      expect(body.agent.builtin).toBe(true);
      expect(Array.isArray(body.variables)).toBe(true);
      expect(body.variables.map((v: { name: string }) => v.name)).toContain("Now");
    });
  });

  it("validates agent creation (bad key / empty name / duplicate)", async () => {
    await withApp(async (auth, inj) => {
      const badKey = await inj({ method: "POST", url: "/api/agents", headers: auth, payload: { key: "Bad-Key", name: "x" } });
      expect(badKey.statusCode).toBe(400);

      const noName = await inj({ method: "POST", url: "/api/agents", headers: auth, payload: { key: "newagent", name: "" } });
      expect(noName.statusCode).toBe(400);

      const dup = await inj({ method: "POST", url: "/api/agents", headers: auth, payload: { key: "worker", name: "x" } });
      expect(dup.statusCode).toBe(409);
    });
  });

  it("protects builtin agents and patches config partially", async () => {
    await withApp(async (auth, inj) => {
      const patch = await inj({ method: "PATCH", url: "/api/agents/worker", headers: auth, payload: { name: "x" } });
      expect(patch.statusCode).toBe(400);

      const cfg = await inj({ method: "PUT", url: "/api/agents/worker/config", headers: auth, payload: { max_turns: 5 } });
      expect(cfg.statusCode).toBe(200);
      expect(cfg.json()).toMatchObject({ ok: true, max_turns: 5 });
    });
  });

  it("renders a prompt preview with catalog example values", async () => {
    await withApp(async (auth, inj) => {
      const prev = await inj({
        method: "POST",
        url: "/api/agents/worker/prompt/preview",
        headers: auth,
        payload: { template: "S={{.Now}}" },
      });
      expect(prev.statusCode).toBe(200);
      expect(prev.json().rendered).toBe("S=2026-08-11 14:30:00 CST");
    });
  });

  it("validates trigger conditions for a custom agent", async () => {
    await withApp(async (auth, inj) => {
      const none = await inj({ method: "POST", url: "/api/agents/myagent/triggers", headers: auth, payload: {} });
      expect(none.statusCode).toBe(400);

      const toolNoNames = await inj({
        method: "POST",
        url: "/api/agents/myagent/triggers",
        headers: auth,
        payload: { on_tool_call: true },
      });
      expect(toolNoNames.statusCode).toBe(400);

      const builtin = await inj({ method: "POST", url: "/api/agents/worker/triggers", headers: auth, payload: { on_finding: true } });
      expect(builtin.statusCode).toBe(400);
    });
  });

  it("lists tools empty and validates custom tool creation", async () => {
    await withApp(async (auth, inj) => {
      const list = await inj({ method: "GET", url: "/api/tools", headers: auth });
      expect(list.statusCode).toBe(200);
      expect(list.json()).toEqual({ tools: [] });

      const badKey = await inj({ method: "POST", url: "/api/tools/custom", headers: auth, payload: { key: "Bad Key", kind: "command" } });
      expect(badKey.statusCode).toBe(400);

      const httpNoSchema = await inj({ method: "POST", url: "/api/tools/custom", headers: auth, payload: { key: "t1", kind: "http" } });
      expect(httpNoSchema.statusCode).toBe(400);

      const dup = await inj({ method: "POST", url: "/api/tools/custom", headers: auth, payload: { key: "dup", kind: "command" } });
      expect(dup.statusCode).toBe(409);
    });
  });

  it("returns empty command history and stats", async () => {
    await withApp(async (auth, inj) => {
      const list = await inj({ method: "GET", url: "/api/commands", headers: auth });
      expect(list.statusCode).toBe(200);
      expect(list.json()).toEqual({ commands: [], total: 0 });

      const stats = await inj({ method: "GET", url: "/api/commands/stats", headers: auth });
      expect(stats.statusCode).toBe(200);
      expect(stats.json()).toEqual({ stats: [] });
    });
  });
});
