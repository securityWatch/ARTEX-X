import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";

// M8o: small odds-and-ends routes — POST /api/gc, GET /api/audit, POST /api/active
// (misc.ts) and GET /api/tokens/daily (llm.ts).

function taskRow(over: Record<string, unknown> = {}) {
  return {
    id: "1",
    name: "t1",
    category_id: null,
    description: "d",
    goal: "g",
    exploration_id: "10",
    status: "created",
    paused: false,
    pause_reason: null,
    queued: true, // avoids spawning a real engine on /api/active
    queued_at: null,
    queue_mode: null,
    llm_profile_id: null,
    active_llm_profile_id: null,
    llm_chain_revision: "0",
    company_id: null,
    parent_ref: null,
    timeout_seconds: 0,
    stop_reason: null,
    plan_heartbeat_seconds: 0,
    coverage_enabled: false,
    worker_count: 1,
    share_global_assets: false,
    remark: null,
    pinned_at: null,
    first_run_at: null,
    deadline_at: null,
    active_run_seconds: "0",
    run_segment_started_at: null,
    archived_at: null,
    deleted_at: null,
    completed_at: null,
    created_at: new Date(0),
    updated_at: new Date(0),
    ...over,
  };
}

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
    if (t.includes("FROM tasks WHERE id = $1 AND deleted_at IS NULL")) {
      return String(params[0]) === "1" ? { rows: [taskRow()], rowCount: 1 } : empty;
    }
    if (t.startsWith("SELECT name FROM tasks") || t.includes("FROM tasks WHERE deleted_at IS NULL")) {
      return { rows: [{ id: "1", name: "t1" }], rowCount: 1 };
    }
    if (t.includes("FROM activity WHERE kind='result'") && t.includes("GROUP BY day")) {
      return { rows: [{ day: "2026-11-26", inp: "10", out: "5", cr: "2" }], rowCount: 1 };
    }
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
    dataDir: "/tmp/artex-x-m8o-data",
    skillDir: "/tmp/artex-x-m8o-skills",
    baseDir: "/tmp/artex-x-m8o-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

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

describe("M8o misc routes", () => {
  it("returns a no-op GC result", async () => {
    await withApp(async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/gc", headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ removed: 0 });
    });
  });

  it("returns an empty audit for unknown tasks and an empty guard trail for a real one", async () => {
    await withApp(async (auth, inj) => {
      const missing = await inj({ method: "GET", url: "/api/audit?task=999", headers: auth });
      expect(missing.statusCode).toBe(200);
      expect(missing.json()).toEqual([]);

      const real = await inj({ method: "GET", url: "/api/audit?task=1", headers: auth });
      expect(real.statusCode).toBe(200);
      expect(real.json()).toEqual({ entries: [], attributions: [] });
    });
  });

  it("marks a task active and 404s on unknown", async () => {
    await withApp(async (auth, inj) => {
      const ok = await inj({ method: "POST", url: "/api/active", headers: auth, payload: { id: "1" } });
      expect(ok.statusCode).toBe(200);
      expect(ok.json()).toEqual({ active: "1" });

      const bad = await inj({ method: "POST", url: "/api/active", headers: auth, payload: { id: "999" } });
      expect(bad.statusCode).toBe(404);
    });
  });

  it("returns daily token buckets", async () => {
    await withApp(async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/tokens/daily?days=7", headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual([{ day: "2026-11-26", input_tokens: 10, output_tokens: 5, cache_read_tokens: 2 }]);
    });
  });
});
