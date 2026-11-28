import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";

// M8o: manual task-asset association (taskAssets.ts):
//   POST   /api/tasks/:id/assets          — attach existing assets or register scope
//   DELETE /api/tasks/:id/assets/:assetID — detach one asset

function taskRow() {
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
    queued: true,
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
  };
}

interface StubOpts {
  existing?: number;
  foundOverride?: number;
  detach?: boolean;
}

function makeStubPool(opts: StubOpts = {}) {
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
    // task existence check inside attach/scope transaction
    if (t.startsWith("SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL) AS ok")) {
      return { rows: [{ ok: String(params[0]) === "1" }], rowCount: 1 };
    }
    // getTask()
    if (t.includes("FROM tasks WHERE id = $1 AND deleted_at IS NULL")) {
      return String(params[0]) === "1" ? { rows: [taskRow()], rowCount: 1 } : empty;
    }
    // attach count: found / existing
    if (t.startsWith("SELECT count(*) AS found")) {
      const ids = params[1] as unknown[];
      const found = opts.foundOverride ?? ids.length;
      const existing = opts.existing ?? 0;
      return { rows: [{ found: String(found), existing: String(existing) }], rowCount: 1 };
    }
    // detach
    if (t.startsWith("UPDATE assets SET task_ids = array_remove")) {
      return opts.detach === false ? empty : { rows: [{ id: String(params[1]) }], rowCount: 1 };
    }
    // advisory lock + attach UPDATE / INSERT provenance — succeed quietly
    if (
      t.startsWith("SELECT pg_advisory_xact_lock") ||
      t.startsWith("UPDATE assets") ||
      t.startsWith("INSERT INTO task_asset_links")
    ) {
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

function makeConfig(): AppConfig {
  return {
    httpAddr: ":0",
    httpPort: 0,
    dataDir: "/tmp/artex-x-m8o-ta-data",
    skillDir: "/tmp/artex-x-m8o-ta-skills",
    baseDir: "/tmp/artex-x-m8o-ta-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

async function withApp(
  opts: StubOpts,
  fn: (auth: Record<string, string>, inj: FastifyInstance["inject"]) => Promise<void>,
) {
  const app = await buildApp(makeConfig(), { pool: makeStubPool(opts), jwtKey });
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

describe("M8o task-asset attach/detach", () => {
  it("attaches existing assets, deduping ids and counting already-linked ones", async () => {
    await withApp({ existing: 1 }, async (auth, inj) => {
      const res = await inj({
        method: "POST",
        url: "/api/tasks/1/assets",
        headers: auth,
        payload: { asset_ids: [5, 5, 6], source_summary: "手工补充目标" },
      });
      expect(res.statusCode).toBe(200);
      // dedup [5,5,6] -> [5,6]; requested 2, existing 1, attached 1
      expect(res.json()).toEqual({ requested: 2, attached: 1, existing: 1 });
    });
  });

  it("rejects an empty asset_ids list with 400", async () => {
    await withApp({}, async (auth, inj) => {
      const res = await inj({
        method: "POST",
        url: "/api/tasks/1/assets",
        headers: auth,
        payload: { asset_ids: [], source_summary: "x" },
      });
      expect(res.statusCode).toBe(400);
    });
  });

  it("returns 404 when the task does not exist", async () => {
    await withApp({}, async (auth, inj) => {
      const res = await inj({
        method: "POST",
        url: "/api/tasks/999/assets",
        headers: auth,
        payload: { asset_ids: [5], source_summary: "x" },
      });
      expect(res.statusCode).toBe(404);
    });
  });

  it("returns 404 when a requested asset is missing", async () => {
    await withApp({ foundOverride: 0 }, async (auth, inj) => {
      const res = await inj({
        method: "POST",
        url: "/api/tasks/1/assets",
        headers: auth,
        payload: { asset_ids: [5, 6], source_summary: "x" },
      });
      expect(res.statusCode).toBe(404);
      expect(res.json()).toEqual({ error: "asset not found" });
    });
  });

  it("rejects scope combined with asset_ids", async () => {
    await withApp({}, async (auth, inj) => {
      const res = await inj({
        method: "POST",
        url: "/api/tasks/1/assets",
        headers: auth,
        payload: { asset_ids: [5], scope: ["example.com"] },
      });
      expect(res.statusCode).toBe(400);
      expect(res.json()).toEqual({ error: "scope 与 asset_ids 不能同时提交" });
    });
  });

  it("rejects an invalid scope entry with 400", async () => {
    await withApp({}, async (auth, inj) => {
      const res = await inj({
        method: "POST",
        url: "/api/tasks/1/assets",
        headers: auth,
        payload: { scope: [""] },
      });
      expect(res.statusCode).toBe(400);
    });
  });

  it("detaches an associated asset", async () => {
    await withApp({}, async (auth, inj) => {
      const res = await inj({ method: "DELETE", url: "/api/tasks/1/assets/5", headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ detached: 5 });
    });
  });

  it("returns 404 when detaching an unassociated asset", async () => {
    await withApp({ detach: false }, async (auth, inj) => {
      const res = await inj({ method: "DELETE", url: "/api/tasks/1/assets/5", headers: auth });
      expect(res.statusCode).toBe(404);
    });
  });

  it("rejects a non-numeric asset id with 400", async () => {
    await withApp({}, async (auth, inj) => {
      const res = await inj({ method: "DELETE", url: "/api/tasks/1/assets/abc", headers: auth });
      expect(res.statusCode).toBe(400);
    });
  });
});
