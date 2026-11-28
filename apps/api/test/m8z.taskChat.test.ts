import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";

// M8z: task main-agent chat (POST /api/chat + chat status/stop). With no LLM
// MainAgent runtime the reference falls back to rule mode; these tests pin that
// contract ({reply, mode:"rule"} / {running:false} / {status:"idle"}).

function taskRow(over: Record<string, unknown> = {}) {
  return {
    id: "1",
    name: "t",
    category_id: null,
    description: "d",
    goal: "g",
    exploration_id: "10",
    status: "running",
    paused: false,
    pause_reason: "",
    queued: false,
    queued_at: null,
    queue_mode: "",
    llm_profile_id: null,
    active_llm_profile_id: null,
    llm_chain_revision: "0",
    company_id: null,
    parent_ref: "",
    timeout_seconds: 0,
    stop_reason: "",
    plan_heartbeat_seconds: 60,
    coverage_enabled: true,
    worker_count: 1,
    share_global_assets: false,
    remark: "",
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

function makeStubPool(): Db {
  const settings = new Map<string, string>();
  const empty = { rows: [] as unknown[], rowCount: 0 };
  let seq = 0;
  const handle = async (text: string, params: unknown[]) => {
    const t = text.replace(/\s+/g, " ").trim();
    if (t === "BEGIN" || t === "COMMIT" || t === "ROLLBACK") return empty;
    if (t.startsWith("SELECT value FROM settings WHERE key = $1")) {
      const v = settings.get(String(params[0]));
      return v === undefined ? empty : { rows: [{ value: v }], rowCount: 1 };
    }
    if (t.startsWith("INSERT INTO settings(key, value)")) {
      const key = String(params[0]);
      if (t.includes("RETURNING key")) {
        if (settings.has(key)) return empty;
        settings.set(key, String(params[1]));
        return { rows: [{ key }], rowCount: 1 };
      }
      settings.set(key, String(params[1]));
      return { rows: [], rowCount: 1 };
    }
    if (t.includes("FROM tasks WHERE id = $1 AND deleted_at IS NULL")) {
      return String(params[0]) === "1" ? { rows: [taskRow()], rowCount: 1 } : empty;
    }
    if (t.includes("COALESCE(MAX(seq), 0) AS m FROM main_sessions")) {
      return { rows: [{ m: "0" }], rowCount: 1 };
    }
    if (t.includes("INSERT INTO activity(")) {
      seq += 1;
      return { rows: [{ id: String(seq) }], rowCount: 1 };
    }
    if (t.includes("INSERT INTO exploration_nodes(")) {
      return { rows: [{ id: "1" }], rowCount: 1 };
    }
    if (t.includes("SELECT type, count(*) AS c FROM assets")) {
      return empty;
    }
    if (t.includes("FROM exploration_nodes WHERE exploration_id = $1 AND kind = $2")) {
      return empty;
    }
    if (t.includes("kind = 'intent' AND state = 'open'")) {
      return empty;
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
    dataDir: "/tmp/artex-x-m8z-data",
    skillDir: "/tmp/artex-x-m8z-skills",
    baseDir: "/tmp/artex-x-m8z-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

async function withApp(fn: (auth: Record<string, string>, inj: FastifyInstance["inject"]) => Promise<void>) {
  const app = await buildApp(makeConfig(), { pool: makeStubPool(), jwtKey, traffic: null });
  await app.ready();
  const init = await app.inject({ method: "POST", url: "/api/auth/init", payload: { password: "password123" } });
  const auth = { authorization: `Bearer ${init.json().token as string}` };
  try {
    await fn(auth, app.inject.bind(app));
  } finally {
    await app.close();
  }
}

describe("task chat (rule mode)", () => {
  it("reports idle status for an existing task", async () => {
    await withApp(async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/tasks/1/chat/status", headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ running: false });
    });
  });

  it("404s chat status for an unknown task", async () => {
    await withApp(async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/tasks/999/chat/status", headers: auth });
      expect(res.statusCode).toBe(404);
    });
  });

  it("returns idle when stopping a task with no live turn", async () => {
    await withApp(async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/tasks/1/chat/stop", headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ status: "idle" });
    });
  });

  it("answers a plain message with a rule-mode situation summary", async () => {
    await withApp(async (auth, inj) => {
      const res = await inj({
        method: "POST",
        url: "/api/chat?task=1",
        headers: auth,
        payload: { message: "现在什么情况" },
      });
      expect(res.statusCode).toBe(200);
      const body = res.json();
      expect(body.mode).toBe("rule");
      expect(body.reply).toContain("规则模式");
      expect(body.reply).toContain("资产 0");
    });
  });

  it("injects a high-priority intent from a 意图 command", async () => {
    await withApp(async (auth, inj) => {
      const res = await inj({
        method: "POST",
        url: "/api/chat?task=1",
        headers: auth,
        payload: { message: "意图 扫描内网" },
      });
      expect(res.statusCode).toBe(200);
      const body = res.json();
      expect(body.mode).toBe("rule");
      expect(body.reply).toBe("已注入一条高优先级意图：扫描内网");
    });
  });

  it("404s POST /api/chat when the task cannot be resolved", async () => {
    await withApp(async (auth, inj) => {
      const res = await inj({
        method: "POST",
        url: "/api/chat?task=999",
        headers: auth,
        payload: { message: "hi" },
      });
      expect(res.statusCode).toBe(404);
    });
  });
});
