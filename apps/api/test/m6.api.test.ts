import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";
import type { Task } from "../src/db/tasks.js";
import { taskDTO } from "../src/dto/task.js";

// M6 offline tests: task metadata / categories / templates / control / scope /
// goals / constraints / coverage / files / archives / schedules route contracts
// against a stub pg pool (no real DB). Auth is exercised through /api/auth/init.

function makeStubPool() {
  const settings = new Map<string, string>();
  const taskRow = {
    id: "1",
    name: "t1",
    category_id: null,
    description: "d",
    goal: "g",
    exploration_id: "10",
    status: "created",
    paused: false,
    pause_reason: "",
    queued: false,
    queued_at: null,
    queue_mode: "",
    llm_profile_id: null,
    active_llm_profile_id: null,
    llm_chain_revision: "0",
    company_id: null,
    parent_ref: null,
    timeout_seconds: 0,
    stop_reason: "",
    plan_heartbeat_seconds: 300,
    coverage_enabled: true,
    worker_count: 0,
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
    created_at: new Date("2020-01-01T00:00:00.000Z"),
    updated_at: new Date("2020-01-01T00:00:00.000Z"),
  };
  const pool = {
    async query(text: string, params: unknown[] = []) {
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
      // getTask() for a single existing task (used by scope/files metadata paths).
      if (t.includes("FROM tasks WHERE id = $1 AND deleted_at IS NULL")) {
        return String(params[0]) === "1" ? { rows: [taskRow], rowCount: 1 } : { rows: [], rowCount: 0 };
      }
      return { rows: [], rowCount: 0 };
    },
  };
  return { pool: pool as unknown as Db };
}

function makeConfig(): AppConfig {
  return {
    httpAddr: ":0",
    httpPort: 0,
    dataDir: "/tmp/artex-x-m6-data",
    skillDir: "/tmp/artex-x-m6-skills",
    baseDir: "/tmp/artex-x-m6-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

function makeTask(over: Partial<Task>): Task {
  return {
    id: 1,
    name: "t",
    categoryId: null,
    description: "d",
    goal: "g",
    explorationId: 10,
    status: "created",
    paused: false,
    pauseReason: "",
    queued: false,
    queuedAt: null,
    queueMode: "",
    llmProfileId: null,
    activeLlmProfileId: null,
    llmChainRevision: 0,
    companyId: null,
    parentRef: null,
    timeoutSeconds: 0,
    stopReason: "",
    planHeartbeatSeconds: 300,
    coverageEnabled: true,
    workerCount: 0,
    shareGlobalAssets: false,
    remark: "",
    pinnedAt: null,
    firstRunAt: null,
    deadlineAt: null,
    activeRunSeconds: 0,
    runSegmentStartedAt: null,
    archivedAt: null,
    deletedAt: null,
    completedAt: null,
    createdAt: new Date("2020-01-01T00:00:00.000Z"),
    updatedAt: new Date("2020-01-01T00:00:00.000Z"),
    ...over,
  };
}

describe("M6 DTO mapping", () => {
  it("maps pinned/archived/category/llm-chain fields to taskDTO", () => {
    const d = taskDTO(
      makeTask({
        categoryId: 7,
        activeLlmProfileId: 3,
        pinnedAt: new Date("2020-02-02T00:00:00.000Z"),
        archivedAt: new Date("2020-03-03T00:00:00.000Z"),
      }),
    );
    expect(d).toMatchObject({ id: "1", category_id: 7, active_llm_profile_id: 3, pinned: true });
    expect(d.archived_at).toBe("2020-03-03T00:00:00.000Z");
  });
});

describe("M6 routes", () => {
  async function withApp(fn: (token: string, inj: FastifyInstance["inject"]) => Promise<void>) {
    const { pool } = makeStubPool();
    const app = await buildApp(makeConfig(), { pool, jwtKey });
    await app.ready();
    const init = await app.inject({ method: "POST", url: "/api/auth/init", payload: { password: "password123" } });
    const token = init.json().token as string;
    try {
      await fn(token, app.inject.bind(app));
    } finally {
      await app.close();
    }
  }

  it("validates category and template creation input", async () => {
    await withApp(async (token, inj) => {
      const auth = { authorization: `Bearer ${token}` };

      const list = await inj({ method: "GET", url: "/api/task-categories", headers: auth });
      expect(list.statusCode).toBe(200);
      expect(list.json()).toEqual({ categories: [] });

      const emptyName = await inj({ method: "POST", url: "/api/task-categories", headers: auth, payload: { name: "  " } });
      expect(emptyName.statusCode).toBe(400);

      const tplList = await inj({ method: "GET", url: "/api/task-templates", headers: auth });
      expect(tplList.statusCode).toBe(200);
      expect(tplList.json()).toEqual({ templates: [] });

      const tplEmpty = await inj({ method: "POST", url: "/api/task-templates", headers: auth, payload: { name: "" } });
      expect(tplEmpty.statusCode).toBe(400);
    });
  });

  it("validates task metadata PATCH and control actions", async () => {
    await withApp(async (token, inj) => {
      const auth = { authorization: `Bearer ${token}` };

      const tooLong = await inj({
        method: "PATCH",
        url: "/api/tasks/1",
        headers: auth,
        payload: { name: "x".repeat(201) },
      });
      expect(tooLong.statusCode).toBe(400);
      expect(String(tooLong.json().error)).toContain("name too long");

      const noFields = await inj({ method: "PATCH", url: "/api/tasks/1", headers: auth, payload: {} });
      expect(noFields.statusCode).toBe(400);

      const badControl = await inj({ method: "POST", url: "/api/tasks/1/control", headers: auth, payload: { action: "explode" } });
      expect(badControl.statusCode).toBe(400);

      const batchEmpty = await inj({ method: "POST", url: "/api/tasks/category/batch", headers: auth, payload: { task_ids: [] } });
      expect(batchEmpty.statusCode).toBe(400);
    });
  });

  it("validates scope kind and rejects file path traversal", async () => {
    await withApp(async (token, inj) => {
      const auth = { authorization: `Bearer ${token}` };

      const badKind = await inj({
        method: "POST",
        url: "/api/tasks/1/scope",
        headers: auth,
        payload: { kind: "bogus", value: "example.com" },
      });
      expect(badKind.statusCode).toBe(400);
      expect(String(badKind.json().error)).toContain("bad kind");

      const escape = await inj({ method: "GET", url: "/api/tasks/1/files?path=../etc/passwd", headers: auth });
      expect(escape.statusCode).toBe(403);

      const badCoverage = await inj({ method: "GET", url: "/api/tasks/abc/coverage", headers: auth });
      expect(badCoverage.statusCode).toBe(400);
    });
  });

  it("exposes empty archive and schedule collections and validates batches", async () => {
    await withApp(async (token, inj) => {
      const auth = { authorization: `Bearer ${token}` };

      const archives = await inj({ method: "GET", url: "/api/task-archives", headers: auth });
      expect(archives.statusCode).toBe(200);
      expect(archives.json()).toMatchObject({ items: [], total: 0 });

      const archiveBatch = await inj({ method: "POST", url: "/api/tasks/archive/batch", headers: auth, payload: { task_ids: [] } });
      expect(archiveBatch.statusCode).toBe(400);

      const schedules = await inj({ method: "GET", url: "/api/schedules", headers: auth });
      expect(schedules.statusCode).toBe(200);
      expect(schedules.json()).toEqual({ schedules: [] });

      const schedEmpty = await inj({ method: "POST", url: "/api/schedules", headers: auth, payload: { name: "" } });
      expect(schedEmpty.statusCode).toBe(400);
    });
  });
});
