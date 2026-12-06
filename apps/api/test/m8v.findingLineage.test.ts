import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";

// M8v: finding lineage (the exploration sub-DAG from root to a finding's node).
// Contract mirrors server.go findingLineage: getFinding -> 404; empty {nodes,edges}
// when the finding has no node/task or the task is gone; otherwise the ancestor
// node DTOs + edges among them.

function findingRow(over: Record<string, unknown> = {}) {
  return {
    id: "10",
    task_id: "1",
    node_id: "100",
    vulnclass: "ssrf",
    name: "SSRF",
    severity: "high",
    summary: "s",
    evidence: "e",
    worker: "w",
    asset_ids: [],
    status: "confirmed",
    report: "",
    created_at: new Date(0),
    ...over,
  };
}

function taskRow(over: Record<string, unknown> = {}) {
  return {
    id: "1",
    name: "t",
    category_id: null,
    description: "",
    goal: "",
    exploration_id: "5",
    status: "running",
    paused: false,
    pause_reason: "",
    queued: false,
    queued_at: null,
    queue_mode: "",
    llm_profile_id: null,
    active_llm_profile_id: null,
    llm_chain_revision: "1",
    company_id: null,
    parent_ref: null,
    timeout_seconds: 0,
    stop_reason: "",
    plan_heartbeat_seconds: 0,
    coverage_enabled: false,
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

function nodeRow(over: Record<string, unknown> = {}) {
  return {
    id: "100",
    kind: "intent",
    payload: { summary: "scan" },
    priority: 5,
    state: "open",
    origin: "planner",
    owner: null,
    blocked_reason: null,
    delete_reason: null,
    created_at: new Date(0),
    ...over,
  };
}

interface StubOpts {
  finding?: Record<string, unknown> | null;
  task?: Record<string, unknown> | null;
  nodes?: Record<string, unknown>[];
  edges?: Record<string, unknown>[];
}

function makeStubPool(opts: StubOpts = {}): Db {
  const settings = new Map<string, string>();
  const empty = { rows: [] as unknown[], rowCount: 0 };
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
    if (t.startsWith("SELECT id, task_id, node_id") && t.includes("FROM findings WHERE id = $1")) {
      const row = opts.finding;
      return row && String(params[0]) === String(row.id) ? { rows: [row], rowCount: 1 } : empty;
    }
    if (t.includes("FROM tasks WHERE id = $1 AND deleted_at IS NULL")) {
      const row = opts.task;
      return row ? { rows: [row], rowCount: 1 } : empty;
    }
    if (t.startsWith("WITH RECURSIVE anc(id) AS") && t.includes("FROM exploration_nodes")) {
      const rows = opts.nodes ?? [];
      return { rows, rowCount: rows.length };
    }
    if (t.startsWith("WITH RECURSIVE anc(id) AS") && t.includes("FROM exploration_edges")) {
      const rows = opts.edges ?? [];
      return { rows, rowCount: rows.length };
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
    dataDir: "/tmp/artex-x-m8v-data",
    skillDir: "/tmp/artex-x-m8v-skills",
    baseDir: "/tmp/artex-x-m8v-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

async function withApp(opts: StubOpts, fn: (auth: Record<string, string>, inj: FastifyInstance["inject"]) => Promise<void>) {
  const app = await buildApp(makeConfig(), { pool: makeStubPool(opts), jwtKey, traffic: null });
  await app.ready();
  const init = await app.inject({ method: "POST", url: "/api/auth/init", payload: { password: "password123" } });
  const auth = { authorization: `Bearer ${init.json().token as string}` };
  try {
    await fn(auth, app.inject.bind(app));
  } finally {
    await app.close();
  }
}

describe("finding lineage", () => {
  it("returns the ancestor sub-DAG as node/edge DTOs", async () => {
    await withApp(
      {
        finding: findingRow(),
        task: taskRow(),
        nodes: [
          nodeRow({ id: "1", kind: "fact", payload: { text: "root" }, state: "origin", origin: "human" }),
          nodeRow({ id: "100", kind: "intent" }),
        ],
        edges: [{ src_id: "1", dst_id: "100", rel: "derived_from" }],
      },
      async (auth, inj) => {
        const res = await inj({ method: "GET", url: "/api/exploration/findings/10/lineage", headers: auth });
        expect(res.statusCode).toBe(200);
        const body = res.json();
        expect(body.nodes).toHaveLength(2);
        expect(body.nodes[0]).toMatchObject({ id: "1", type: "fact", state: "origin", origin: "human", priority: 5 });
        expect(body.nodes[0].payload).toBe(JSON.stringify({ text: "root" }));
        expect(body.nodes[0].ts).toBe(new Date(0).toISOString());
        expect(body.nodes[1]).toMatchObject({ id: "100", type: "intent" });
        expect(body.edges).toEqual([{ src: "1", dst: "100", rel: "derived_from" }]);
      },
    );
  });

  it("returns empty nodes/edges when the finding has no node/task", async () => {
    await withApp({ finding: findingRow({ node_id: null }) }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/findings/10/lineage", headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ nodes: [], edges: [] });
    });
  });

  it("returns empty nodes/edges when the originating task is gone", async () => {
    await withApp({ finding: findingRow(), task: null }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/findings/10/lineage", headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ nodes: [], edges: [] });
    });
  });

  it("returns empty nodes/edges for a nonexistent node in a live task", async () => {
    await withApp({ finding: findingRow(), task: taskRow(), nodes: [], edges: [] }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/findings/10/lineage", headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ nodes: [], edges: [] });
    });
  });

  it("404s for a missing finding", async () => {
    await withApp({ finding: null }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/findings/999/lineage", headers: auth });
      expect(res.statusCode).toBe(404);
      expect(res.json().error).toBe("finding not found");
    });
  });

  it("400s for a bad finding id", async () => {
    await withApp({}, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/findings/0/lineage", headers: auth });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toBe("bad finding id");
    });
  });
});
