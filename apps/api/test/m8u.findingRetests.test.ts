import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";
import {
  ErrRetestNotRunning,
  createFindingRetest,
  findingRetestInitialMessage,
  recordFindingRetestResult,
  type FindingRetest,
} from "../src/db/findingRetests.js";

// M8u: finding-retest reads (active list + per-finding history) over a stub DB.
// Contracts mirror server/finding_retests.go: active finding ids are strings,
// history ids are numbers.

function findingRow(over: Record<string, unknown> = {}) {
  return {
    id: "10",
    task_id: "1",
    node_id: null,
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

function retestRow(over: Record<string, unknown> = {}) {
  return {
    id: "7",
    finding_id: "10",
    conversation_id: "3",
    status: "completed",
    verdict: "reproduced",
    notes: "",
    summary: "已复现",
    evidence: "ev",
    error: "",
    created_at: new Date(0),
    started_at: new Date(0),
    finished_at: new Date(0),
    ...over,
  };
}

interface StubOpts {
  finding?: Record<string, unknown> | null;
  history?: Record<string, unknown>[];
  active?: Record<string, unknown>[];
  /** Retester agent row returned by getAgentByKey (null = agent missing). */
  agent?: Record<string, unknown> | null;
  /** Tool rows keyed by tool key returned by getTool. */
  tools?: Record<string, Record<string, unknown>>;
}

function agentRow(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: "42",
    key: "retester",
    name: "漏洞复测",
    description: "",
    role: "assistant",
    builtin: false,
    enabled: true,
    llm_profile_id: null,
    max_turns: 100,
    run_seconds: 1200,
    web_search: false,
    interactive_shell: false,
    wrapup_prompt: "",
    wrapup_max_turns: 0,
    task_timeout_wrapup_prompt: "",
    task_timeout_wrapup_max_turns: 0,
    trigger_run_mode: "serial",
    trigger_merge_mode: "all",
    trigger_max_parallel: 5,
    ...over,
  };
}

function toolRow(key: string, over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    key,
    system: true,
    description: "",
    schema: {},
    agents: ["retester"],
    enabled: true,
    kind: "builtin",
    exec: {},
    deferred: false,
    ...over,
  };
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
    if (t.startsWith("SELECT id, finding_id, conversation_id, status FROM finding_retests WHERE status IN")) {
      const rows = opts.active ?? [];
      return { rows, rowCount: rows.length };
    }
    if (t.includes("FROM finding_retests WHERE finding_id=$1 ORDER BY id DESC")) {
      const rows = opts.history ?? [];
      return { rows, rowCount: rows.length };
    }
    if (t.includes("FROM agents WHERE key=$1")) {
      const row = opts.agent;
      return row ? { rows: [row], rowCount: 1 } : empty;
    }
    if (t.includes("FROM tools WHERE key=$1")) {
      const row = opts.tools?.[String(params[0])];
      return row ? { rows: [row], rowCount: 1 } : empty;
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
    dataDir: "/tmp/artex-x-m8u-data",
    skillDir: "/tmp/artex-x-m8u-skills",
    baseDir: "/tmp/artex-x-m8u-base",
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

describe("active finding retests", () => {
  it("lists active retests with string finding ids", async () => {
    await withApp(
      { active: [{ id: "7", finding_id: "10", conversation_id: "3", status: "running" }] },
      async (auth, inj) => {
        const res = await inj({ method: "GET", url: "/api/exploration/findings/retests/active", headers: auth });
        expect(res.statusCode).toBe(200);
        const body = res.json();
        expect(body.retests).toHaveLength(1);
        expect(body.retests[0]).toEqual({ id: 7, finding_id: "10", conversation_id: 3, status: "running" });
      },
    );
  });

  it("returns an empty list when nothing is active", async () => {
    await withApp({ active: [] }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/findings/retests/active", headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ retests: [] });
    });
  });
});

describe("finding retest history", () => {
  it("lists a finding's retests newest first", async () => {
    await withApp({ finding: findingRow(), history: [retestRow()] }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/findings/10/retests", headers: auth });
      expect(res.statusCode).toBe(200);
      const body = res.json();
      expect(body.retests).toHaveLength(1);
      expect(body.retests[0].id).toBe(7);
      expect(body.retests[0].finding_id).toBe(10);
      expect(body.retests[0].verdict).toBe("reproduced");
    });
  });

  it("404s for a missing finding", async () => {
    await withApp({ finding: null }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/findings/999/retests", headers: auth });
      expect(res.statusCode).toBe(404);
      expect(res.json().error).toBe("finding not found");
    });
  });

  it("400s for a bad finding id", async () => {
    await withApp({}, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/findings/0/retests", headers: auth });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toBe("bad finding id");
    });
  });
});

describe("start finding retest (POST)", () => {
  const bothTools = {
    get_finding_retest_context: toolRow("get_finding_retest_context"),
    record_finding_retest_result: toolRow("record_finding_retest_result"),
  };

  it("400s for a bad finding id", async () => {
    await withApp({}, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/exploration/findings/0/retests", headers: auth, payload: {} });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toBe("bad finding id");
    });
  });

  it("400s when notes exceed 4000 characters", async () => {
    await withApp({ finding: findingRow() }, async (auth, inj) => {
      const res = await inj({
        method: "POST",
        url: "/api/exploration/findings/10/retests",
        headers: auth,
        payload: { notes: "x".repeat(4001) },
      });
      expect(res.statusCode).toBe(400);
    });
  });

  it("404s for a missing finding", async () => {
    await withApp({ finding: null }, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/exploration/findings/999/retests", headers: auth, payload: {} });
      expect(res.statusCode).toBe(404);
      expect(res.json().error).toBe("finding not found");
    });
  });

  it("409s when the retester agent is missing or disabled", async () => {
    await withApp({ finding: findingRow(), agent: null }, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/exploration/findings/10/retests", headers: auth, payload: {} });
      expect(res.statusCode).toBe(409);
    });
    await withApp({ finding: findingRow(), agent: agentRow({ enabled: false }) }, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/exploration/findings/10/retests", headers: auth, payload: {} });
      expect(res.statusCode).toBe(409);
    });
  });

  it("409s when a retest tool is missing or unbound", async () => {
    await withApp({ finding: findingRow(), agent: agentRow(), tools: {} }, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/exploration/findings/10/retests", headers: auth, payload: {} });
      expect(res.statusCode).toBe(409);
    });
  });

  it("503s when no LLM profile is available", async () => {
    await withApp({ finding: findingRow(), agent: agentRow(), tools: bothTools }, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/exploration/findings/10/retests", headers: auth, payload: {} });
      expect(res.statusCode).toBe(503);
    });
  });
});

describe("retest repository helpers", () => {
  const retest: FindingRetest = {
    id: 1,
    finding_id: 10,
    conversation_id: 3,
    status: "running",
    verdict: "",
    notes: "",
    summary: "",
    evidence: "",
    error: "",
    created_at: new Date(0),
    started_at: null,
    finished_at: null,
  };

  it("initial message mentions the finding and appends notes", () => {
    const plain = findingRetestInitialMessage(retest);
    expect(plain).toContain("#10");
    expect(plain).toContain("get_finding_retest_context");
    expect(plain).not.toContain("本次复测补充说明");
    const withNotes = findingRetestInitialMessage({ ...retest, notes: "仅在测试网段验证" });
    expect(withNotes).toContain("本次复测补充说明");
    expect(withNotes).toContain("仅在测试网段验证");
  });

  it("createFindingRetest returns null when the finding is absent", async () => {
    const pool = makeStubPool({ finding: null });
    const out = await createFindingRetest(pool, 999, "");
    expect(out).toBeNull();
  });

  it("recordFindingRetestResult validates verdict/summary/evidence before touching the DB", async () => {
    const pool = makeStubPool({});
    await expect(recordFindingRetestResult(pool, 3, "bogus", "s", "e")).rejects.toThrow(/verdict/);
    await expect(recordFindingRetestResult(pool, 3, "reproduced", "", "e")).rejects.toThrow(/不能为空/);
    // A valid call against a stub that updates 0 rows surfaces the not-running error.
    await expect(recordFindingRetestResult(pool, 3, "reproduced", "s", "e")).rejects.toThrow(ErrRetestNotRunning);
  });
});
