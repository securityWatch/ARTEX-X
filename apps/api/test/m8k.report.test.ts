import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";
import { renderReport } from "../src/subsystems/report/report.js";

// M8k: deliverable Markdown report (GET /api/report). Findings come from the
// task's exploration nodes; asset counts come from the global assets rollup.
// The renderer is exercised directly and the route through a stub pool.

function taskRow() {
  return {
    id: "1",
    name: "task-one",
    category_id: null,
    description: "对 203.0.113.83 的授权渗透",
    goal: "侦察→指纹→漏洞验证",
    exploration_id: "7",
    status: "done",
    paused: false,
    pause_reason: "",
    queued: false,
    queued_at: null,
    queue_mode: "",
    llm_profile_id: null,
    active_llm_profile_id: null,
    llm_chain_revision: 0,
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
    active_run_seconds: 0,
    run_segment_started_at: null,
    archived_at: null,
    deleted_at: null,
    completed_at: null,
    created_at: new Date("2026-01-01T00:00:00Z"),
    updated_at: new Date("2026-01-01T00:00:00Z"),
  };
}

function findingRow(id: string, payload: Record<string, unknown>) {
  return {
    id,
    kind: "finding",
    payload,
    priority: 0,
    state: "open",
    origin: "agent",
    owner: null,
    blocked_reason: null,
    delete_reason: null,
    created_at: new Date("2026-01-01T00:00:00Z"),
  };
}

function makeStubPool() {
  const settings = new Map<string, string>();
  const handle = async (text: string, params: unknown[]) => {
    const t = text.replace(/\s+/g, " ").trim();
    const empty = { rows: [], rowCount: 0 };
    if (t.startsWith("SELECT value FROM settings WHERE key = $1")) {
      const v = settings.get(String(params[0]));
      return { rows: v === undefined ? [] : [{ value: v }], rowCount: v === undefined ? 0 : 1 };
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
    if (t.includes("FROM agents WHERE key=$1")) return empty;
    if (t.includes("FROM tasks WHERE id = $1 AND deleted_at IS NULL")) {
      const id = Number(params[0]);
      return id === 1 ? { rows: [taskRow()], rowCount: 1 } : empty;
    }
    if (t.includes("FROM exploration_nodes") && t.includes("kind = $2")) {
      return {
        rows: [
          findingRow("11", { vulnclass: "sqli", name: "登录处 SQL 注入", severity: "high", summary: "可注入", evidence: { poc: "curl -X POST /login" } }),
          findingRow("10", { vulnclass: "info_leak", severity: "low", summary: "版本泄露" }),
        ],
        rowCount: 2,
      };
    }
    if (t.includes("FROM assets") && t.includes("GROUP BY type")) {
      return { rows: [{ type: "ip", c: "3" }, { type: "service", c: "2" }, { type: "unknown", c: "9" }], rowCount: 3 };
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
    dataDir: "/tmp/artex-x-m8k-data",
    skillDir: "/tmp/artex-x-m8k-skills",
    baseDir: "/tmp/artex-x-m8k-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

describe("M8k report renderer", () => {
  it("renders an empty report", () => {
    const md = renderReport({
      title: "",
      goal: "",
      generatedAt: new Date(2026, 0, 2, 3, 4, 5),
      assetCounts: {},
      findings: [],
    });
    expect(md).toContain("# 渗透测试报告 — 未命名任务");
    expect(md).toContain("- **任务目标**：（未指定）");
    expect(md).toContain("- **生成时间**：2026-01-02 03:04:05");
    expect(md).toContain("- 确认发现：**0** 个");
    expect(md).toContain("_本次未确认漏洞。_");
  });

  it("sorts findings by severity and renders PoC blocks", () => {
    const md = renderReport({
      title: "t",
      goal: "g",
      generatedAt: new Date(2026, 0, 2, 3, 4, 5),
      assetCounts: { service: 2, ip: 3 },
      findings: [
        { payload: { vulnclass: "info_leak", severity: "low", summary: "x" } },
        { payload: { vulnclass: "sqli", name: "SQL注入", severity: "high", summary: "可注入", evidence: { poc: "payload" } } },
      ],
    });
    // high before low
    expect(md.indexOf("[HIGH]")).toBeLessThan(md.indexOf("[LOW]"));
    expect(md).toContain("### 1. [HIGH] SQL注入");
    expect(md).toContain("**PoC / 证据：**");
    expect(md).toContain("payload");
    // asset types sorted alphabetically: ip 3、service 2
    expect(md).toContain("- 资产：ip 3、service 2");
  });
});

describe("M8k report route", () => {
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

  it("renders the task report as Markdown", async () => {
    await withApp(async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/report?task=1", headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.headers["content-type"]).toContain("text/markdown");
      const md = res.body;
      expect(md).toContain("# 渗透测试报告 — 对 203.0.113.83 的授权渗透");
      expect(md).toContain("- **任务目标**：侦察→指纹→漏洞验证");
      expect(md).toContain("- 确认发现：**2** 个");
      expect(md).toContain("### 1. [HIGH] 登录处 SQL 注入");
      expect(md).toContain("### 2. [LOW] info_leak");
      // filtered to the six known types: unknown 9 dropped
      expect(md).toContain("- 资产：ip 3、service 2");
      expect(md).not.toContain("unknown");
    });
  });

  it("returns 404 for an unknown task", async () => {
    await withApp(async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/report?task=999", headers: auth });
      expect(res.statusCode).toBe(404);
      expect(res.json().error).toBe("no active task");
    });
  });
});
