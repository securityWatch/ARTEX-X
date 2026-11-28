import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";

// M8s: finding-case write surface (unified-report save + member detach) over a
// stub DB. Contracts mirror server/finding_cases.go (updateCaseReport /
// removeFindingCaseMember) and the unified-report validator.

const VALID_REPORT = [
  "# 概述",
  "概述内容",
  "# 影响",
  "影响内容",
  "# 前置条件",
  "前置内容",
  "# 复现步骤",
  "复现内容",
  "# 证据",
  "证据内容",
  "# PoC",
  "```bash",
  "curl http://target/",
  "```",
  "# 根因分析",
  "根因内容",
  "# 修复建议",
  "修复内容",
].join("\n");

function taskRow(id: string): Record<string, unknown> {
  return {
    id,
    name: `task-${id}`,
    category_id: null,
    description: "",
    goal: "",
    exploration_id: "1",
    status: "done",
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
  };
}

interface StubOpts {
  caseRow?: Record<string, unknown> | null;
  contextTask?: Record<string, unknown> | null;
  taskLink?: boolean;
  memberCaseId?: string | null;
  priorDetach?: boolean;
  originTaskId?: string;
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
    if (t.startsWith("SELECT c.id,c.task_id")) {
      const row = opts.caseRow;
      return row && String(params[0]) === String(row.id) ? { rows: [row], rowCount: 1 } : empty;
    }
    if (t.startsWith("SELECT count(*) AS n, count(*) FILTER")) {
      return { rows: [{ n: "1", critical: "0", high: "1", medium: "0", low: "0" }], rowCount: 1 };
    }
    if (t.startsWith("SELECT id, name, category_id") && t.includes("AND deleted_at IS NULL")) {
      const row = opts.contextTask;
      return row && String(params[0]) === String(row.id) ? { rows: [row], rowCount: 1 } : empty;
    }
    if (t.includes("EXISTS(SELECT 1 FROM task_relations")) {
      return { rows: [{ ok: opts.taskLink ?? false }], rowCount: 1 };
    }
    if (t.startsWith("SELECT pg_advisory_xact_lock")) return empty;
    if (t.startsWith("SELECT origin_task_id FROM finding_cases")) {
      return { rows: [{ origin_task_id: opts.originTaskId ?? "1" }], rowCount: 1 };
    }
    if (t.startsWith("SELECT id FROM tasks WHERE id=") && t.includes("FOR UPDATE")) {
      return empty;
    }
    if (t.startsWith("SELECT case_id FROM finding_case_members")) {
      if (opts.memberCaseId == null) return empty;
      return { rows: [{ case_id: opts.memberCaseId }], rowCount: 1 };
    }
    if (t.startsWith("SELECT EXISTS(SELECT 1 FROM finding_case_events")) {
      return { rows: [{ ok: opts.priorDetach ?? false }], rowCount: 1 };
    }
    if (t.startsWith("UPDATE finding_cases SET title=")) return { rows: [], rowCount: 1 };
    if (t.startsWith("INSERT INTO finding_case_blocks")) return { rows: [], rowCount: 1 };
    if (t.startsWith("INSERT INTO finding_case_events")) return { rows: [], rowCount: 1 };
    if (t.startsWith("DELETE FROM finding_case_members")) return { rows: [], rowCount: 1 };
    if (t.startsWith("UPDATE finding_case_suggestions")) return { rows: [], rowCount: 0 };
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
    dataDir: "/tmp/artex-x-m8s-data",
    skillDir: "/tmp/artex-x-m8s-skills",
    baseDir: "/tmp/artex-x-m8s-base",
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

const CASE = {
  id: "3",
  task_id: "1",
  title: "SSRF 组",
  reason: "同一入口",
  severity: "high",
  severity_reason: "",
  report: "",
  version: 1,
  report_version: 0,
  active: true,
  created_at: new Date(0),
};

describe("finding-case report save", () => {
  it("saves a complete report and returns ok", async () => {
    await withApp({ caseRow: CASE }, async (auth, inj) => {
      const res = await inj({
        method: "PUT",
        url: "/api/exploration/finding-cases/3/report",
        headers: auth,
        payload: { version: 1, title: "新标题", report: VALID_REPORT, severity: "high", severity_reason: "r" },
      });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ ok: true });
    });
  });

  it("rejects a report missing required sections", async () => {
    await withApp({ caseRow: CASE }, async (auth, inj) => {
      const res = await inj({
        method: "PUT",
        url: "/api/exploration/finding-cases/3/report",
        headers: auth,
        payload: { version: 1, title: "t", report: "# 概述\n只有概述", severity: "high", severity_reason: "r" },
      });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toContain("统一报告缺少有内容的章节");
    });
  });

  it("rejects an unclosed fenced block", async () => {
    await withApp({ caseRow: CASE }, async (auth, inj) => {
      const res = await inj({
        method: "PUT",
        url: "/api/exploration/finding-cases/3/report",
        headers: auth,
        payload: { version: 1, title: "t", report: "# 概述\n内容\n```bash\ncurl x", severity: "high", severity_reason: "r" },
      });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toContain("统一报告代码块未闭合");
    });
  });

  it("rejects an invalid severity", async () => {
    await withApp({ caseRow: CASE }, async (auth, inj) => {
      const res = await inj({
        method: "PUT",
        url: "/api/exploration/finding-cases/3/report",
        headers: auth,
        payload: { version: 1, title: "t", report: VALID_REPORT, severity: "nope", severity_reason: "r" },
      });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toBe("完整报告、名称、有效等级和评级依据必填");
    });
  });

  it("409s when the version is stale", async () => {
    await withApp({ caseRow: CASE }, async (auth, inj) => {
      const res = await inj({
        method: "PUT",
        url: "/api/exploration/finding-cases/3/report",
        headers: auth,
        payload: { version: 2, title: "新标题", report: VALID_REPORT, severity: "high", severity_reason: "r" },
      });
      expect(res.statusCode).toBe(409);
      expect(res.json().error).toBe("漏洞组已变更，请重新读取证据后再操作");
    });
  });

  it("403s when the case is inherited from a source task", async () => {
    await withApp(
      { caseRow: CASE, contextTask: taskRow("5"), taskLink: true },
      async (auth, inj) => {
        const res = await inj({
          method: "PUT",
          url: "/api/exploration/finding-cases/3/report?context_task=5",
          headers: auth,
          payload: { version: 1, title: "新标题", report: VALID_REPORT, severity: "high", severity_reason: "r" },
        });
        expect(res.statusCode).toBe(403);
        expect(res.json().error).toBe("继承漏洞组只读");
      },
    );
  });

  it("404s for a missing case", async () => {
    await withApp({ caseRow: null }, async (auth, inj) => {
      const res = await inj({
        method: "PUT",
        url: "/api/exploration/finding-cases/999/report",
        headers: auth,
        payload: { version: 1, title: "t", report: VALID_REPORT, severity: "high", severity_reason: "r" },
      });
      expect(res.statusCode).toBe(404);
      expect(res.json().error).toBe("漏洞组不存在");
    });
  });
});

describe("finding-case member detach", () => {
  it("detaches a member and returns ok", async () => {
    await withApp({ caseRow: CASE, memberCaseId: "3" }, async (auth, inj) => {
      const res = await inj({
        method: "DELETE",
        url: "/api/exploration/finding-cases/3/members/10",
        headers: auth,
        payload: { reason: "误报" },
      });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ ok: true });
    });
  });

  it("treats a repeated removal as idempotent", async () => {
    await withApp({ caseRow: CASE, memberCaseId: null, priorDetach: true }, async (auth, inj) => {
      const res = await inj({
        method: "DELETE",
        url: "/api/exploration/finding-cases/3/members/10",
        headers: auth,
        payload: {},
      });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ ok: true });
    });
  });

  it("409s when the finding sits in another case", async () => {
    await withApp({ caseRow: CASE, memberCaseId: "999" }, async (auth, inj) => {
      const res = await inj({
        method: "DELETE",
        url: "/api/exploration/finding-cases/3/members/10",
        headers: auth,
        payload: {},
      });
      expect(res.statusCode).toBe(409);
      expect(res.json().error).toBe("漏洞组已变更，请重新读取证据后再操作");
    });
  });

  it("400s for an invalid finding id", async () => {
    await withApp({ caseRow: CASE }, async (auth, inj) => {
      const res = await inj({
        method: "DELETE",
        url: "/api/exploration/finding-cases/3/members/0",
        headers: auth,
        payload: {},
      });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toBe("无效漏洞编号");
    });
  });
});
