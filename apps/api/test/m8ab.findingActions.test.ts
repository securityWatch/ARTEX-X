import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";
import type { FindingExportRow } from "../src/db/findings.js";
import {
  buildZip,
  findingFilename,
  findingsCSV,
  findingsMarkdown,
  singleFindingMarkdown,
  type ExportTrafficMap,
} from "../src/subsystems/report/findingsExport.js";

// M8ab: finding action surface (deepen / generate-report / export) + task
// topology mapping + the two SSE shims the frontend opens. Contracts mirror
// server/findings_groups.go, server/finding_report.go, server/server.go
// (findingsExport), server/task_asset_mapping.go. Deepen/generate-report hit
// the LLM/provider gates so their success path needs a live provider; here we
// pin the validation + guard branches, and exercise export end-to-end because
// it is deterministic.

function findingRow(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: "10",
    task_id: "1",
    node_id: "5",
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

function exportRow(over: Record<string, unknown> = {}): Record<string, unknown> {
  return { ...findingRow(), task_description: "渗透任务", ...over };
}

function taskRow(over: Record<string, unknown> = {}): Record<string, unknown> {
  return { id: "1", exploration_id: "1", name: "任务", description: "渗透任务", goal: "g", status: "done", ...over };
}

function agentRow(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: "42",
    key: "reporter",
    name: "报告",
    description: "",
    role: "assistant",
    builtin: true,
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

interface StubOpts {
  finding?: Record<string, unknown> | null;
  task?: Record<string, unknown> | null;
  agent?: Record<string, unknown> | null;
  exportRows?: Record<string, unknown>[];
}

function makeStubPool(opts: StubOpts = {}): Db {
  const settings = new Map<string, string>();
  const empty = { rows: [] as unknown[], rowCount: 0 };
  const one = (row: Record<string, unknown>) => ({ rows: [row], rowCount: 1 });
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
      return row && String(params[0]) === String(row.id) ? one(row) : empty;
    }
    if (t.startsWith("SELECT f.id, f.task_id, f.node_id")) {
      const rows = opts.exportRows ?? [];
      return { rows, rowCount: rows.length };
    }
    if (t.includes("FROM tasks WHERE id = $1 AND deleted_at IS NULL")) {
      const row = opts.task;
      return row && String(params[0]) === String(row.id) ? one(row) : empty;
    }
    if (t.includes("FROM agents WHERE key=$1")) {
      const row = opts.agent;
      return row ? one(row) : empty;
    }
    // conversations / llm_profiles / traffic all resolve to empty for these tests.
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
    dataDir: "/tmp/artex-x-m8ab-data",
    skillDir: "/tmp/artex-x-m8ab-skills",
    baseDir: "/tmp/artex-x-m8ab-base",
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

describe("finding deepen (POST)", () => {
  it("400s for a bad finding id", async () => {
    await withApp({}, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/exploration/findings/0/deepen", headers: auth, payload: { description: "x" } });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toBe("bad finding id");
    });
  });

  it("400s when description is empty", async () => {
    await withApp({}, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/exploration/findings/10/deepen", headers: auth, payload: {} });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toBe("description is required");
    });
  });

  it("400s when description exceeds 4000 characters", async () => {
    await withApp({}, async (auth, inj) => {
      const res = await inj({
        method: "POST",
        url: "/api/exploration/findings/10/deepen",
        headers: auth,
        payload: { description: "x".repeat(4001) },
      });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toContain("at most 4000");
    });
  });

  it("404s for a missing finding", async () => {
    await withApp({ finding: null }, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/exploration/findings/999/deepen", headers: auth, payload: { description: "x" } });
      expect(res.statusCode).toBe(404);
      expect(res.json().error).toBe("finding not found");
    });
  });

  it("409s when the finding origin node is gone", async () => {
    await withApp({ finding: findingRow({ node_id: null }) }, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/exploration/findings/10/deepen", headers: auth, payload: { description: "深入利用" } });
      expect(res.statusCode).toBe(409);
      expect(res.json().error).toBe("finding origin task or node is no longer available");
    });
  });
});

describe("finding generate-report (POST)", () => {
  it("400s for a bad finding id", async () => {
    await withApp({}, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/exploration/findings/0/generate-report", headers: auth });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toBe("bad finding id");
    });
  });

  it("404s for a missing finding", async () => {
    await withApp({ finding: null }, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/exploration/findings/999/generate-report", headers: auth });
      expect(res.statusCode).toBe(404);
      expect(res.json().error).toBe("finding not found");
    });
  });

  it("409s when the finding has no exploration node", async () => {
    await withApp({ finding: findingRow({ node_id: null }) }, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/exploration/findings/10/generate-report", headers: auth });
      expect(res.statusCode).toBe(409);
      expect(res.json().error).toContain("探索节点");
    });
  });

  it("409s when the reporter agent is missing or disabled", async () => {
    await withApp({ finding: findingRow(), agent: null }, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/exploration/findings/10/generate-report", headers: auth });
      expect(res.statusCode).toBe(409);
      expect(res.json().error).toContain("reporter");
    });
    await withApp({ finding: findingRow(), agent: agentRow({ enabled: false }) }, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/exploration/findings/10/generate-report", headers: auth });
      expect(res.statusCode).toBe(409);
    });
  });

  it("503s when no LLM profile is available", async () => {
    await withApp({ finding: findingRow(), agent: agentRow() }, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/exploration/findings/10/generate-report", headers: auth });
      expect(res.statusCode).toBe(503);
    });
  });
});

describe("task topology mapping", () => {
  it("400s for a bad task id", async () => {
    await withApp({}, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/tasks/0/topology-mapping", headers: auth });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toBe("invalid id");
    });
  });

  it("404s for a missing task", async () => {
    await withApp({ task: null }, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/tasks/1/topology-mapping", headers: auth });
      expect(res.statusCode).toBe(404);
      expect(res.json().error).toBe("task not found");
    });
  });

  it("503s when no LLM profile is available", async () => {
    await withApp({ task: taskRow() }, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/tasks/1/topology-mapping", headers: auth });
      expect(res.statusCode).toBe(503);
    });
  });

  it("reports running=false when no mapping conversation is active", async () => {
    await withApp({ task: taskRow() }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/tasks/1/topology-mapping/status", headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ running: false });
    });
  });

  it("404s status for a missing task", async () => {
    await withApp({ task: null }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/tasks/1/topology-mapping/status", headers: auth });
      expect(res.statusCode).toBe(404);
    });
  });
});

describe("findings export (GET)", () => {
  it("400s for a bad format", async () => {
    await withApp({}, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/findings/export?format=xml&scope=all", headers: auth });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toContain("bad format");
    });
  });

  it("400s for a bad scope", async () => {
    await withApp({}, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/findings/export?format=json&scope=bogus", headers: auth });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toContain("bad scope");
    });
  });

  it("400s when scope=selected but ids is empty", async () => {
    await withApp({}, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/findings/export?format=json&scope=selected&ids=", headers: auth });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toBe("no findings selected");
    });
  });

  it("renders md-single markdown with a download header", async () => {
    await withApp({ exportRows: [exportRow()] }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/findings/export?format=md-single&scope=all", headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.headers["content-type"]).toContain("text/markdown");
      expect(String(res.headers["content-disposition"])).toContain("attachment");
      expect(res.body).toContain("漏洞发现汇总报告");
      expect(res.body).toContain("SSRF");
    });
  });

  it("renders csv with a BOM", async () => {
    await withApp({ exportRows: [exportRow()] }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/findings/export?format=csv&scope=all", headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.headers["content-type"]).toContain("text/csv");
      expect(res.body.charCodeAt(0)).toBe(0xfeff);
      expect(res.body).toContain("SSRF");
    });
  });

  it("renders json array of finding DTOs", async () => {
    await withApp({ exportRows: [exportRow()] }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/findings/export?format=json&scope=all", headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.headers["content-type"]).toContain("application/json");
      const body = res.json();
      expect(Array.isArray(body)).toBe(true);
      // FindingDTO serialises finding_id as a string (matches the reference DTO).
      expect(body[0].finding_id).toBe("10");
      expect(body[0].severity).toBe("high");
    });
  });

  it("builds a real zip for md-zip", async () => {
    await withApp({ exportRows: [exportRow()] }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/findings/export?format=md-zip&scope=all", headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.headers["content-type"]).toContain("application/zip");
      const buf = res.rawPayload;
      expect(buf.readUInt32LE(0)).toBe(0x04034b50); // local file header magic
      expect(buf.includes(Buffer.from("PK\u0005\u0006", "latin1"))).toBe(true); // EOCD magic
    });
  });
});

describe("findings export renderers", () => {
  const row: FindingExportRow = {
    finding: {
      id: 10,
      taskId: 1,
      nodeId: 5,
      vulnclass: "ssrf",
      name: "SSRF",
      severity: "high",
      summary: "概述文本",
      evidence: "GET / HTTP/1.1",
      worker: "w",
      assetIds: [],
      status: "confirmed",
      report: "",
      createdAt: new Date(0),
    },
    taskDescription: "渗透任务",
  };

  it("findingsMarkdown aggregates + sorts by severity", () => {
    const rows: FindingExportRow[] = [
      row,
      { ...row, finding: { ...row.finding, id: 11, severity: "critical", name: "CRIT" } },
    ];
    const md = findingsMarkdown(rows, new Date(0));
    expect(md).toContain("# 漏洞发现汇总报告");
    expect(md).toContain("发现总数**：2");
    // critical sorts before high
    expect(md.indexOf("CRIT")).toBeLessThan(md.indexOf("SSRF"));
  });

  it("findingsMarkdown handles the empty set", () => {
    const md = findingsMarkdown([], new Date(0));
    expect(md).toContain("_无匹配的漏洞。_");
  });

  it("singleFindingMarkdown includes the report body when present", () => {
    const md = singleFindingMarkdown({ ...row, finding: { ...row.finding, report: "# 详细\n内容" } }, new Date(0));
    expect(md).toContain("## 详细报告");
    expect(md).toContain("# 详细\n内容");
  });

  it("findingsCSV escapes quotes and prefixes a BOM", () => {
    const csv = findingsCSV([{ ...row, finding: { ...row.finding, summary: 'has "quote"' } }]);
    expect(csv.charCodeAt(0)).toBe(0xfeff);
    expect(csv).toContain('"has ""quote"""');
  });

  it("append traffic evidence when a traffic map is provided", () => {
    const traffic: ExportTrafficMap = new Map([
      [10, { version: 3, bindings: [{ id: "b1", role: "proof", note: "", method: "GET", url: "/x", status: 200 }] }],
    ]);
    const md = findingsMarkdown([row], new Date(0), traffic);
    expect(md).toContain("## 关联流量证据");
    expect(md).toContain("证据版本：3");
  });

  it("findingFilename is filesystem-safe", () => {
    const name = findingFilename(row);
    expect(name.endsWith(".md")).toBe(true);
    expect(name).toContain("SSRF");
    expect(name).not.toMatch(/[\\/]/);
  });

  it("buildZip emits a valid empty archive", () => {
    const buf = buildZip([], new Date(0));
    expect(buf.readUInt32LE(0)).toBe(0x06054b50); // EOCD immediately
    expect(buf.length).toBe(22);
  });
});

describe("deferred SSE shims", () => {
  it("side-question events stream sends a cleared frame then closes", async () => {
    await withApp({}, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/side-questions/1/events", headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.headers["content-type"]).toContain("text/event-stream");
      expect(res.body).toContain("event: cleared");
    });
  });
});
