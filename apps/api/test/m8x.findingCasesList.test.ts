import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";

// M8x: global finding-cases list (GET /api/exploration/finding-cases).
// Contract mirrors server/finding_cases.go listFindingCases: case folders +
// ungrouped findings under the shared filter, with stats + matching_reports.

function caseRow(over: Record<string, unknown> = {}) {
  return {
    id: "9",
    task_id: "1",
    title: "T",
    reason: "R",
    severity: "high",
    severity_reason: "",
    report: "SECRET",
    version: "1",
    report_version: "1",
    active: true,
    created_at: new Date(0),
    ...over,
  };
}

function findingRow(over: Record<string, unknown> = {}) {
  return {
    id: "5",
    task_id: "1",
    node_id: null,
    vulnclass: "ssrf",
    name: "SSRF",
    severity: "high",
    summary: "s",
    evidence: "ev",
    worker: "w",
    asset_ids: [],
    status: "confirmed",
    report: "repbody",
    created_at: new Date(0),
    ...over,
  };
}

interface StubOpts {
  total?: number;
  pageRows?: Array<{ cid: string; fid: string; matched_ids: number[] }>;
  caseRow?: Record<string, unknown> | null;
  countsRow?: Record<string, unknown>;
  contexts?: Array<Record<string, unknown>>;
  findings?: Map<number, Record<string, unknown>>;
  stats?: Record<string, string>;
  matchingReports?: number;
}

const ZERO_STATS = { total: "0", reports: "0", critical: "0", high: "0", medium: "0", low: "0", unassessed: "0" };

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
    if (t.includes("SELECT count(*) AS c FROM entities")) {
      return { rows: [{ c: String(opts.total ?? 0) }], rowCount: 1 };
    }
    if (t.includes("SELECT e.cid,e.fid,e.matched_ids FROM entities e")) {
      const rows = opts.pageRows ?? [];
      return { rows, rowCount: rows.length };
    }
    if (t.includes("FROM finding_cases c WHERE id=$1")) {
      return opts.caseRow ? { rows: [opts.caseRow], rowCount: 1 } : empty;
    }
    if (t.includes("FROM findings f JOIN finding_case_members m ON m.finding_id=f.id WHERE m.case_id=$1")) {
      return { rows: [opts.countsRow ?? { n: "0", critical: "0", high: "0", medium: "0", low: "0" }], rowCount: 1 };
    }
    if (t.includes("WHERE c.id IN (SELECT jsonb_array_elements_text")) {
      const rows = opts.contexts ?? [];
      return { rows, rowCount: rows.length };
    }
    if (t.startsWith("SELECT id, task_id, node_id") && t.includes("FROM findings WHERE id = $1")) {
      const row = opts.findings?.get(Number(params[0]));
      return row ? { rows: [row], rowCount: 1 } : empty;
    }
    if (t.includes("AS unassessed FROM defects")) {
      return { rows: [opts.stats ?? ZERO_STATS], rowCount: 1 };
    }
    if (t.startsWith("SELECT COUNT(*) AS c FROM findings f LEFT JOIN tasks t")) {
      return { rows: [{ c: String(opts.matchingReports ?? 0) }], rowCount: 1 };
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
    dataDir: "/tmp/artex-x-m8x-data",
    skillDir: "/tmp/artex-x-m8x-skills",
    baseDir: "/tmp/artex-x-m8x-base",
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

describe("finding-cases list", () => {
  it("returns an empty page with zeroed stats", async () => {
    await withApp({ total: 0, matchingReports: 0 }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/finding-cases", headers: auth });
      expect(res.statusCode).toBe(200);
      const body = res.json();
      expect(body.total).toBe(0);
      expect(body.matching_reports).toBe(0);
      expect(body.page).toBe(1);
      expect(body.page_size).toBe(20);
      expect(body.items).toEqual([]);
      expect(body.stats).toEqual({ total: 0, reports: 0, critical: 0, high: 0, medium: 0, low: 0, unassessed: 0 });
    });
  });

  it("renders an ungrouped finding without report/evidence", async () => {
    await withApp(
      {
        total: 1,
        pageRows: [{ cid: "0", fid: "5", matched_ids: [5] }],
        findings: new Map([[5, findingRow({ id: "5" })]]),
        stats: { total: "1", reports: "1", critical: "0", high: "1", medium: "0", low: "0", unassessed: "0" },
        matchingReports: 1,
      },
      async (auth, inj) => {
        const res = await inj({ method: "GET", url: "/api/exploration/finding-cases", headers: auth });
        expect(res.statusCode).toBe(200);
        const body = res.json();
        expect(body.total).toBe(1);
        expect(body.matching_reports).toBe(1);
        expect(body.items).toHaveLength(1);
        const item = body.items[0];
        expect(item.case).toBeNull();
        expect(item.matched_ids).toEqual([5]);
        expect(item.finding.id).toBe("5");
        expect(item.finding.evidence).toBe("");
        expect(item.finding.report).toBeUndefined();
      },
    );
  });

  it("renders a case folder with context and member counts, omitting report", async () => {
    await withApp(
      {
        total: 1,
        pageRows: [{ cid: "9", fid: "1", matched_ids: [1, 2] }],
        caseRow: caseRow(),
        countsRow: { n: "2", critical: "0", high: "2", medium: "0", low: "0" },
        contexts: [
          {
            id: "9",
            task_name: "内网渗透",
            task_description: "d",
            last_found_at: new Date("2024-01-01T00:00:00Z"),
            asset_ids: [],
            asset_count: "0",
          },
        ],
        stats: { total: "1", reports: "2", critical: "0", high: "1", medium: "0", low: "0", unassessed: "0" },
        matchingReports: 2,
      },
      async (auth, inj) => {
        const res = await inj({ method: "GET", url: "/api/exploration/finding-cases", headers: auth });
        expect(res.statusCode).toBe(200);
        const item = res.json().items[0];
        expect(item.finding).toBeUndefined();
        expect(item.case.id).toBe("9");
        expect(item.case.count).toBe(2);
        expect(item.case.high).toBe(2);
        expect(item.case.report).toBeUndefined();
        expect(item.matched_ids).toEqual([1, 2]);
        expect(item.task_name).toBe("内网渗透");
        expect(item.asset_count).toBe(0);
        expect(item.assets).toEqual([]);
        expect(item.last_found_at).toBe("2024-01-01T00:00:00.000Z");
      },
    );
  });

  it("clamps page/limit and truncates a huge limit to 100", async () => {
    await withApp({ total: 0, matchingReports: 0 }, async (auth, inj) => {
      const res = await inj({
        method: "GET",
        url: "/api/exploration/finding-cases?page=0&limit=999",
        headers: auth,
      });
      expect(res.statusCode).toBe(200);
      expect(res.json().page).toBe(1);
      expect(res.json().page_size).toBe(100);
    });
  });
});
