import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";

// M8r: finding-case read surface (detail+events / members / suggestions) over a
// stub DB. Contracts mirror server/finding_cases.go.

function memberRow(over: Record<string, unknown> = {}) {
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

interface StubOpts {
  caseRow?: Record<string, unknown> | null;
  counts?: { n: number; critical: number; high: number; medium: number; low: number };
  events?: unknown[];
  members?: Record<string, unknown>[];
  suggestions?: Record<string, unknown>[];
  suggestionMembers?: Record<string, unknown>[];
}

function makeStubPool(opts: StubOpts = {}): Db {
  const settings = new Map<string, string>();
  const handle = async (text: string, params: unknown[]) => {
    const t = text.replace(/\s+/g, " ").trim();
    const empty = { rows: [] as unknown[], rowCount: 0 };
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
      const c = opts.counts ?? { n: 0, critical: 0, high: 0, medium: 0, low: 0 };
      return {
        rows: [
          {
            n: String(c.n),
            critical: String(c.critical),
            high: String(c.high),
            medium: String(c.medium),
            low: String(c.low),
          },
        ],
        rowCount: 1,
      };
    }
    if (t.startsWith("SELECT count(*) AS n FROM finding_case_members WHERE case_id=$1")) {
      return { rows: [{ n: String((opts.members ?? []).length) }], rowCount: 1 };
    }
    if (t.startsWith("SELECT id, task_id") && t.includes("JOIN finding_case_members m")) {
      return { rows: opts.members ?? [], rowCount: (opts.members ?? []).length };
    }
    if (t.includes("FROM finding_case_events WHERE case_id=$1")) {
      return { rows: opts.events ?? [], rowCount: (opts.events ?? []).length };
    }
    if (t.includes("FROM finding_case_suggestions WHERE state='pending'")) {
      return { rows: opts.suggestions ?? [], rowCount: (opts.suggestions ?? []).length };
    }
    if (t.includes("FROM finding_case_suggestion_members sm")) {
      return { rows: opts.suggestionMembers ?? [], rowCount: (opts.suggestionMembers ?? []).length };
    }
    if (t.includes("UNION SELECT s.right_id")) {
      return empty;
    }
    if (t.includes("EXISTS(SELECT 1 FROM task_relations")) {
      return { rows: [{ ok: String(params[0]) === String(params[1]) }], rowCount: 1 };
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
    dataDir: "/tmp/artex-x-m8r-data",
    skillDir: "/tmp/artex-x-m8r-skills",
    baseDir: "/tmp/artex-x-m8r-base",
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

describe("finding-case detail", () => {
  it("returns the case with severity counts and its events", async () => {
    await withApp(
      { caseRow: CASE, counts: { n: 2, critical: 0, high: 2, medium: 0, low: 0 }, events: [{ id: "9", action: "merge", actor: "human", reason: "r", finding_ids: ["10", "11"], created_at: new Date(0) }] },
      async (auth, inj) => {
        const res = await inj({ method: "GET", url: "/api/exploration/finding-cases/3", headers: auth });
        expect(res.statusCode).toBe(200);
        const body = res.json();
        expect(body.case.id).toBe("3");
        expect(body.case.task_id).toBe("1");
        expect(body.case.count).toBe(2);
        expect(body.case.high).toBe(2);
        expect(body.events).toHaveLength(1);
        expect(body.events[0].id).toBe("9");
      },
    );
  });

  it("404s for a missing case", async () => {
    await withApp({ caseRow: CASE }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/finding-cases/999", headers: auth });
      expect(res.statusCode).toBe(404);
      expect(res.json().error).toBe("漏洞组不存在");
    });
  });
});

describe("finding-case members", () => {
  it("returns a paged member list as FindingDTOs", async () => {
    await withApp({ caseRow: CASE, members: [memberRow()] }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/finding-cases/3/members", headers: auth });
      expect(res.statusCode).toBe(200);
      const body = res.json();
      expect(body.total).toBe(1);
      expect(body.page).toBe(1);
      expect(body.page_size).toBe(20);
      expect(body.items).toHaveLength(1);
      expect(body.items[0].id).toBe("10");
      expect(body.items[0].status).toBe("confirmed");
    });
  });
});

describe("finding-case suggestions", () => {
  const sug = {
    id: "5",
    task_id: "1",
    left_id: "10",
    right_id: "11",
    title: "建议合并",
    reason: "相似",
    state: "pending",
  };
  const sugMembers = [{ finding_id: "10" }, { finding_id: "11" }];

  it("lists pending suggestions with member ids", async () => {
    await withApp({ suggestions: [sug], suggestionMembers: sugMembers }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/finding-case-suggestions?task_id=1", headers: auth });
      expect(res.statusCode).toBe(200);
      const body = res.json();
      expect(body).toHaveLength(1);
      expect(body[0].id).toBe("5");
      expect(body[0].finding_ids).toEqual(["10", "11"]);
    });
  });

  it("returns an empty list when nothing is pending", async () => {
    await withApp({ suggestions: [] }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/finding-case-suggestions", headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual([]);
    });
  });
});
