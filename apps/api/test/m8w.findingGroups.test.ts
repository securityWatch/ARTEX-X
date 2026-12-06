import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";

// M8w: global findings view's task-group page (GET /api/exploration/findings/groups).
// Contract mirrors server/findings_groups.go findingGroups + db ListFindingGroups:
// {items, total(group count), finding_total, page, page_size}, groups carry the
// snake_case FindingGroup fields.

function groupRow(over: Record<string, unknown> = {}) {
  return {
    task_id: "42",
    task_name: "内网渗透",
    task_description: "desc",
    task_status: "running",
    task_stop_reason: "",
    count: "7",
    critical: "1",
    high: "2",
    medium: "3",
    low: "1",
    last_found_at: new Date("2024-01-01T00:00:00Z"),
    ...over,
  };
}

interface StubOpts {
  groupTotal?: number;
  findingTotal?: number;
  groups?: Record<string, unknown>[];
  onQuery?: (text: string, params: unknown[]) => void;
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
    opts.onQuery?.(t, params);
    if (t.includes("COUNT(*) AS finding_count") && t.includes("grouped_findings")) {
      return {
        rows: [{ c: String(opts.groupTotal ?? 0), s: String(opts.findingTotal ?? 0) }],
        rowCount: 1,
      };
    }
    if (t.includes("COUNT(*) FILTER (WHERE f.severity='critical')")) {
      const rows = opts.groups ?? [];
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
    dataDir: "/tmp/artex-x-m8w-data",
    skillDir: "/tmp/artex-x-m8w-skills",
    baseDir: "/tmp/artex-x-m8w-base",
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

describe("finding groups", () => {
  it("maps a task group with snake_case fields and the pager totals", async () => {
    await withApp(
      { groupTotal: 1, findingTotal: 7, groups: [groupRow()] },
      async (auth, inj) => {
        const res = await inj({ method: "GET", url: "/api/exploration/findings/groups", headers: auth });
        expect(res.statusCode).toBe(200);
        const body = res.json();
        expect(body.total).toBe(1);
        expect(body.finding_total).toBe(7);
        expect(body.page).toBe(1);
        expect(body.page_size).toBe(10);
        expect(body.items).toHaveLength(1);
        expect(body.items[0]).toEqual({
          task_id: 42,
          task_name: "内网渗透",
          task_description: "desc",
          task_status: "running",
          task_stop_reason: "",
          count: 7,
          critical: 1,
          high: 2,
          medium: 3,
          low: 1,
          last_found_at: "2024-01-01T00:00:00.000Z",
        });
      },
    );
  });

  it("returns an empty page when no groups match", async () => {
    await withApp({ groupTotal: 0, findingTotal: 0 }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/findings/groups", headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ items: [], total: 0, finding_total: 0, page: 1, page_size: 10 });
    });
  });

  it("keeps an unassigned/deleted-task bucket with null task_id", async () => {
    await withApp(
      { groupTotal: 1, findingTotal: 3, groups: [groupRow({ task_id: null, task_name: "", count: "3" })] },
      async (auth, inj) => {
        const res = await inj({ method: "GET", url: "/api/exploration/findings/groups", headers: auth });
        expect(res.statusCode).toBe(200);
        expect(res.json().items[0].task_id).toBeNull();
        expect(res.json().items[0].count).toBe(3);
      },
    );
  });

  it("clamps an out-of-range page/limit and passes the filter through", async () => {
    let sawQuery = false;
    let captured: unknown[] = [];
    await withApp(
      {
        groupTotal: 1,
        findingTotal: 1,
        groups: [groupRow()],
        onQuery: (t, params) => {
          if (t.includes("COUNT(*) AS finding_count") && t.includes("grouped_findings")) {
            sawQuery = true;
            captured = params;
          }
        },
      },
      async (auth, inj) => {
        const res = await inj({
          method: "GET",
          url: "/api/exploration/findings/groups?page=0&limit=500&severity=high&q=ssrf",
          headers: auth,
        });
        expect(res.statusCode).toBe(200);
        expect(res.json().page).toBe(1);
        expect(res.json().page_size).toBe(100);
      },
    );
    expect(sawQuery).toBe(true);
    // severity filter + escaped ILIKE query both contributed params.
    expect(captured).toContain("high");
    expect(captured).toContain("%ssrf%");
  });
});
