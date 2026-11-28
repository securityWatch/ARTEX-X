import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";

// M8t: finding-case merge (POST finding-cases) and suggestion-resolve (POST
// finding-case-suggestions/:id) over a stub DB. Contracts mirror the
// mergeFindingCase / resolveFindingCaseSuggestion DB paths and caseHTTPError.

interface StubOpts {
  findings?: Record<string, { task_id: string | null; case_id: string }>;
  groupMembers?: Record<string, string[]>;
  blocked?: boolean;
  newCaseId?: string;
  taskRow?: boolean;
  suggestion?: { task_id: string; title: string; reason: string; state: string } | null;
  suggestionMembers?: string[];
  memberCaseByFid?: Record<string, string | null>;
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
    if (t.startsWith("SELECT pg_advisory_xact_lock")) return empty;
    if (t.startsWith("SELECT id FROM tasks WHERE id=$1 FOR UPDATE")) {
      return opts.taskRow === false ? empty : { rows: [{ id: String(params[0]) }], rowCount: 1 };
    }
    if (t.startsWith("SELECT f.task_id, COALESCE(m.case_id,0) AS case_id")) {
      const row = (opts.findings ?? {})[String(params[0])];
      return row ? { rows: [row], rowCount: 1 } : empty;
    }
    if (t.startsWith("SELECT finding_id FROM finding_case_members WHERE case_id=$1")) {
      const ids = (opts.groupMembers ?? {})[String(params[0])] ?? [];
      return { rows: ids.map((id) => ({ finding_id: id })), rowCount: ids.length };
    }
    if (t.startsWith("SELECT EXISTS(SELECT 1 FROM finding_case_blocks")) {
      return { rows: [{ blocked: opts.blocked ?? false }], rowCount: 1 };
    }
    if (t.startsWith("INSERT INTO finding_cases(")) {
      return { rows: [{ id: opts.newCaseId ?? "77" }], rowCount: 1 };
    }
    if (t.startsWith("INSERT INTO finding_case_members")) return { rows: [], rowCount: 1 };
    if (t.startsWith("UPDATE finding_cases SET active=false")) return { rows: [], rowCount: 1 };
    if (t.startsWith("UPDATE finding_cases SET version=version+1")) return { rows: [], rowCount: 1 };
    if (t.startsWith("INSERT INTO finding_case_events")) return { rows: [], rowCount: 1 };
    if (t.startsWith("INSERT INTO finding_case_blocks")) return { rows: [], rowCount: 1 };
    if (t.startsWith("UPDATE finding_case_suggestions")) return { rows: [], rowCount: 1 };
    if (t.startsWith("SELECT task_id,title,reason,state FROM finding_case_suggestions WHERE id=$1")) {
      const s = opts.suggestion;
      return s ? { rows: [s], rowCount: 1 } : empty;
    }
    if (t.startsWith("SELECT state FROM finding_case_suggestions WHERE id=$1 FOR UPDATE")) {
      const s = opts.suggestion;
      return s ? { rows: [{ state: s.state }], rowCount: 1 } : empty;
    }
    if (t.startsWith("SELECT sm.finding_id FROM finding_case_suggestion_members sm")) {
      const ids = opts.suggestionMembers ?? [];
      return { rows: ids.map((id) => ({ finding_id: id })), rowCount: ids.length };
    }
    if (t.includes("UNION SELECT s.right_id")) return empty;
    if (t.startsWith("SELECT m.case_id FROM finding_case_members m JOIN finding_cases c")) {
      const cid = (opts.memberCaseByFid ?? {})[String(params[0])];
      return cid == null ? empty : { rows: [{ case_id: cid }], rowCount: 1 };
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
    dataDir: "/tmp/artex-x-m8t-data",
    skillDir: "/tmp/artex-x-m8t-skills",
    baseDir: "/tmp/artex-x-m8t-base",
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

describe("finding-case merge", () => {
  it("creates a case from two same-task findings", async () => {
    await withApp(
      { findings: { "10": { task_id: "1", case_id: "0" }, "11": { task_id: "1", case_id: "0" } }, newCaseId: "77" },
      async (auth, inj) => {
        const res = await inj({
          method: "POST",
          url: "/api/exploration/finding-cases",
          headers: auth,
          payload: { task_id: 1, finding_ids: [10, 11], title: "同源", reason: "同一注入点" },
        });
        expect(res.statusCode).toBe(200);
        expect(res.json()).toEqual({ case_id: "77" });
      },
    );
  });

  it("absorbs an existing case the findings already belong to", async () => {
    await withApp(
      {
        findings: { "10": { task_id: "1", case_id: "5" }, "11": { task_id: "1", case_id: "0" } },
        groupMembers: { "5": ["10", "12"] },
      },
      async (auth, inj) => {
        const res = await inj({
          method: "POST",
          url: "/api/exploration/finding-cases",
          headers: auth,
          payload: { task_id: 1, finding_ids: [10, 11], title: "同源", reason: "同一注入点" },
        });
        expect(res.statusCode).toBe(200);
        expect(res.json()).toEqual({ case_id: "5" });
      },
    );
  });

  it("rejects fewer than two findings", async () => {
    await withApp({}, async (auth, inj) => {
      const res = await inj({
        method: "POST",
        url: "/api/exploration/finding-cases",
        headers: auth,
        payload: { task_id: 1, finding_ids: [10], title: "t", reason: "r" },
      });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toBe("至少需要两条漏洞记录");
    });
  });

  it("rejects a missing title", async () => {
    await withApp({}, async (auth, inj) => {
      const res = await inj({
        method: "POST",
        url: "/api/exploration/finding-cases",
        headers: auth,
        payload: { task_id: 1, finding_ids: [10, 11], title: " ", reason: "r" },
      });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toBe("必须提供漏洞名称及基于证据的归并理由");
    });
  });

  it("rejects findings from another task", async () => {
    await withApp({ findings: { "10": { task_id: "1", case_id: "0" }, "11": { task_id: "2", case_id: "0" } } }, async (auth, inj) => {
      const res = await inj({
        method: "POST",
        url: "/api/exploration/finding-cases",
        headers: auth,
        payload: { task_id: 1, finding_ids: [10, 11], title: "t", reason: "r" },
      });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toBe("只能归并同一任务的漏洞");
    });
  });

  it("rejects a human-vetoed pair", async () => {
    await withApp(
      { findings: { "10": { task_id: "1", case_id: "0" }, "11": { task_id: "1", case_id: "0" } }, blocked: true },
      async (auth, inj) => {
        const res = await inj({
          method: "POST",
          url: "/api/exploration/finding-cases",
          headers: auth,
          payload: { task_id: 1, finding_ids: [10, 11], title: "t", reason: "r" },
        });
        expect(res.statusCode).toBe(400);
        expect(res.json().error).toBe("人工已否决或撤销这些记录的归并");
      },
    );
  });

  it("rejects when the task no longer exists", async () => {
    await withApp(
      { findings: { "10": { task_id: "1", case_id: "0" }, "11": { task_id: "1", case_id: "0" } }, taskRow: false },
      async (auth, inj) => {
        const res = await inj({
          method: "POST",
          url: "/api/exploration/finding-cases",
          headers: auth,
          payload: { task_id: 1, finding_ids: [10, 11], title: "t", reason: "r" },
        });
        expect(res.statusCode).toBe(400);
        expect(res.json().error).toBe("归并需要仍存在的同一任务");
      },
    );
  });
});

describe("finding-case suggestion resolve", () => {
  const SUG = { task_id: "1", title: "疑似", reason: "相似", state: "pending" };

  it("accepts a pending suggestion and merges its members", async () => {
    await withApp(
      {
        suggestion: SUG,
        suggestionMembers: ["10", "11"],
        findings: { "10": { task_id: "1", case_id: "0" }, "11": { task_id: "1", case_id: "0" } },
        newCaseId: "88",
      },
      async (auth, inj) => {
        const res = await inj({
          method: "POST",
          url: "/api/exploration/finding-case-suggestions/5",
          headers: auth,
          payload: { accept: true },
        });
        expect(res.statusCode).toBe(200);
        expect(res.json()).toEqual({ case_id: "88" });
      },
    );
  });

  it("rejects a pending suggestion", async () => {
    await withApp(
      { suggestion: SUG, suggestionMembers: ["10", "11"], memberCaseByFid: { "10": null, "11": null } },
      async (auth, inj) => {
        const res = await inj({
          method: "POST",
          url: "/api/exploration/finding-case-suggestions/5",
          headers: auth,
          payload: { accept: false },
        });
        expect(res.statusCode).toBe(200);
        expect(res.json()).toEqual({ case_id: "0" });
      },
    );
  });

  it("rejects an exclusion id not in the group", async () => {
    await withApp({ suggestion: SUG, suggestionMembers: ["10", "11"] }, async (auth, inj) => {
      const res = await inj({
        method: "POST",
        url: "/api/exploration/finding-case-suggestions/5",
        headers: auth,
        payload: { accept: true, exclude_ids: ["99"] },
      });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toBe("排除记录 #99 不属于该分组");
    });
  });

  it("409s on a non-pending suggestion", async () => {
    await withApp({ suggestion: { ...SUG, state: "accepted" } }, async (auth, inj) => {
      const res = await inj({
        method: "POST",
        url: "/api/exploration/finding-case-suggestions/5",
        headers: auth,
        payload: { accept: true },
      });
      expect(res.statusCode).toBe(409);
      expect(res.json().error).toBe("漏洞组已变更，请重新读取证据后再操作");
    });
  });

  it("400s on a missing suggestion", async () => {
    await withApp({ suggestion: null }, async (auth, inj) => {
      const res = await inj({
        method: "POST",
        url: "/api/exploration/finding-case-suggestions/999",
        headers: auth,
        payload: { accept: true },
      });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toBe("疑似重复分组不存在");
    });
  });
});
