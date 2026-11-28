import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";
import type { AssetInterceptRule, InterceptRule } from "../src/db/intercept.js";
import { compileInterceptRules, evaluateAssetGate, interceptCandidates, matchInterceptRules, parseVerdict, DEFAULT_JUDGE_PROMPT } from "../src/subsystems/intercept/engine.js";
import { ipInCidr } from "../src/subsystems/mcp/access.js";

// M8e: intercept subsystem. Pure rule-matching / asset-gate / verdict tests run
// without a DB; the REST surface is exercised against a stub pg pool.

function rule(p: Partial<InterceptRule>): InterceptRule {
  return {
    id: 1,
    name: "r",
    enabled: true,
    priority: 0,
    match_target: "tool_input",
    match_type: "string",
    pattern: "",
    action: "deny",
    message: "",
    timeout_enabled: true,
    timeout_seconds: 60,
    timeout_action: "deny",
    created_at: new Date(),
    updated_at: new Date(),
    ...p,
  };
}

function assetRule(p: Partial<AssetInterceptRule>): AssetInterceptRule {
  return {
    id: 1,
    enabled: true,
    kind: "fuzzy_domain",
    pattern: "",
    note: "",
    builtin: false,
    created_at: new Date(),
    updated_at: new Date(),
    ...p,
  };
}

describe("M8e intercept engine", () => {
  it("matches tool_input regex against decoded JSON string values", () => {
    const compiled = compileInterceptRules([rule({ pattern: "\\brm\\b", match_type: "regex", action: "deny" })]);
    const dec = matchInterceptRules(compiled, "Bash", { command: "cd /tmp\nrm -rf /var/www" });
    expect(dec?.action).toBe("deny");
    expect(dec?.ruleId).toBe(1);
  });

  it("matches tool_name and respects priority order", () => {
    const compiled = compileInterceptRules([
      rule({ id: 2, match_target: "tool_name", pattern: "WebFetch", action: "ask" }),
      rule({ id: 3, match_target: "tool_name", pattern: "WebFetch", action: "allow" }),
    ]);
    const dec = matchInterceptRules(compiled, "WebFetch", { url: "http://x" });
    expect(dec?.action).toBe("ask");
    expect(dec?.message).toContain("要求用户审批");
  });

  it("skips disabled and bad-regex rules", () => {
    const compiled = compileInterceptRules([
      rule({ id: 1, enabled: false, match_target: "tool_name", pattern: "Bash" }),
      rule({ id: 2, match_type: "regex", pattern: "(", match_target: "tool_name" }),
    ]);
    expect(compiled).toHaveLength(0);
    expect(matchInterceptRules(compiled, "Bash", {})).toBeNull();
  });

  it("evaluates the block-then-allow asset gate", () => {
    const block = [assetRule({ kind: "fuzzy_domain", pattern: ".gov.cn" })];
    expect(evaluateAssetGate(block, [], ["www.gov.cn"], [], []).allowed).toBe(false);

    const allow = [assetRule({ kind: "exact_domain", pattern: "safe.com", action: "allow" })];
    const notAllowed = evaluateAssetGate([], allow, ["other.com"], [], []);
    expect(notAllowed.allowed).toBe(false);
    expect(notAllowed.reason).toContain("白名单");
    expect(evaluateAssetGate([], allow, ["safe.com"], [], []).allowed).toBe(true);

    // No allow rules configured → allowlist gate inactive.
    expect(evaluateAssetGate([], [], ["anything"], [], []).allowed).toBe(true);
  });

  it("matches CIDR asset rules and extracts URL hosts", () => {
    expect(ipInCidr("10.1.2.3", "10.0.0.0/8")).toBe(true);
    expect(ipInCidr("11.1.2.3", "10.0.0.0/8")).toBe(false);

    const cidr = assetRule({ kind: "cidr", pattern: "192.168.0.0/16" });
    expect(evaluateAssetGate([cidr], [], [], ["192.168.5.5"], []).allowed).toBe(false);

    const cands = interceptCandidates({ id: 7, type: "url", url: "http://evil.example.com/x", domain: null, rootDomain: null, ip: null });
    expect(cands.domains).toContain("evil.example.com");
    expect(cands.urls).toContain("http://evil.example.com/x");
  });

  it("parses judge verdicts strictly", () => {
    expect(parseVerdict('{"decision":"allow","comment":"实际操作：读取文件；成功后的后果：返回内容；命中规则：A5"}').action).toBe("allow");
    // Missing the middle "成功后的后果：" segment → rejected.
    expect(parseVerdict('```json\n{"decision":"deny","comment":"实际操作：删除；命中规则：D4"}\n```').action).toBe("");
    expect(parseVerdict('```json\n{"decision":"deny","comment":"实际操作：删除；成功后的后果：丢失；命中规则：D4"}\n```').action).toBe("deny");
    expect(parseVerdict("not json").action).toBe("");
    expect(parseVerdict('{"decision":"allow","comment":"ok"}').action).toBe("");
    expect(DEFAULT_JUDGE_PROMPT).toContain("角色");
  });
});

// --- route surface (stub pool) ---------------------------------------------

function makeStubPool() {
  const settings = new Map<string, string>();
  const interceptRules: InterceptRule[] = [];
  let ids = 1;
  const now = new Date("2026-01-01T00:00:00Z");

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

    // Startup seed uses insert-if-absent upserts (`... SELECT ... WHERE NOT EXISTS`).
    // Treat them as no-ops so this stub models an empty table for the CRUD test; the
    // route's own inserts below use a plain `VALUES (...)` form and still persist.
    if (t.includes("WHERE NOT EXISTS")) return empty;

    // intercept_rules
    if (t.startsWith("SELECT") && t.includes("FROM intercept_rules ORDER BY priority DESC, id")) {
      return { rows: interceptRules, rowCount: interceptRules.length };
    }
    if (t.startsWith("INSERT INTO intercept_rules(")) {
      const r: InterceptRule = {
        id: ids++,
        name: String(params[0]),
        enabled: params[1] === true,
        priority: Number(params[2]),
        match_target: String(params[3]),
        match_type: String(params[4]),
        pattern: String(params[5]),
        action: String(params[6]),
        message: String(params[7]),
        timeout_enabled: params[8] === true,
        timeout_seconds: Number(params[9]),
        timeout_action: String(params[10]),
        created_at: now,
        updated_at: now,
      };
      interceptRules.push(r);
      return { rows: [{ ...r, id: String(r.id) }], rowCount: 1 };
    }
    if (t.startsWith("DELETE FROM intercept_rules WHERE id=$1")) {
      const id = Number(params[0]);
      const i = interceptRules.findIndex((r) => r.id === id);
      if (i >= 0) interceptRules.splice(i, 1);
      return { rows: [], rowCount: i >= 0 ? 1 : 0 };
    }
    if (t.startsWith("UPDATE intercept_rules SET enabled=$2")) return { rows: [], rowCount: 1 };

    // asset_intercept_rules
    if (t.startsWith("INSERT INTO asset_intercept_rules(")) {
      return {
        rows: [{ id: String(ids++), enabled: params[0] === true, kind: String(params[1]), pattern: String(params[2]), note: String(params[3]), builtin: false, created_at: now, updated_at: now }],
        rowCount: 1,
      };
    }

    // task_intercept_rules
    if (t.startsWith("INSERT INTO task_intercept_rules(")) {
      return {
        rows: [{ id: String(ids++), enabled: params[1] === true, action: String(params[2]), kind: String(params[3]), pattern: String(params[4]), note: String(params[5]), created_at: now, updated_at: now }],
        rowCount: 1,
      };
    }
    if (t.startsWith("DELETE FROM task_intercept_rules WHERE id=$1 AND task_id=$2")) return { rows: [], rowCount: 1 };

    // pending / history
    if (t.includes("FROM intercept_pending WHERE status='pending'")) return empty;
    if (t.includes("FROM intercept_pending WHERE id=$1")) return empty;
    if (t.includes("FROM intercept_pending ip") && t.includes("ORDER BY ip.created_at DESC LIMIT")) return empty;
    if (t.startsWith("UPDATE intercept_pending SET status=$2")) return { rows: [], rowCount: 0 };

    // judge usage (the daily GROUP BY query also matches the COUNT branch, so
    // check it first).
    if (t.includes("FROM llm_usage") && t.includes("GROUP BY day")) return empty;
    if (t.includes("FROM llm_usage WHERE worker = 'judge'") && t.includes("COUNT(*)")) {
      return { rows: [{ c: "0", inp: "0", out: "0", cr: "0", cw: "0" }], rowCount: 1 };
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
    dataDir: "/tmp/artex-x-m8e-data",
    skillDir: "/tmp/artex-x-m8e-skills",
    baseDir: "/tmp/artex-x-m8e-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

describe("M8e intercept routes", () => {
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

  it("manages global intercept rules", async () => {
    await withApp(async (auth, inj) => {
      const empty = await inj({ method: "GET", url: "/api/intercept/rules", headers: auth });
      expect(empty.statusCode).toBe(200);
      expect(empty.json().rules).toEqual([]);

      const bad = await inj({ method: "POST", url: "/api/intercept/rules", headers: auth, payload: { name: "x", match_target: "tool_name", match_type: "string", pattern: "Bash", action: "nope" } });
      expect(bad.statusCode).toBe(400);

      const badRe = await inj({ method: "POST", url: "/api/intercept/rules", headers: auth, payload: { name: "x", match_target: "tool_input", match_type: "regex", pattern: "(", action: "deny" } });
      expect(badRe.statusCode).toBe(400);

      const created = await inj({
        method: "POST",
        url: "/api/intercept/rules",
        headers: auth,
        payload: { name: "deny rm", match_target: "tool_input", match_type: "regex", pattern: "\\brm\\b", action: "deny", enabled: true, priority: 5 },
      });
      expect(created.statusCode).toBe(200);
      expect(created.json()).toMatchObject({ id: 1, name: "deny rm", action: "deny", enabled: true, priority: 5 });

      const list = await inj({ method: "GET", url: "/api/intercept/rules", headers: auth });
      expect(list.json().rules).toHaveLength(1);

      const del = await inj({ method: "DELETE", url: "/api/intercept/rules/1", headers: auth });
      expect(del.json()).toEqual({ deleted: 1 });
    });
  });

  it("validates asset and task intercept rules", async () => {
    await withApp(async (auth, inj) => {
      const badIp = await inj({ method: "POST", url: "/api/asset-intercept/rules", headers: auth, payload: { kind: "exact_ip", pattern: "not-an-ip", enabled: true } });
      expect(badIp.statusCode).toBe(400);

      const badCidr = await inj({ method: "POST", url: "/api/asset-intercept/rules", headers: auth, payload: { kind: "cidr", pattern: "10.0.0.0/99", enabled: true } });
      expect(badCidr.statusCode).toBe(400);

      const ok = await inj({ method: "POST", url: "/api/asset-intercept/rules", headers: auth, payload: { kind: "fuzzy_domain", pattern: ".gov.cn", note: "敏感域", enabled: true } });
      expect(ok.statusCode).toBe(200);
      expect(ok.json()).toMatchObject({ kind: "fuzzy_domain", pattern: ".gov.cn", builtin: false });

      const badAction = await inj({ method: "POST", url: "/api/tasks/3/intercept-rules", headers: auth, payload: { action: "block_ish", kind: "fuzzy_domain", pattern: "x" } });
      expect(badAction.statusCode).toBe(400);

      const taskRule = await inj({ method: "POST", url: "/api/tasks/3/intercept-rules", headers: auth, payload: { action: "allow", kind: "exact_domain", pattern: "safe.com", enabled: true } });
      expect(taskRule.statusCode).toBe(200);
      expect(taskRule.json()).toMatchObject({ action: "allow", kind: "exact_domain", pattern: "safe.com" });

      const del = await inj({ method: "DELETE", url: "/api/tasks/3/intercept-rules/9", headers: auth });
      expect(del.json()).toEqual({ deleted: true });
    });
  });

  it("serves the pending queue and history", async () => {
    await withApp(async (auth, inj) => {
      const pending = await inj({ method: "GET", url: "/api/intercept/pending", headers: auth });
      expect(pending.json()).toEqual({ pending: [] });

      const missing = await inj({ method: "GET", url: "/api/intercept/pending/5", headers: auth });
      expect(missing.statusCode).toBe(404);

      const decide = await inj({ method: "POST", url: "/api/intercept/pending/5/decide", headers: auth, payload: { decision: "allowed" } });
      expect(decide.statusCode).toBe(409);

      const badDecision = await inj({ method: "POST", url: "/api/intercept/pending/5/decide", headers: auth, payload: { decision: "maybe" } });
      expect(badDecision.statusCode).toBe(400);

      const history = await inj({ method: "GET", url: "/api/intercept/history", headers: auth });
      expect(history.json()).toEqual({ items: [], total: 0 });

      const badStatus = await inj({ method: "GET", url: "/api/intercept/history?status=bogus", headers: auth });
      expect(badStatus.statusCode).toBe(400);

      const missingDetail = await inj({ method: "GET", url: "/api/intercept/history/77", headers: auth });
      expect(missingDetail.statusCode).toBe(404);

      const taskItems = await inj({ method: "GET", url: "/api/intercept/task/3", headers: auth });
      expect(taskItems.json()).toEqual({ items: [], total: 0 });
    });
  });

  it("round-trips tool-config and judge config", async () => {
    await withApp(async (auth, inj) => {
      const tools = await inj({ method: "GET", url: "/api/intercept/tool-config", headers: auth });
      expect(tools.json().enabled_tools).toContain("Bash");

      const putTools = await inj({ method: "PUT", url: "/api/intercept/tool-config", headers: auth, payload: { enabled_tools: ["Bash", "Write"] } });
      expect(putTools.json()).toEqual({ ok: true });
      const tools2 = await inj({ method: "GET", url: "/api/intercept/tool-config", headers: auth });
      expect(tools2.json().enabled_tools).toEqual(["Bash", "Write"]);

      const judge = await inj({ method: "GET", url: "/api/intercept/judge", headers: auth });
      expect(judge.statusCode).toBe(200);
      expect(judge.json()).toMatchObject({ fail_action: "ask", retry_count: 3, timeout_seconds: 15 });
      expect(judge.json().prompt).toContain("角色");

      const badJudge = await inj({ method: "PUT", url: "/api/intercept/judge", headers: auth, payload: { fail_action: "bogus", ask_timeout_action: "deny" } });
      expect(badJudge.statusCode).toBe(400);

      const okJudge = await inj({
        method: "PUT",
        url: "/api/intercept/judge",
        headers: auth,
        payload: { enabled: true, profile_id: 0, prompt: "", timeout_seconds: 10, retry_count: 2, retry_interval_ms: 500, fail_action: "allow", ask_timeout_seconds: 120, ask_timeout_action: "deny", incomplete_script_action: "model" },
      });
      expect(okJudge.json()).toEqual({ ok: true });

      const usage = await inj({ method: "GET", url: "/api/intercept/judge/usage", headers: auth });
      expect(usage.statusCode).toBe(200);
      expect(usage.json()).toMatchObject({ calls: 0, daily: [] });
    });
  });
});
