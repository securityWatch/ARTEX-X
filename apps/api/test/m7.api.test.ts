import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";

// M7 offline tests: LLM config / profiles / retry-policy / pool / records /
// tokens contract shapes against a stub pg pool (no real DB, no network). Auth
// is exercised through /api/auth/init; live /test and /models probes bail out at
// the missing-API-key branch without making a request.

function makeStubPool() {
  const settings = new Map<string, string>();
  const handle = async (text: string, params: unknown[]) => {
    const t = text.replace(/\s+/g, " ").trim();
    if (t.startsWith("SELECT value FROM settings WHERE key = $1")) {
      const v = settings.get(String(params[0]));
      return { rows: v === undefined ? [] : [{ value: v }], rowCount: v === undefined ? 0 : 1 };
    }
    if (t.startsWith("INSERT INTO settings(key, value)")) {
      const key = String(params[0]);
      const val = String(params[1]);
      if (t.includes("RETURNING key")) {
        if (settings.has(key)) return { rows: [], rowCount: 0 };
        settings.set(key, val);
        return { rows: [{ key }], rowCount: 1 };
      }
      settings.set(key, val);
      return { rows: [], rowCount: 1 };
    }
    // Single default profile lookup / activation / delete guard → not found.
    if (t.includes("FROM llm_profiles WHERE is_default")) return { rows: [], rowCount: 0 };
    if (t.includes("SELECT is_default FROM llm_profiles")) return { rows: [], rowCount: 0 };
    if (t.includes("SELECT format FROM llm_profiles")) return { rows: [], rowCount: 0 };
    if (t.includes("INSERT INTO llm_profiles") && t.includes("RETURNING id")) {
      return { rows: [{ id: "5" }], rowCount: 1 };
    }
    if (t.includes("FROM llm_profiles")) return { rows: [], rowCount: 0 };
    if (t.includes("COUNT(*) AS c FROM llm_records")) return { rows: [{ c: "0" }], rowCount: 1 };
    if (t.startsWith("DELETE FROM llm_records")) return { rows: [], rowCount: 0 };
    if (t.includes("FROM llm_records")) return { rows: [], rowCount: 0 };
    if (t.includes("FROM llm_usage")) return { rows: [], rowCount: 0 };
    return { rows: [], rowCount: 0 };
  };
  const pool = {
    query: (text: string, params: unknown[] = []) => handle(text, params),
    connect: () => ({ query: (text: string, params: unknown[] = []) => handle(text, params), release: () => {} }),
  };
  return { pool: pool as unknown as Db };
}

function makeConfig(): AppConfig {
  return {
    httpAddr: ":0",
    httpPort: 0,
    dataDir: "/tmp/artex-x-m7-data",
    skillDir: "/tmp/artex-x-m7-skills",
    baseDir: "/tmp/artex-x-m7-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

describe("M7 LLM routes", () => {
  async function withApp(fn: (token: string, inj: FastifyInstance["inject"]) => Promise<void>) {
    const { pool } = makeStubPool();
    const app = await buildApp(makeConfig(), { pool, jwtKey });
    await app.ready();
    const init = await app.inject({ method: "POST", url: "/api/auth/init", payload: { password: "password123" } });
    const token = init.json().token as string;
    try {
      await fn(token, app.inject.bind(app));
    } finally {
      await app.close();
    }
  }

  it("reports an unconfigured LLM and empty profile/pool collections", async () => {
    await withApp(async (token, inj) => {
      const auth = { authorization: `Bearer ${token}` };

      const cfg = await inj({ method: "GET", url: "/api/llm", headers: auth });
      expect(cfg.statusCode).toBe(200);
      expect(cfg.json()).toMatchObject({ configured: false, provider: "", model: "", key_set: false });

      const profiles = await inj({ method: "GET", url: "/api/llm/profiles", headers: auth });
      expect(profiles.statusCode).toBe(200);
      expect(profiles.json()).toEqual({ profiles: [] });

      const pool = await inj({ method: "GET", url: "/api/llm/pool", headers: auth });
      expect(pool.statusCode).toBe(200);
      expect(pool.json()).toMatchObject({ enabled: false, bind_fallback: false, chain: [] });
    });
  });

  it("round-trips the retry policy with clamping", async () => {
    await withApp(async (token, inj) => {
      const auth = { authorization: `Bearer ${token}` };

      const empty = await inj({ method: "GET", url: "/api/llm/retry-policy", headers: auth });
      expect(empty.statusCode).toBe(200);
      expect(empty.json()).toMatchObject({ connect: { attempts: 0, interval_ms: 0 }, intent: { attempts: 0 } });

      const saved = await inj({
        method: "POST",
        url: "/api/llm/retry-policy",
        headers: auth,
        payload: { connect: { attempts: 5, interval_ms: 0 }, breaker: { attempts: -9, interval_ms: 7200000 } },
      });
      expect(saved.statusCode).toBe(200);
      const body = saved.json();
      expect(body.connect.attempts).toBe(5);
      expect(body.breaker.attempts).toBe(-1); // clamped from -9
      expect(body.breaker.interval_ms).toBe(3600000); // clamped to 1h
    });
  });

  it("validates profile creation, activation and deletion", async () => {
    await withApp(async (token, inj) => {
      const auth = { authorization: `Bearer ${token}` };

      const badFormat = await inj({ method: "POST", url: "/api/llm/profiles", headers: auth, payload: { format: "bogus", name: "p", model: "m" } });
      expect(badFormat.statusCode).toBe(400);

      const noName = await inj({ method: "POST", url: "/api/llm/profiles", headers: auth, payload: { format: "openai", name: "", model: "m" } });
      expect(noName.statusCode).toBe(400);

      const ok = await inj({ method: "POST", url: "/api/llm/profiles", headers: auth, payload: { format: "openai", name: "p", model: "m" } });
      expect(ok.statusCode).toBe(200);
      expect(ok.json()).toEqual({ id: 5 });

      const activateBad = await inj({ method: "POST", url: "/api/llm/profiles/active", headers: auth, payload: { id: 0 } });
      expect(activateBad.statusCode).toBe(400);

      const activateMissing = await inj({ method: "POST", url: "/api/llm/profiles/active", headers: auth, payload: { id: 999 } });
      expect(activateMissing.statusCode).toBe(404);

      const delBad = await inj({ method: "DELETE", url: "/api/llm/profiles/abc", headers: auth });
      expect(delBad.statusCode).toBe(400);

      const delMissing = await inj({ method: "DELETE", url: "/api/llm/profiles/999", headers: auth });
      expect(delMissing.statusCode).toBe(404);
    });
  });

  it("exposes empty record/usage collections and validates their filters", async () => {
    await withApp(async (token, inj) => {
      const auth = { authorization: `Bearer ${token}` };

      const records = await inj({ method: "GET", url: "/api/llm/records", headers: auth });
      expect(records.statusCode).toBe(200);
      expect(records.json()).toEqual({ records: [], total: 0 });

      const tasks = await inj({ method: "GET", url: "/api/llm/records/tasks", headers: auth });
      expect(tasks.statusCode).toBe(200);
      expect(tasks.json()).toEqual({ tasks: [] });

      const byModelNoTask = await inj({ method: "GET", url: "/api/llm/records/by-model", headers: auth });
      expect(byModelNoTask.statusCode).toBe(400);

      const byModel = await inj({ method: "GET", url: "/api/llm/records/by-model?task=1", headers: auth });
      expect(byModel.statusCode).toBe(200);
      expect(byModel.json()).toEqual({ models: [] });

      const getBad = await inj({ method: "GET", url: "/api/llm/records/abc", headers: auth });
      expect(getBad.statusCode).toBe(400);
      const getMissing = await inj({ method: "GET", url: "/api/llm/records/999", headers: auth });
      expect(getMissing.statusCode).toBe(404);

      const delNoTask = await inj({ method: "DELETE", url: "/api/llm/records", headers: auth });
      expect(delNoTask.statusCode).toBe(400);

      const usage = await inj({ method: "GET", url: "/api/tokens/usage", headers: auth });
      expect(usage.statusCode).toBe(200);
      expect(usage.json()).toEqual({ by_profile: [], daily: [] });
    });
  });

  it("short-circuits live probes without an API key and validates set-LLM input", async () => {
    await withApp(async (token, inj) => {
      const auth = { authorization: `Bearer ${token}` };

      const test = await inj({ method: "POST", url: "/api/llm/test", headers: auth, payload: { provider: "openai", model: "deepseek-flash" } });
      expect(test.statusCode).toBe(200);
      expect(test.json()).toMatchObject({ ok: false, error: "未提供 API Key" });

      const models = await inj({ method: "POST", url: "/api/llm/models", headers: auth, payload: { provider: "openai" } });
      expect(models.statusCode).toBe(200);
      expect(models.json()).toMatchObject({ ok: false, error: "未提供 API Key" });

      const badProvider = await inj({ method: "POST", url: "/api/llm", headers: auth, payload: { provider: "bogus", model: "x" } });
      expect(badProvider.statusCode).toBe(400);

      const noKey = await inj({ method: "POST", url: "/api/llm", headers: auth, payload: { provider: "openai", model: "x" } });
      expect(noKey.statusCode).toBe(400);
      expect(String(noKey.json().error)).toContain("api_key");
    });
  });
});
