import { describe, expect, it } from "vitest";
import type { Pool } from "pg";
import type { AppConfig } from "../src/config.js";
import type { Task } from "../src/db/tasks.js";
import { resolveTaskRoleLlm } from "../src/engine/taskLlm.js";

// Regression for the sessions-tab "模型不可用 / 没有可用的 LLM 配置" bug: the task
// detail page resolves each role's LLM via GET /tasks/:id/llm/resolution, which must
// mirror the engine's real precedence (agent binding → task chain → global profile
// → env config). A fresh instance runs purely off env vars (no DB profiles), so the
// resolver must report the environment config as available instead of failing.

function norm(text: string): string {
  return text.replace(/\s+/g, " ").trim();
}

function profileRow(id: number, isDefault: boolean, apiKey: string): Record<string, unknown> {
  return {
    id: String(id),
    name: `p${id}`,
    format: "openai",
    base_url: "https://llm.example.com/v1",
    proxy: null,
    model: "deepseek-flash",
    api_key: apiKey,
    api_key_hint: apiKey ? "sk-…" : "",
    rate_per_second: 0,
    rate_per_minute: 0,
    context_window_k: 128,
    reasoning_effort: "",
    thinking_type: "",
    is_default: isDefault,
    priority: 0,
    pool_exclude: false,
    streaming: true,
    max_tokens: 0,
    max_tokens_field: "",
    session_header_key: "",
    retry_connect_attempts: 3,
    retry_connect_interval_ms: 1000,
    retry_empty_attempts: 2,
    retry_empty_interval_ms: 1000,
    retry_stream_attempts: 2,
    retry_stream_interval_ms: 1000,
  };
}

function makePool(opts: { defaultProfile?: Record<string, unknown>; byId?: Record<number, Record<string, unknown>> }): Pool {
  return {
    async query(text: string, params: unknown[] = []) {
      const t = norm(text);
      const rows = (a: Record<string, unknown>[]) => ({ rows: a, rowCount: a.length });
      if (t.includes("FROM agents WHERE key")) return rows([]);
      if (t.includes("FROM task_llm_profiles")) return rows([]);
      if (t.includes("FROM llm_profiles WHERE is_default")) return rows(opts.defaultProfile ? [opts.defaultProfile] : []);
      if (t.includes("FROM llm_profiles WHERE id = $1")) {
        const id = Number(params[0]);
        const r = opts.byId?.[id];
        return rows(r ? [r] : []);
      }
      return rows([]);
    },
  } as unknown as Pool;
}

function makeConfig(model: string, apiKey: string): AppConfig {
  return {
    httpAddr: ":0",
    httpPort: 0,
    dataDir: "/tmp/artex-x-llmres",
    skillDir: "/tmp/artex-x-llmres-skills",
    baseDir: "/tmp/artex-x-llmres-base",
    pgDsn: "postgres://stub",
    llm: { provider: "openai", model, baseUrl: "https://llm.example.com/v1", apiKey, proxy: "" },
    httpUserAgent: "",
  };
}

const task = { id: 5, explorationId: 5, llmProfileId: null, activeLlmProfileId: null } as unknown as Task;

describe("resolveTaskRoleLlm", () => {
  it("falls back to the environment config when there are no DB profiles", async () => {
    const r = await resolveTaskRoleLlm(makePool({}), makeConfig("deepseek-flash", "sk-env"), task, "planner");
    expect(r.available).toBe(true);
    expect(r.source).toBe("environment");
    expect(r.model).toBe("deepseek-flash");
    expect(r.name).toBe("全局配置");
    expect(r.reason).toBeUndefined();
  });

  it("prefers a usable global default profile over the environment", async () => {
    const pool = makePool({ defaultProfile: profileRow(3, true, "sk-3") });
    const r = await resolveTaskRoleLlm(pool, makeConfig("deepseek-flash", "sk-env"), task, "worker");
    expect(r.available).toBe(true);
    expect(r.source).toBe("global_profile");
    expect(r.profile_id).toBe(3);
  });

  it("skips a keyless default profile and still reports the environment as available", async () => {
    const pool = makePool({ defaultProfile: profileRow(3, true, "") });
    const r = await resolveTaskRoleLlm(pool, makeConfig("deepseek-flash", "sk-env"), task, "mainagent");
    expect(r.available).toBe(true);
    expect(r.source).toBe("environment");
  });

  it("reports unavailable when neither profiles nor env config exist", async () => {
    const r = await resolveTaskRoleLlm(makePool({}), makeConfig("", ""), task, "planner");
    expect(r.available).toBe(false);
    expect(r.source).toBe("global");
    expect(r.reason).toBe("没有可用的 LLM 配置");
  });
});
