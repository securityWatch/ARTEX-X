import { describe, expect, it } from "vitest";
import type { Pool } from "pg";
import type { Session } from "@artex-x/norma";
import type { AppConfig } from "../src/config.js";
import type { Task } from "../src/db/tasks.js";
import type { NewActivity } from "../src/db/exploration.js";
import { captureRun, type Emit } from "../src/agent/capture.js";
import {
  constraintBlock,
  goalsSystem,
  plannerSystem,
  renderGraphOverview,
  renderIntentTask,
  renderTriggers,
  workerSystem,
} from "../src/agent/prompts.js";
import { resolveLlmCandidates } from "../src/engine/taskLlm.js";

// M4 offline smoke tests: prompt assembly, the session→activity capture pipeline,
// and LLM candidate precedence. No real DB or network — a stub pg pool and a fake
// norma Session stream cover the runtime plumbing most likely to regress.

function norm(text: string): string {
  return text.replace(/\s+/g, " ").trim();
}

// ---------------------------------------------------------------------------
// Prompt assembly
// ---------------------------------------------------------------------------

describe("M4 prompts", () => {
  it("goals prompt carries scope tail only when requested and opsec only when enabled", () => {
    const withTail = goalsSystem(false, true);
    expect(withTail).toContain("目标分解器");
    expect(withTail).toContain("登记测试资产范围");
    expect(withTail).not.toContain("OPSEC 准则");

    const withOpsec = goalsSystem(true, false);
    expect(withOpsec).toContain("OPSEC 准则");
    expect(withOpsec).not.toContain("登记测试资产范围");
  });

  it("planner and worker prompts interpolate their working dirs and goal", () => {
    const planner = plannerSystem("打穿 203.0.113.83", "/data/tasks/1/planner", false);
    expect(planner).toContain("打穿 203.0.113.83");
    expect(planner).toContain("/data/tasks/1/planner");

    const worker = workerSystem("/data/tasks/1/i7", true);
    expect(worker).toContain("OPSEC 准则");
    expect(worker).toContain("/data/tasks/1/i7");
  });

  it("renders the intent task, graph overview, and trigger events", () => {
    expect(renderIntentTask({ id: 7, payload: { summary: "探测登录接口" } })).toContain("意图 id: 7");
    expect(renderGraphOverview({ goals: 1 })).toContain('"goals":1');

    expect(renderTriggers([])).toBe("");
    const goalTrig = renderTriggers([{ kind: "goal", goals: ["拿到 shell"] }]);
    expect(goalTrig).toContain("新增了一个目标");
    expect(goalTrig).toContain("拿到 shell");
    const doneTrig = renderTriggers([{ kind: "done", intentId: 3 }]);
    expect(doneTrig).toContain("意图 #3 的 worker 结束");

    // Enriched done trigger: worker conclusion + yielded fact ids feed the next
    // planner wake-up so it can chain deeper instead of re-planning blind.
    const richDone = renderTriggers([
      { kind: "done", intentId: 5, summary: "枚举登录接口", detail: "找到 /login 与弱口令 admin/admin", factIds: [11, 12] },
    ]);
    expect(richDone).toContain("意图 #5");
    expect(richDone).toContain("枚举登录接口");
    expect(richDone).toContain("找到 /login 与弱口令 admin/admin");
    expect(richDone).toContain("#11");
    expect(richDone).toContain("#12");
  });

  it("assembles the constraint block from allow/deny rows", async () => {
    const pool = {
      async query(text: string) {
        const t = norm(text);
        if (t.includes("FROM task_constraints")) {
          return {
            rows: [
              { id: "1", exploration_id: "9", kind: "allow", text: "仅被动侦察", origin: "goals", created_at: new Date() },
              { id: "2", exploration_id: "9", kind: "deny", text: "禁止爆破", origin: "goals", created_at: new Date() },
            ],
            rowCount: 2,
          };
        }
        return { rows: [], rowCount: 0 };
      },
    } as unknown as Pool;

    const block = await constraintBlock(pool, 9);
    expect(block).toContain("允许的操作");
    expect(block).toContain("仅被动侦察");
    expect(block).toContain("禁止爆破");

    const empty = {
      async query() {
        return { rows: [], rowCount: 0 };
      },
    } as unknown as Pool;
    expect(await constraintBlock(empty, 9)).toBe("");
  });
});

// ---------------------------------------------------------------------------
// capture: session events → activity records
// ---------------------------------------------------------------------------

describe("M4 capture", () => {
  it("coalesces text/thinking and records tool calls, usage, and the final result", async () => {
    const events: unknown[] = [
      { kind: "thinking", text: "先看登录页" },
      { kind: "text", text: "开始探测 " },
      { kind: "tool_use", id: "t1", name: "record_fact", input: { summary: "ok" } },
      { kind: "tool_result", id: "t1", name: "record_fact", output: "recorded", isError: false },
      { kind: "usage", usage: { inputTokens: 10, outputTokens: 5, cacheReadTokens: 0, cacheWriteTokens: 0 } },
      { kind: "text", text: "完成" },
      { kind: "result", reason: "completed", text: "final answer", usage: { inputTokens: 10, outputTokens: 5, cacheReadTokens: 0, cacheWriteTokens: 0 }, turns: 2 },
    ];
    const session = {
      async *prompt() {
        for (const e of events) yield e;
      },
    } as unknown as Session;

    const acts: NewActivity[] = [];
    const emit: Emit = (a) => {
      acts.push(a);
    };

    const outcome = await captureRun(session, "go", emit, { nodeId: 7, worker: "w1" });

    expect(acts.map((a) => a.kind)).toEqual([
      "thinking",
      "text",
      "tool_use",
      "tool_result",
      "usage",
      "text",
      "result",
    ]);
    // node/worker lineage is threaded onto every record.
    expect(acts.every((a) => a.nodeId === 7 && a.worker === "w1")).toBe(true);
    // tool_use carries the tool name + serialized input metadata.
    const toolUse = acts.find((a) => a.kind === "tool_use");
    expect(toolUse?.tool).toBe("record_fact");
    expect(toolUse?.toolUseId).toBe("t1");

    expect(outcome.reason).toBe("completed");
    expect(outcome.text).toBe("final answer");
    expect(outcome.turns).toBe(2);
    expect(outcome.usage.inputTokens).toBe(10);
    expect(outcome.usage.outputTokens).toBe(5);
  });
});

// ---------------------------------------------------------------------------
// taskLlm: candidate precedence + dedupe
// ---------------------------------------------------------------------------

function makeConfig(): AppConfig {
  return {
    httpAddr: ":0",
    httpPort: 0,
    dataDir: "/tmp/artex-x-m4",
    skillDir: "/tmp/artex-x-m4-skills",
    baseDir: "/tmp/artex-x-m4-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "deepseek-flash", baseUrl: "https://llm.example.com/v1", apiKey: "sk-cfg", proxy: "" },
    httpUserAgent: "",
  };
}

function profileRow(id: number, isDefault: boolean): Record<string, unknown> {
  return {
    id: String(id),
    name: `p${id}`,
    format: "openai",
    base_url: "https://llm.example.com/v1",
    proxy: null,
    model: "deepseek-flash",
    api_key: "sk-" + id,
    api_key_hint: "sk-…",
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

function makeLlmPool(opts: { defaultId: number | null; pinnedId?: number | null }): Pool {
  return {
    async query(text: string, params: unknown[] = []) {
      const t = norm(text);
      if (t.includes("FROM task_llm_profiles")) return { rows: [], rowCount: 0 };
      if (t.includes("FROM llm_profiles WHERE id = $1")) {
        const id = Number(params[0]);
        if (opts.pinnedId && id === opts.pinnedId) return { rows: [profileRow(id, false)], rowCount: 1 };
        return { rows: [], rowCount: 0 };
      }
      if (t.includes("FROM llm_profiles WHERE is_default")) {
        if (opts.defaultId === null) return { rows: [], rowCount: 0 };
        return { rows: [profileRow(opts.defaultId, true)], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    },
  } as unknown as Pool;
}

describe("M4 taskLlm candidate resolution", () => {
  it("orders the default profile before the env/config fallback", async () => {
    const pool = makeLlmPool({ defaultId: 2 });
    const task = { id: 5, llmProfileId: null, activeLlmProfileId: null } as unknown as Task;

    const cands = await resolveLlmCandidates(pool, makeConfig(), task);
    expect(cands.length).toBe(2);
    expect(cands[0].profileId).toBe(2);
    expect(cands[0].name).toBe("p2");
    expect(cands[1].profileId).toBeNull();
    expect(cands[1].name).toBe("env");
  });

  it("de-duplicates a pinned profile that is also the default", async () => {
    const pool = makeLlmPool({ defaultId: 1, pinnedId: 1 });
    const task = { id: 5, llmProfileId: 1, activeLlmProfileId: null } as unknown as Task;

    const cands = await resolveLlmCandidates(pool, makeConfig(), task);
    expect(cands.filter((c) => c.profileId === 1).length).toBe(1);
    expect(cands[0].profileId).toBe(1);
    expect(cands[cands.length - 1].profileId).toBeNull();
  });
});
