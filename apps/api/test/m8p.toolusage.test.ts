import { describe, expect, it } from "vitest";
import type { Pool } from "pg";
import { recordToolUsage } from "../src/db/tools.js";

// Tool-usage ledger: the engine's emit handler calls recordToolUsage on every
// tool_use event so the Tools page card counts (调用N) reflect real invocations
// instead of staying at 0. These tests pin the INSERT shape against a stub pool.

function makeCapturePool() {
  const calls: { text: string; params: unknown[] }[] = [];
  const pool = {
    query: (text: string, params: unknown[] = []) => {
      calls.push({ text, params });
      return Promise.resolve({ rows: [{ id: 1 }], rowCount: 1 });
    },
  };
  return { pool: pool as unknown as Pool, calls };
}

describe("tool_usage ledger", () => {
  it("inserts one row per invocation carrying the full execution context", async () => {
    const { pool, calls } = makeCapturePool();
    await recordToolUsage(pool, {
      toolKey: "record_fact",
      agentKey: "exp5-worker-i12",
      taskId: 5,
      explorationId: 5,
      intentId: 12,
      sessionId: "exp5-worker-i12",
    });
    expect(calls).toHaveLength(1);
    expect(calls[0].text).toContain("INSERT INTO tool_usage");
    expect(calls[0].params).toEqual(["record_fact", "exp5-worker-i12", 5, 5, 12, "exp5-worker-i12"]);
  });

  it("defaults missing optional fields to null", async () => {
    const { pool, calls } = makeCapturePool();
    await recordToolUsage(pool, { toolKey: "bash" });
    expect(calls[0].params).toEqual(["bash", null, null, null, null, null]);
  });
});
