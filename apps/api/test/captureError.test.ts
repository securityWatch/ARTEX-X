import { describe, expect, it } from "vitest";
import type { Session, Usage } from "@artex-x/norma";
import { captureRun } from "../src/agent/capture.js";
import type { NewActivity } from "../src/db/exploration.js";

// Regression for the "intent blocked but no diagnostic" gap: when the provider
// stream throws, the session yields a model_error result carrying the underlying
// provider error; captureRun must persist it on the terminal result activity so the
// trace explains WHY the model failed (previously the caught error was swallowed).

const usage: Usage = { inputTokens: 10, outputTokens: 5, cacheReadTokens: 0, cacheWriteTokens: 0 };

function fakeSession(events: unknown[]): Session {
  return {
    async *prompt() {
      for (const e of events) yield e;
    },
  } as unknown as Session;
}

describe("captureRun model_error observability", () => {
  it("records the provider error on the result activity metadata and outcome", async () => {
    const events = [
      { kind: "usage", usage },
      { kind: "result", reason: "model_error", text: "partial", usage, turns: 7, error: "HTTP 429: rate limited" },
    ];
    const emitted: NewActivity[] = [];
    const outcome = await captureRun(
      fakeSession(events),
      "do work",
      (a) => {
        emitted.push(a);
      },
      { nodeId: 5, worker: "w" },
    );
    expect(outcome.reason).toBe("model_error");
    expect(outcome.error).toBe("HTTP 429: rate limited");
    const result = emitted.find((a) => a.kind === "result");
    expect(result?.metadata).toEqual({ reason: "model_error", turns: 7, error: "HTTP 429: rate limited" });
  });

  it("omits error when the run completed normally", async () => {
    const events = [{ kind: "result", reason: "completed", text: "done", usage, turns: 3 }];
    const emitted: NewActivity[] = [];
    const outcome = await captureRun(
      fakeSession(events),
      "do work",
      (a) => {
        emitted.push(a);
      },
      { nodeId: 6, worker: "w" },
    );
    expect(outcome.error).toBeUndefined();
    const result = emitted.find((a) => a.kind === "result");
    expect(result?.metadata).toEqual({ reason: "completed", turns: 3 });
  });
});
