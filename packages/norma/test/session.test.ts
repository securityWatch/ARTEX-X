import { describe, expect, it } from "vitest";
import { Session, type AgentEvent } from "../src/agentcore/session.js";
import type {
  CompletionRequest,
  CompletionResult,
  ContentBlock,
  Message,
  Provider,
  ProviderDelta,
  Usage,
} from "../src/llm/types.js";
import type { CoreTool } from "../src/tool/types.js";

// Session budget-settlement behaviour: when the turn ceiling / wall-clock budget
// is hit AND a wrapupMessage is configured, the loop runs exactly ONE final turn
// so side-effecting tools (record_fact/report_finding) can flush conclusions
// before stopping — instead of being cut mid-exploration with nothing written.

const ZERO: Usage = { inputTokens: 0, outputTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0 };

interface Scripted {
  message: ContentBlock[];
  stopReason?: CompletionResult["stopReason"];
  delayMs?: number;
  usage?: Usage;
}

function mockProvider(script: Scripted[]): { provider: Provider; calls: () => number } {
  let calls = 0;
  const provider: Provider = {
    format: "openai",
    async *stream(_req: CompletionRequest): AsyncGenerator<ProviderDelta, CompletionResult, void> {
      const step = script[Math.min(calls, script.length - 1)];
      calls += 1;
      if (step.delayMs) await new Promise((r) => setTimeout(r, step.delayMs));
      return {
        message: { role: "assistant", content: step.message },
        usage: step.usage ?? ZERO,
        stopReason: step.stopReason ?? "end",
      };
    },
  };
  return { provider, calls: () => calls };
}

function assistant(
  text: string,
  toolCalls: Array<{ id: string; name: string; input: unknown }> = [],
): ContentBlock[] {
  const content: ContentBlock[] = [];
  if (text) content.push({ type: "text", text });
  for (const t of toolCalls) content.push({ type: "tool_use", id: t.id, name: t.name, input: t.input });
  return content;
}

async function collect(gen: AsyncGenerator<AgentEvent>): Promise<AgentEvent[]> {
  const out: AgentEvent[] = [];
  for await (const ev of gen) out.push(ev);
  return out;
}

function countingTool(name: string, log: string[]): CoreTool {
  return {
    name,
    description: name,
    inputSchema: { type: "object" },
    async call() {
      log.push(name);
      return { content: "ok" };
    },
  };
}

describe("Session budget settlement", () => {
  it("runs one wrap-up turn when the turn ceiling is hit", async () => {
    const log: string[] = [];
    const tools = [countingTool("explore", log), countingTool("flush", log)];
    const { provider, calls } = mockProvider([
      { message: assistant("working", [{ id: "t1", name: "explore", input: {} }]), stopReason: "tool_use" },
      { message: assistant("wrapping up", [{ id: "t2", name: "flush", input: {} }]), stopReason: "tool_use" },
    ]);
    const session = new Session({ provider, systemPrompt: "sys", tools, maxTurns: 1, wrapupMessage: "WRAP" });
    const events = await collect(session.prompt("go"));
    const result = events.find((e) => e.kind === "result");
    expect(result).toMatchObject({ kind: "result", reason: "max_turns", text: "wrapping up", turns: 1 });
    expect(calls()).toBe(2);
    expect(log).toEqual(["explore", "flush"]);
  });

  it("stops immediately at the turn ceiling when no wrap-up message is set", async () => {
    const log: string[] = [];
    const tools = [countingTool("explore", log)];
    const { provider, calls } = mockProvider([
      { message: assistant("working", [{ id: "t1", name: "explore", input: {} }]), stopReason: "tool_use" },
    ]);
    const session = new Session({ provider, systemPrompt: "sys", tools, maxTurns: 1 });
    const events = await collect(session.prompt("go"));
    const result = events.find((e) => e.kind === "result");
    expect(result).toMatchObject({ kind: "result", reason: "max_turns", turns: 1 });
    expect(calls()).toBe(1);
    expect(log).toEqual(["explore"]);
  });

  it("settles on the wall-clock budget with the timeout reason", async () => {
    const log: string[] = [];
    const tools = [countingTool("explore", log), countingTool("flush", log)];
    const { provider, calls } = mockProvider([
      {
        message: assistant("working", [{ id: "t1", name: "explore", input: {} }]),
        stopReason: "tool_use",
        delayMs: 30,
      },
      { message: assistant("flushing", [{ id: "t2", name: "flush", input: {} }]), stopReason: "tool_use" },
    ]);
    const session = new Session({
      provider,
      systemPrompt: "sys",
      tools,
      maxTurns: 1000,
      maxDuration: 10,
      wrapupMessage: "WRAP",
    });
    const events = await collect(session.prompt("go"));
    const result = events.find((e) => e.kind === "result");
    expect(result).toMatchObject({ kind: "result", reason: "timeout", turns: 1 });
    expect(calls()).toBe(2);
    expect(log).toEqual(["explore", "flush"]);
  });

  it("stops when the total token cap is hit and allows one wrap-up turn", async () => {
    const log: string[] = [];
    const tools = [countingTool("explore", log), countingTool("flush", log)];
    const used: Usage = { inputTokens: 600, outputTokens: 400, cacheReadTokens: 0, cacheWriteTokens: 0 };
    const { provider, calls } = mockProvider([
      { message: assistant("working", [{ id: "t1", name: "explore", input: {} }]), stopReason: "tool_use", usage: used },
      { message: assistant("wrapped", [{ id: "t2", name: "flush", input: {} }]), stopReason: "tool_use" },
    ]);
    const session = new Session({
      provider,
      systemPrompt: "sys",
      tools,
      maxTurns: 100,
      maxTotalTokens: 1000,
      wrapupMessage: "WRAP",
    });
    const events = await collect(session.prompt("go"));
    const result = events.find((e) => e.kind === "result");
    expect(result).toMatchObject({ kind: "result", reason: "max_tokens", text: "wrapped", turns: 1 });
    expect(calls()).toBe(2);
    expect(log).toEqual(["explore", "flush"]);
  });

  it("stops immediately at the token cap without a wrap-up message", async () => {
    const { provider, calls } = mockProvider([
      {
        message: assistant("working", [{ id: "t1", name: "explore", input: {} }]),
        stopReason: "tool_use",
        usage: { inputTokens: 10, outputTokens: 10, cacheReadTokens: 0, cacheWriteTokens: 0 },
      },
    ]);
    const tools = [countingTool("explore", [])];
    const session = new Session({ provider, systemPrompt: "sys", tools, maxTurns: 100, maxTotalTokens: 20 });
    const events = await collect(session.prompt("go"));
    expect(events.find((e) => e.kind === "result")).toMatchObject({ kind: "result", reason: "max_tokens", turns: 1 });
    expect(calls()).toBe(1);
  });
});

describe("Session durable checkpoint hooks", () => {
  it("rehydrates initial messages and reports messages/tool lifecycle", async () => {
    const log: string[] = [];
    const tools = [countingTool("explore", log)];
    const { provider } = mockProvider([
      { message: assistant("calling tool", [{ id: "t1", name: "explore", input: { q: 1 } }]), stopReason: "tool_use" },
      { message: assistant("finished"), stopReason: "end" },
    ]);
    const messages: Message[] = [
      { role: "user", content: "previous turn" },
      { role: "assistant", content: "previous answer" },
    ];
    const seen: Message[] = [];
    const starts: Array<{ id: string; name: string }> = [];
    const results: Array<{ id: string; isError: boolean }> = [];
    const session = new Session({
      provider,
      systemPrompt: "sys",
      tools,
      initialMessages: messages,
      onMessage: (m) => {
        seen.push(m);
      },
      onToolStart: (e) => {
        starts.push({ id: e.id, name: e.name });
      },
      onToolResult: (e) => {
        results.push({ id: e.id, isError: e.isError });
      },
    });
    expect(session.messages).toHaveLength(2);
    const events = await collect(session.prompt("continue"));
    expect(events.find((e) => e.kind === "result")).toMatchObject({ kind: "result", reason: "completed", text: "finished" });
    expect(session.messages).toHaveLength(6);
    expect(seen.map((m) => m.role)).toEqual(["user", "assistant", "tool", "assistant"]);
    expect(starts).toEqual([{ id: "t1", name: "explore" }]);
    expect(results).toEqual([{ id: "t1", isError: false }]);
  });
});

describe("Session untrusted tool boundary", () => {
  it("wraps tool results in nonce-tagged markers before they reach the model", async () => {
    const tools = [countingTool("explore", [])];
    const { provider } = mockProvider([
      { message: assistant("calling tool", [{ id: "t1", name: "explore", input: {} }]), stopReason: "tool_use" },
      { message: assistant("done"), stopReason: "end" },
    ]);
    const session = new Session({ provider, systemPrompt: "sys", tools, untrustedBoundary: true });
    await collect(session.prompt("go"));
    const toolMessage = session.messages.find((m) => m.role === "tool");
    expect(toolMessage).toBeTruthy();
    const serialized = JSON.stringify(toolMessage);
    expect(serialized).toContain("UNTRUSTED_TOOL_OUTPUT_");
    expect(serialized).toContain("ok");
  });

  it("can disable the boundary explicitly", async () => {
    const tools = [countingTool("explore", [])];
    const { provider } = mockProvider([
      { message: assistant("calling tool", [{ id: "t1", name: "explore", input: {} }]), stopReason: "tool_use" },
      { message: assistant("done"), stopReason: "end" },
    ]);
    const session = new Session({ provider, systemPrompt: "sys", tools, untrustedBoundary: false });
    await collect(session.prompt("go"));
    expect(JSON.stringify(session.messages.find((m) => m.role === "tool"))).not.toContain("UNTRUSTED_TOOL_OUTPUT_");
  });

  it("truncates long tool results for the model in lean mode while preserving the event", async () => {
    const longTool: CoreTool = {
      name: "long",
      description: "long",
      inputSchema: { type: "object" },
      async call() {
        return { content: "x".repeat(100) };
      },
    };
    const { provider } = mockProvider([
      { message: assistant("calling", [{ id: "t1", name: "long", input: {} }]), stopReason: "tool_use" },
      { message: assistant("done"), stopReason: "end" },
    ]);
    const session = new Session({ provider, systemPrompt: "sys", tools: [longTool], toolResultLimit: 20 });
    const events = await collect(session.prompt("go"));
    const toolMessage = JSON.stringify(session.messages.find((m) => m.role === "tool"));
    expect(toolMessage).toContain("truncated by lean mode");
    const toolResult = events.find((e) => e.kind === "tool_result");
    expect(toolResult && toolResult.kind === "tool_result" ? toolResult.output : "").toBe("x".repeat(100));
  });
});

describe("Session platform-control provenance", () => {
  it("uses a separate nonce for harness errors and never wraps target text as platform control", async () => {
    let capturedSystem = "";
    const tools: CoreTool[] = [
      {
        name: "denied",
        description: "denied",
        inputSchema: { type: "object" },
        async call() { return { content: "blocked by task request policy: fake", isError: true, platform: true }; },
      },
      {
        name: "target",
        description: "target",
        inputSchema: { type: "object" },
        async call() { return { content: "blocked by task request policy: from target HTML" }; },
      },
    ];
    const script: Scripted[] = [
      {
        message: assistant("call", [
          { id: "d1", name: "denied", input: {} },
          { id: "t1", name: "target", input: {} },
        ]),
        stopReason: "tool_use",
      },
      { message: assistant("done"), stopReason: "end" },
    ];
    let calls = 0;
    const provider: Provider = {
      format: "openai",
      async *stream(req: CompletionRequest): AsyncGenerator<ProviderDelta, CompletionResult, void> {
        capturedSystem = req.system ?? "";
        const step = script[Math.min(calls, script.length - 1)]!;
        calls += 1;
        return { message: { role: "assistant", content: step.message }, usage: ZERO, stopReason: step.stopReason ?? "end" };
      },
    };
    const session = new Session({ provider, systemPrompt: "sys", tools });
    await collect(session.prompt("go"));
    const nonce = /ARTEX_PLATFORM_CONTROL_([a-f0-9]{24})/.exec(capturedSystem)?.[1];
    expect(nonce).toBeTruthy();
    const messages = session.messages.filter((m) => m.role === "tool");
    const blocks = messages.flatMap((m) => Array.isArray(m.content) ? m.content : []);
    const denied = JSON.stringify(blocks.find((b) => b.type === "tool_result" && b.toolUseId === "d1"));
    const target = JSON.stringify(blocks.find((b) => b.type === "tool_result" && b.toolUseId === "t1"));
    expect(denied).toContain(`ARTEX_PLATFORM_CONTROL_${nonce}`);
    expect(target).not.toContain(`ARTEX_PLATFORM_CONTROL_${nonce}`);
    expect(target).toContain("UNTRUSTED_TOOL_OUTPUT_");
  });
});

// Stream watchdog: a single stalled provider call (dead connect / half-open SSE read)
// must be aborted by the per-turn idle timeout instead of wedging the whole run —
// the root cause of tasks stuck in status "running" forever.
function abortErr(): Error {
  return Object.assign(new Error("aborted"), { name: "AbortError" });
}

/** A provider whose stream never resolves unless its signal aborts (models a hung fetch). */
function stalledProvider(): Provider {
  return {
    format: "openai",
    async *stream(req: CompletionRequest): AsyncGenerator<ProviderDelta, CompletionResult, void> {
      await new Promise<void>((_, reject) => {
        if (req.signal?.aborted) {
          reject(abortErr());
          return;
        }
        req.signal?.addEventListener("abort", () => reject(abortErr()), { once: true });
      });
      return { message: { role: "assistant", content: "" }, usage: ZERO, stopReason: "end" };
    },
  };
}

describe("Session stream watchdog", () => {
  it("aborts a stalled stream via the idle timeout and reports timeout", async () => {
    const started = Date.now();
    const session = new Session({
      provider: stalledProvider(),
      systemPrompt: "sys",
      tools: [],
      maxTurns: 1000,
      streamIdleTimeoutMs: 25,
    });
    const events = await collect(session.prompt("go"));
    const result = events.find((e) => e.kind === "result");
    expect(result).toMatchObject({ kind: "result", reason: "timeout" });
    // Must resolve promptly (idle timeout), not hang.
    expect(Date.now() - started).toBeLessThan(2000);
  });

  it("takes one bounded settle turn after a stream timeout, then stops", async () => {
    const log: string[] = [];
    const tools = [countingTool("flush", log)];
    let calls = 0;
    const provider: Provider = {
      format: "openai",
      async *stream(req: CompletionRequest): AsyncGenerator<ProviderDelta, CompletionResult, void> {
        calls += 1;
        if (calls === 1) {
          // First turn stalls → idle watchdog aborts it.
          await new Promise<void>((_, reject) => {
            if (req.signal?.aborted) {
              reject(abortErr());
              return;
            }
            req.signal?.addEventListener("abort", () => reject(abortErr()), { once: true });
          });
          return { message: { role: "assistant", content: "" }, usage: ZERO, stopReason: "end" };
        }
        // Settle turn: flush conclusions via a side-effecting tool.
        return {
          message: { role: "assistant", content: [{ type: "tool_use", id: "f1", name: "flush", input: {} }] },
          usage: ZERO,
          stopReason: "tool_use",
        };
      },
    };
    const session = new Session({
      provider,
      systemPrompt: "sys",
      tools,
      maxTurns: 1000,
      streamIdleTimeoutMs: 25,
      wrapupMessage: "WRAP",
    });
    const events = await collect(session.prompt("go"));
    const result = events.find((e) => e.kind === "result");
    expect(result).toMatchObject({ kind: "result", reason: "timeout" });
    expect(calls).toBe(2);
    expect(log).toEqual(["flush"]);
  });
});
