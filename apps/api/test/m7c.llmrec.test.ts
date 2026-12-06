import { describe, expect, it } from "vitest";
import type { Pool } from "pg";
import type { CompletionResult, Provider, ProviderDelta } from "@artex-x/norma";
import { parseSession, serializeRequest, wrapProvider } from "../src/subsystems/llmrec/recorder.js";

// Offline tests for the llmrec RecordingProvider decorator (mirrors llmrec/llmrec.go):
// session-id parsing, request serialization, and the two persistence sinks — the
// always-on llm_usage metering row plus the gated llm_records trace row.

function norm(text: string): string {
  return text.replace(/\s+/g, " ").trim();
}

interface Captured {
  text: string;
  params: unknown[];
}

/** Stub pg pool: serves the llm_record settings lookup and captures INSERTs. */
function makePool(opts: { recordBodies?: boolean } = {}): { pool: Pool; inserts: Captured[] } {
  const inserts: Captured[] = [];
  const pool = {
    async query(text: string, params: unknown[] = []) {
      const t = norm(text);
      if (t.includes("FROM settings")) {
        return opts.recordBodies
          ? { rows: [{ value: "true" }], rowCount: 1 }
          : { rows: [], rowCount: 0 };
      }
      if (t.startsWith("INSERT INTO llm_usage") || t.startsWith("INSERT INTO llm_records")) {
        inserts.push({ text: t, params });
        return { rows: [], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    },
  } as unknown as Pool;
  return { pool, inserts };
}

function fakeProvider(chunks: ProviderDelta[], result: CompletionResult): Provider {
  return {
    format: "openai",
    async *stream() {
      for (const c of chunks) yield c;
      return result;
    },
  };
}

async function drain(gen: AsyncGenerator<ProviderDelta, CompletionResult, void>) {
  const deltas: ProviderDelta[] = [];
  for (;;) {
    const s = await gen.next();
    if (s.done) return { deltas, completion: s.value };
    deltas.push(s.value);
  }
}

const RESULT: CompletionResult = {
  message: { role: "assistant", content: [{ type: "text", text: "hello world" }] },
  usage: { inputTokens: 120, outputTokens: 30, cacheReadTokens: 5, cacheWriteTokens: 0 },
  stopReason: "end",
};

describe("llmrec parseSession", () => {
  it("parses exp<N>-<role> and drops any -suffix", () => {
    expect(parseSession("exp7-worker-i3")).toEqual({ expId: 7, worker: "worker" });
    expect(parseSession("exp12-planner")).toEqual({ expId: 12, worker: "planner" });
    expect(parseSession("exp5")).toEqual({ expId: 5, worker: "" });
    expect(parseSession("chat-turn")).toEqual({ expId: 0, worker: "" });
    expect(parseSession("")).toEqual({ expId: 0, worker: "" });
  });
});

describe("llmrec serializeRequest", () => {
  it("keeps system/messages/max_tokens and collapses tools to names", () => {
    const json = serializeRequest({
      system: "sys",
      messages: [{ role: "user", content: "hi" }],
      tools: [
        { name: "bash", description: "", inputSchema: {} },
        { name: "read", description: "", inputSchema: {} },
      ],
      maxTokens: 256,
      temperature: 0.2,
    });
    const m = JSON.parse(json);
    expect(m.system).toBe("sys");
    expect(m.messages).toEqual([{ role: "user", content: "hi" }]);
    expect(m.max_tokens).toBe(256);
    expect(m.tools).toEqual(["bash", "read"]);
    expect(m.tools_count).toBe(2);
    expect(m.temperature).toBe(0.2);
  });

  it("omits tools/temperature when absent", () => {
    const m = JSON.parse(serializeRequest({ messages: [], tools: [] }));
    expect(m.tools).toBeUndefined();
    expect(m.temperature).toBeUndefined();
    expect(m.max_tokens).toBeNull();
  });
});

describe("llmrec RecordingProvider", () => {
  it("meters every completion into llm_usage, deriving lane from sessionId", async () => {
    const { pool, inserts } = makePool();
    const rec = wrapProvider(fakeProvider([{ kind: "text", text: "hello" }, { kind: "text", text: " world" }], RESULT), {
      pool,
      taskId: "5",
      explorationId: 99, // overridden by the exp<N> in the session id
      model: "deepseek-flash",
      profileName: "p1",
    });

    const { deltas, completion } = await drain(rec.stream({ messages: [], tools: [], sessionId: "exp7-worker-i3" }));
    expect(deltas.map((d) => (d.kind === "text" ? d.text : ""))).toEqual(["hello", " world"]);
    expect(completion.usage.inputTokens).toBe(120);

    // Only the always-on usage row (body recording is off by default).
    expect(inserts).toHaveLength(1);
    const usage = inserts[0];
    expect(usage.text.startsWith("INSERT INTO llm_usage")).toBe(true);
    // params: [taskId, expId, worker, model, profile, latency, in, out, cr, cw, status]
    expect(usage.params[0]).toBe("5");
    expect(usage.params[1]).toBe(7); // exp<N> from the session id wins over meta fallback
    expect(usage.params[2]).toBe("worker"); // lane from session id
    expect(usage.params[3]).toBe("deepseek-flash");
    expect(usage.params[4]).toBe("p1");
    expect(usage.params[6]).toBe(120);
    expect(usage.params[7]).toBe(30);
    expect(usage.params[8]).toBe(5);
    expect(usage.params[10]).toBe("ok");
  });

  it("falls back to the meta exploration id when the session id carries none", async () => {
    const { pool, inserts } = makePool();
    const rec = wrapProvider(fakeProvider([], RESULT), {
      pool,
      taskId: "",
      explorationId: 42,
      model: "m",
      profileName: "env",
    });
    await drain(rec.stream({ messages: [], tools: [], sessionId: "chat" }));
    expect(inserts[0].params[1]).toBe(42);
    expect(inserts[0].params[2]).toBe(""); // no lane
  });

  it("also writes the trace row when settings.llm_record is on", async () => {
    const { pool, inserts } = makePool({ recordBodies: true });
    const rec = wrapProvider(fakeProvider([{ kind: "text", text: "hi" }], RESULT), {
      pool,
      taskId: "5",
      explorationId: 7,
      model: "deepseek-flash",
      profileName: "p1",
    });
    await drain(rec.stream({ messages: [], tools: [], sessionId: "exp7-worker-i3" }));
    const kinds = inserts.map((i) => (i.text.startsWith("INSERT INTO llm_records") ? "record" : "usage"));
    expect(kinds).toContain("usage");
    expect(kinds).toContain("record");
    const record = inserts.find((i) => i.text.startsWith("INSERT INTO llm_records"))!;
    // params: [model, profile, session, task, worker, latency, in, out, cr, cw, status, error, req, resp, rawReq, rawResp]
    expect(record.params[2]).toBe("exp7-worker-i3");
    expect(record.params[3]).toBe("5");
    expect(record.params[4]).toBe("worker");
    expect(String(record.params[13])).toContain('"text":"hi"'); // response body carries the streamed text
  });

  it("records status=error and rethrows on a stream failure", async () => {
    const { pool, inserts } = makePool();
    const failing: Provider = {
      format: "openai",
      // eslint-disable-next-line require-yield
      async *stream() {
        throw new Error("boom");
      },
    };
    const rec = wrapProvider(failing, { pool, taskId: "5", explorationId: 7, model: "m", profileName: "p1" });
    await expect(drain(rec.stream({ messages: [], tools: [], sessionId: "exp7-worker-i3" }))).rejects.toThrow("boom");
    expect(inserts).toHaveLength(1);
    expect(inserts[0].params[10]).toBe("error");
  });
});
