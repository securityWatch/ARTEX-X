import type { Pool } from "pg";
import type { CompletionRequest, CompletionResult, Provider, ProviderDelta, Usage } from "@artex-x/norma";
import { emptyUsage } from "@artex-x/norma";
import { getBool } from "../../db/settings.js";
import { insertLlmRecord, insertLlmUsage } from "../../db/llmRecords.js";

// Recording decorator for llm.Provider (mirrors the reference llmrec package). It
// wraps every completion call and records two things:
//   - an always-on lightweight metering row in llm_usage (powers token stats; must
//     be complete even for interrupted/failed runs, so it is NOT gated), and
//   - optionally a heavy llm_records row with the full request/response bodies,
//     gated by the settings.llm_record toggle (default off).
//
// Concurrency: a single wrapped provider is shared by one task's planner + worker
// pool, so no per-call mutable state lives on the instance. Task/exploration/model/
// profile are baked at construction; the agent lane ("worker") is derived per call
// from the request's sessionId ("exp<N>-<role>[-suffix]"), which the norma Session
// threads through — race-free under concurrent workers, as in the reference.

export interface RecorderMeta {
  pool: Pool;
  /** Task registry id (llm_records.task_id / llm_usage.task_id); "" for non-task calls. */
  taskId: string;
  /** Exploration id fallback when the session id carries none. */
  explorationId: number;
  model: string;
  profileName: string;
}

const RECORD_SETTING = "llm_record";

/** Parses "exp<N>-<role>[-suffix]" → exploration id + agent lane. */
export function parseSession(s: string): { expId: number; worker: string } {
  if (!s.startsWith("exp")) return { expId: 0, worker: "" };
  const rest = s.slice(3);
  const dash = rest.indexOf("-");
  if (dash < 0) return { expId: Number(rest) || 0, worker: "" };
  const expId = Number(rest.slice(0, dash)) || 0;
  let worker = rest.slice(dash + 1);
  const j = worker.indexOf("-");
  if (j >= 0) worker = worker.slice(0, j);
  return { expId, worker };
}

/** Builds a compact JSON view of the completion request (tool names only). */
export function serializeRequest(req: CompletionRequest): string {
  const m: Record<string, unknown> = {
    system: req.system ?? "",
    messages: req.messages,
    max_tokens: req.maxTokens ?? null,
  };
  if (req.tools.length > 0) {
    m.tools = req.tools.map((t) => t.name);
    m.tools_count = req.tools.length;
  }
  if (req.temperature !== undefined) m.temperature = req.temperature;
  try {
    return JSON.stringify(m);
  } catch {
    return "{}";
  }
}

async function shouldRecordBodies(pool: Pool): Promise<boolean> {
  try {
    return await getBool(pool, RECORD_SETTING, false);
  } catch {
    return false;
  }
}

interface PersistCtx {
  expId: number;
  worker: string;
  latencyMs: number;
  usage: Usage;
  status: string;
  text: string;
  thinking: string;
  completion: CompletionResult | null;
  failure: unknown;
}

export class RecordingProvider implements Provider {
  readonly format: Provider["format"];

  constructor(
    private readonly inner: Provider,
    private readonly meta: RecorderMeta,
  ) {
    this.format = inner.format;
  }

  async *stream(req: CompletionRequest): AsyncGenerator<ProviderDelta, CompletionResult, void> {
    const started = Date.now();
    const { expId, worker } = parseSession(req.sessionId ?? "");
    const explorationId = expId > 0 ? expId : this.meta.explorationId;
    let text = "";
    let thinking = "";
    let completion: CompletionResult | null = null;
    let failure: unknown = null;
    try {
      const gen = this.inner.stream(req);
      for (;;) {
        const step = await gen.next();
        if (step.done) {
          completion = step.value;
          break;
        }
        const d = step.value;
        if (d.kind === "text") text += d.text;
        else if (d.kind === "thinking") thinking += d.text;
        yield d;
      }
    } catch (err) {
      failure = err;
    }
    const latencyMs = Date.now() - started;
    const usage: Usage = completion?.usage ?? emptyUsage();
    const status = failure ? "error" : "ok";
    await this.persist(req, { expId: explorationId, worker, latencyMs, usage, status, text, thinking, completion, failure });
    if (failure) throw failure;
    return completion as CompletionResult;
  }

  private async persist(req: CompletionRequest, ctx: PersistCtx): Promise<void> {
    const { pool } = this.meta;
    // Lightweight metering row — always written, except empty zero-token calls with
    // no model (they carry nothing worth metering).
    const empty = ctx.usage.inputTokens === 0 && ctx.usage.outputTokens === 0 &&
      ctx.usage.cacheReadTokens === 0 && ctx.usage.cacheWriteTokens === 0;
    if (!(this.meta.model === "" && empty)) {
      try {
        await insertLlmUsage(pool, {
          taskId: this.meta.taskId,
          explorationId: ctx.expId,
          worker: ctx.worker,
          model: this.meta.model,
          profileName: this.meta.profileName,
          latencyMs: ctx.latencyMs,
          inputTokens: ctx.usage.inputTokens,
          outputTokens: ctx.usage.outputTokens,
          cacheRead: ctx.usage.cacheReadTokens,
          cacheWrite: ctx.usage.cacheWriteTokens,
          status: ctx.status,
        });
      } catch {
        /* a lost metering row must never break the LLM call */
      }
    }
    // Heavy trace row — only when body recording is on.
    if (await shouldRecordBodies(pool)) {
      try {
        const errMsg = ctx.failure
          ? ctx.failure instanceof Error
            ? ctx.failure.message
            : String(ctx.failure)
          : "";
        const respBody = JSON.stringify({
          text: ctx.text,
          stop_reason: ctx.completion?.stopReason ?? "",
          usage: {
            input_tokens: ctx.usage.inputTokens,
            output_tokens: ctx.usage.outputTokens,
            cache_read_tokens: ctx.usage.cacheReadTokens,
            cache_write_tokens: ctx.usage.cacheWriteTokens,
          },
          ...(ctx.thinking ? { thinking: ctx.thinking } : {}),
        });
        await insertLlmRecord(pool, {
          sessionId: req.sessionId ?? "",
          taskId: this.meta.taskId,
          worker: ctx.worker,
          model: this.meta.model,
          profileName: this.meta.profileName,
          latencyMs: ctx.latencyMs,
          inputTokens: ctx.usage.inputTokens,
          outputTokens: ctx.usage.outputTokens,
          cacheRead: ctx.usage.cacheReadTokens,
          cacheWrite: ctx.usage.cacheWriteTokens,
          status: ctx.status,
          error: errMsg,
          requestBody: serializeRequest(req),
          responseBody: respBody,
          rawRequest: "",
          rawResponse: "",
        });
      } catch {
        /* recording is best-effort */
      }
    }
  }
}

/** Wraps a provider so every completion is metered (and optionally body-recorded). */
export function wrapProvider(inner: Provider, meta: RecorderMeta): Provider {
  return new RecordingProvider(inner, meta);
}
