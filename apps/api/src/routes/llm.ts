import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import {
  activateProfile,
  deleteProfileGuarded,
  getDefaultLlmProfile,
  getLlmProfile,
  listLlmProfiles,
  saveLlmProfile,
  type LlmFormat,
  type LlmProfile,
  type RetryOverride,
  type SaveLlmProfileInput,
} from "../db/llm.js";
import { getLlmRetryPolicy, setLlmRetryPolicy, type RetryRule } from "../db/llmRetry.js";
import {
  dailyTokenStats,
  deleteLlmRecordsByTask,
  getLlmRecord,
  listLlmRecords,
  listLlmTasks,
  tokenByModel,
  usageByProfile,
  usageDaily,
  type LlmRecord,
} from "../db/llmRecords.js";
import { getBool } from "../db/settings.js";
import { queryInt, queryStr, writeErr, writeJSON } from "../http.js";

// LLM configuration surface (mirrors server/server.go getLLM/setLLM/testLLM,
// server/server_mgmt.go profile/retry/pool handlers, and server/commands.go
// record + usage handlers). Live network probes (/test, /models) make a real
// call using the configured endpoint; the pool/health view is DB-derived and
// reports all-healthy until the runtime breaker registry lands with the engine.

export interface LlmRoutesDeps {
  pool: Db;
}

const KNOWN_FORMATS: LlmFormat[] = ["openai", "anthropic", "openai-responses", "gemini", "jev"];

function pathInt(req: FastifyRequest): number | null {
  const p = req.params as { id?: string };
  const n = Number.parseInt(p.id ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function num(v: unknown): number {
  const n = typeof v === "number" ? v : Number(v);
  return Number.isFinite(n) ? n : 0;
}
function numOr(v: unknown, def: number): number {
  if (v === undefined || v === null || v === "") return def;
  const n = typeof v === "number" ? v : Number(v);
  return Number.isFinite(n) ? n : def;
}
function str(v: unknown): string {
  return typeof v === "string" ? v : "";
}

// --- DTOs -------------------------------------------------------------------

function ruleWire(r: { attempts: number; interval_ms: number }): RetryRule {
  return { attempts: r.attempts, interval_ms: r.interval_ms };
}

function llmProfileDTO(p: LlmProfile): Record<string, unknown> {
  const dto: Record<string, unknown> = {
    id: String(p.id),
    name: p.name,
    format: p.format,
    model: p.model,
    rate_per_second: p.ratePerSecond,
    rate_per_minute: p.ratePerMinute,
    context_window_k: p.contextWindowK,
    thinking_type: p.thinkingType,
    reasoning_effort: p.reasoningEffort,
    is_default: p.isDefault,
    priority: p.priority,
    pool_exclude: p.poolExclude,
    streaming: p.streaming,
    max_tokens: p.maxTokens,
    max_tokens_field: p.maxTokensField,
    session_header_key: p.sessionHeaderKey,
    retry: {
      connect: ruleWire({ attempts: p.retryConnectAttempts, interval_ms: p.retryConnectIntervalMs }),
      empty: ruleWire({ attempts: p.retryEmptyAttempts, interval_ms: p.retryEmptyIntervalMs }),
      stream: ruleWire({ attempts: p.retryStreamAttempts, interval_ms: p.retryStreamIntervalMs }),
    },
  };
  if (p.baseUrl) dto.base_url = p.baseUrl;
  if (p.proxy) dto.proxy = p.proxy;
  if (p.apiKeyHint) dto.api_key_hint = p.apiKeyHint;
  return dto;
}

function llmRecordDTO(r: LlmRecord): Record<string, unknown> {
  const dto: Record<string, unknown> = {
    id: r.id,
    ts: r.ts.toISOString(),
    model: r.model,
    profile_name: r.profileName,
    session_id: r.sessionId,
    task_id: r.taskId,
    worker: r.worker,
    latency_ms: r.latencyMs,
    input_tokens: r.inputTokens,
    output_tokens: r.outputTokens,
    cache_read: r.cacheRead,
    cache_write: r.cacheWrite,
    status: r.status,
  };
  if (r.error) dto.error = r.error;
  if (r.requestBody) dto.request_body = r.requestBody;
  if (r.responseBody) dto.response_body = r.responseBody;
  if (r.rawRequest) dto.raw_request = r.rawRequest;
  if (r.rawResponse) dto.raw_response = r.rawResponse;
  return dto;
}

function llmConfigView(p: LlmProfile | null): Record<string, unknown> {
  return {
    configured: !!p,
    provider: p?.format ?? "",
    model: p?.model ?? "",
    base_url: p?.baseUrl ?? "",
    proxy: p?.proxy ?? "",
    key_set: !!(p?.apiKey ?? ""),
    rate_per_second: p?.ratePerSecond ?? 0,
    rate_per_minute: p?.ratePerMinute ?? 0,
    context_window_k: p?.contextWindowK ?? 0,
    thinking_type: p?.thinkingType ?? "",
    reasoning_effort: p?.reasoningEffort ?? "",
  };
}

// --- live probes ------------------------------------------------------------

interface ProbeCfg {
  format: string;
  model: string;
  baseUrl: string;
  apiKey: string;
  proxy: string;
  thinkingType: string;
  reasoningEffort: string;
  streaming: boolean;
  sessionHeaderKey: string;
}

function joinUrl(base: string, p: string): string {
  return base.replace(/\/+$/, "") + (p.startsWith("/") ? p : "/" + p);
}

async function timed<T>(fn: (signal: AbortSignal) => Promise<T>): Promise<{ ok: true; value: T; ms: number } | { ok: false; error: string }> {
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), 30_000);
  const start = Date.now();
  try {
    const value = await fn(ac.signal);
    return { ok: true, value, ms: Date.now() - start };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  } finally {
    clearTimeout(t);
  }
}

async function readJson(res: Response): Promise<unknown> {
  const text = await res.text();
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

/** Extracts a short reply string from a provider-specific JSON body. */
function extractReply(format: string, body: unknown): string {
  const o = (body ?? {}) as Record<string, unknown>;
  if (format === "anthropic") {
    const content = (o.content as Array<Record<string, unknown>> | undefined) ?? [];
    return content.map((c) => (typeof c.text === "string" ? c.text : "")).join("");
  }
  if (format === "gemini") {
    const cands = (o.candidates as Array<Record<string, unknown>> | undefined) ?? [];
    const parts = (cands[0]?.content as { parts?: Array<Record<string, unknown>> } | undefined)?.parts ?? [];
    return parts.map((p) => (typeof p.text === "string" ? p.text : "")).join("");
  }
  const choices = (o.choices as Array<Record<string, unknown>> | undefined) ?? [];
  const msg = choices[0]?.message as { content?: unknown } | undefined;
  return typeof msg?.content === "string" ? msg.content : "";
}

function truncateReply(s: string): string {
  const r = Array.from(s);
  return r.length <= 200 ? s : r.slice(0, 200).join("") + "…";
}

async function testConnection(cfg: ProbeCfg, signal: AbortSignal): Promise<string> {
  const base = cfg.baseUrl.replace(/\/+$/, "");
  if (cfg.format === "anthropic") {
    const url = base.includes("/v1") ? joinUrl(base, "messages") : joinUrl(base, "v1/messages");
    const res = await fetch(url, {
      method: "POST",
      signal,
      headers: { "content-type": "application/json", "x-api-key": cfg.apiKey, "anthropic-version": "2023-06-01" },
      body: JSON.stringify({ model: cfg.model, max_tokens: 16, messages: [{ role: "user", content: "Reply with OK." }] }),
    });
    const body = await readJson(res);
    if (!res.ok) throw new Error(`HTTP ${res.status}: ${JSON.stringify(body).slice(0, 200)}`);
    return extractReply("anthropic", body);
  }
  if (cfg.format === "gemini") {
    const url = `${base}/models/${encodeURIComponent(cfg.model)}:generateContent?key=${encodeURIComponent(cfg.apiKey)}`;
    const res = await fetch(url, {
      method: "POST",
      signal,
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ contents: [{ parts: [{ text: "Reply with OK." }] }] }),
    });
    const body = await readJson(res);
    if (!res.ok) throw new Error(`HTTP ${res.status}: ${JSON.stringify(body).slice(0, 200)}`);
    return extractReply("gemini", body);
  }
  // openai / openai-responses: Chat Completions
  const url = joinUrl(base, "chat/completions");
  const headers: Record<string, string> = { "content-type": "application/json", authorization: `Bearer ${cfg.apiKey}` };
  if (cfg.sessionHeaderKey) headers[cfg.sessionHeaderKey] = randomSessionId();
  const res = await fetch(url, {
    method: "POST",
    signal,
    headers,
    body: JSON.stringify({ model: cfg.model, stream: false, messages: [{ role: "user", content: "Reply with OK." }] }),
  });
  const body = await readJson(res);
  if (!res.ok) throw new Error(`HTTP ${res.status}: ${JSON.stringify(body).slice(0, 200)}`);
  return extractReply("openai", body);
}

function randomSessionId(): string {
  return Math.random().toString(36).slice(2) + Date.now().toString(36);
}

async function listModels(cfg: ProbeCfg, signal: AbortSignal): Promise<string[]> {
  const base = cfg.baseUrl.replace(/\/+$/, "");
  if (cfg.format === "gemini") {
    const res = await fetch(`${base}/models?key=${encodeURIComponent(cfg.apiKey)}`, { signal });
    const body = (await readJson(res)) as { models?: Array<{ name?: string }> };
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (body.models ?? []).map((m) => (m.name ?? "").replace(/^models\//, "")).filter(Boolean);
  }
  // openai-style and anthropic both walk /models; anthropic falls back to the
  // OpenAI-format path at the stripped root when its own list is unavailable.
  const tryFetch = async (url: string, headers: Record<string, string>): Promise<string[]> => {
    const res = await fetch(url, { signal, headers });
    const body = (await readJson(res)) as { data?: Array<{ id?: string }> };
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return (body.data ?? []).map((m) => m.id ?? "").filter(Boolean);
  };
  if (cfg.format === "anthropic") {
    const url = base.includes("/v1") ? joinUrl(base, "models") : joinUrl(base, "v1/models");
    try {
      return await tryFetch(url, { "x-api-key": cfg.apiKey, "anthropic-version": "2023-06-01" });
    } catch {
      const root = base.replace(/\/v1(\/anthropic)?$/, "");
      return tryFetch(joinUrl(root, "v1/models"), { authorization: `Bearer ${cfg.apiKey}` });
    }
  }
  return tryFetch(joinUrl(base, "models"), { authorization: `Bearer ${cfg.apiKey}` });
}

// --- handler -----------------------------------------------------------------

export function llmRoutes(app: FastifyInstance, deps: LlmRoutesDeps): void {
  const { pool } = deps;

  // Active LLM config (derived from the default profile).
  async function getLLMView(): Promise<Record<string, unknown>> {
    return llmConfigView(await getDefaultLlmProfile(pool));
  }

  app.get("/api/llm", async (_req: FastifyRequest, reply: FastifyReply) => {
    writeJSON(reply, 200, await getLLMView());
  });

  app.post("/api/llm", async (req: FastifyRequest, reply: FastifyReply) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const provider = str(b.provider).trim();
    if (provider === "") return writeErr(reply, 400, "provider required");
    if (!KNOWN_FORMATS.includes(provider as LlmFormat)) return writeErr(reply, 400, "provider init failed: unknown provider");
    const existing = await getDefaultLlmProfile(pool);
    let apiKey = str(b.api_key).trim();
    if (apiKey === "") apiKey = existing?.apiKey ?? "";
    if (apiKey === "") return writeErr(reply, 400, "api_key required");
    let contextWindowK = numOr(b.context_window_k, existing?.contextWindowK ?? 0);
    if (contextWindowK > 0) contextWindowK = Math.min(contextWindowK, 1000);
    const saved = await saveLlmProfile(pool, {
      id: existing?.id ?? 0,
      isDefault: true,
      name: existing?.name ?? (provider + " default"),
      format: provider as LlmFormat,
      model: str(b.model),
      baseUrl: str(b.base_url) || null,
      proxy: str(b.proxy) || null,
      apiKey,
      ratePerSecond: numOr(b.rate_per_second, 0),
      ratePerMinute: numOr(b.rate_per_minute, 0),
      contextWindowK,
      thinkingType: str(b.thinking_type),
      reasoningEffort: str(b.reasoning_effort),
    });
    if (!saved.ok) return writeErr(reply, 400, "provider init failed");
    writeJSON(reply, 200, await getLLMView());
  });

  app.post("/api/llm/test", async (req: FastifyRequest, reply: FastifyReply) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const profileId = numOr(b.profile_id, 0);
    let apiKey = str(b.api_key).trim();
    let sessionHeaderKey = str(b.session_header_key);
    if (profileId > 0) {
      const p = await getLlmProfile(pool, profileId);
      if (p) {
        if (apiKey === "") apiKey = p.apiKey ?? "";
        if (sessionHeaderKey === "") sessionHeaderKey = p.sessionHeaderKey;
      }
    }
    if (apiKey === "") {
      const def = await getDefaultLlmProfile(pool);
      apiKey = def?.apiKey ?? "";
    }
    if (apiKey === "") return writeJSON(reply, 200, { ok: false, error: "未提供 API Key" });
    const format = str(b.provider).trim() || "openai";
    const model = str(b.model).trim();
    if (model === "") return writeErr(reply, 400, "model required");
    const cfg: ProbeCfg = {
      format,
      model,
      baseUrl: str(b.base_url),
      apiKey,
      proxy: str(b.proxy),
      thinkingType: str(b.thinking_type),
      reasoningEffort: str(b.reasoning_effort),
      streaming: typeof b.streaming === "boolean" ? (b.streaming as boolean) : true,
      sessionHeaderKey,
    };
    const res = await timed((signal) => testConnection(cfg, signal));
    if (!res.ok) return writeJSON(reply, 200, { ok: false, error: res.error });
    return writeJSON(reply, 200, { ok: true, latency_ms: res.ms, model, reply: truncateReply(res.value) });
  });

  app.post("/api/llm/models", async (req: FastifyRequest, reply: FastifyReply) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const profileId = numOr(b.profile_id, 0);
    let apiKey = str(b.api_key).trim();
    let baseUrl = str(b.base_url).trim();
    if (profileId > 0) {
      const p = await getLlmProfile(pool, profileId);
      if (p) {
        if (apiKey === "") apiKey = p.apiKey ?? "";
        if (baseUrl === "") baseUrl = p.baseUrl ?? "";
      }
    }
    if (apiKey === "") return writeJSON(reply, 200, { ok: false, error: "未提供 API Key" });
    const cfg: ProbeCfg = {
      format: str(b.provider).trim() || "openai",
      model: "",
      baseUrl,
      apiKey,
      proxy: str(b.proxy),
      thinkingType: "",
      reasoningEffort: "",
      streaming: true,
      sessionHeaderKey: "",
    };
    const res = await timed((signal) => listModels(cfg, signal));
    if (!res.ok) return writeJSON(reply, 200, { ok: false, error: res.error });
    return writeJSON(reply, 200, { ok: true, models: res.value });
  });

  // --- profiles -------------------------------------------------------------

  app.get("/api/llm/profiles", async (_req: FastifyRequest, reply: FastifyReply) => {
    const rows = await listLlmProfiles(pool);
    writeJSON(reply, 200, { profiles: rows.map(llmProfileDTO) });
  });

  app.post("/api/llm/profiles", async (req: FastifyRequest, reply: FastifyReply) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const format = str(b.format).trim() as LlmFormat;
    if (!KNOWN_FORMATS.includes(format)) return writeErr(reply, 400, "invalid format");
    const streaming = typeof b.streaming === "boolean" ? (b.streaming as boolean) : true;
    let maxTokens = numOr(b.max_tokens, 0);
    if (maxTokens < 0) maxTokens = 0;
    let maxTokensField = str(b.max_tokens_field);
    if (format !== "openai" || maxTokensField !== "max_completion_tokens") maxTokensField = "";
    const r = (b.retry ?? {}) as Record<string, unknown>;
    const retry: RetryOverride = {
      connect: { attempts: num((r.connect as Record<string, unknown>)?.attempts), interval_ms: num((r.connect as Record<string, unknown>)?.interval_ms) },
      empty: { attempts: num((r.empty as Record<string, unknown>)?.attempts), interval_ms: num((r.empty as Record<string, unknown>)?.interval_ms) },
      stream: { attempts: num((r.stream as Record<string, unknown>)?.attempts), interval_ms: num((r.stream as Record<string, unknown>)?.interval_ms) },
    };
    const input: SaveLlmProfileInput = {
      id: numOr(b.id, 0),
      isDefault: false, // SaveProfile never changes the active profile; use /active
      name: str(b.name).trim(),
      format,
      model: str(b.model),
      baseUrl: str(b.base_url) || null,
      proxy: str(b.proxy) || null,
      apiKey: str(b.api_key) || null,
      apiKeyHint: typeof b.api_key_hint === "string" ? b.api_key_hint : null,
      ratePerSecond: numOr(b.rate_per_second, 0),
      ratePerMinute: numOr(b.rate_per_minute, 0),
      contextWindowK: numOr(b.context_window_k, 0),
      thinkingType: str(b.thinking_type),
      reasoningEffort: str(b.reasoning_effort),
      priority: numOr(b.priority, 0),
      poolExclude: b.pool_exclude === true,
      streaming,
      maxTokens,
      maxTokensField,
      sessionHeaderKey: str(b.session_header_key),
      retry,
    };
    if (input.name === "") return writeErr(reply, 400, "name required");
    if (input.model === "") return writeErr(reply, 400, "model required");
    try {
      const saved = await saveLlmProfile(pool, input);
      if (!saved.ok) return writeErr(reply, 400, "Jev System One 配置仅可用于拦截判定模型，不能用于对话或任务");
      return writeJSON(reply, 200, { id: saved.id });
    } catch (err) {
      if ((err as { code?: string }).code === "23505") return writeErr(reply, 409, "配置名称已存在");
      throw err;
    }
  });

  app.delete("/api/llm/profiles/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = pathInt(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const res = await deleteProfileGuarded(pool, id);
    if (!res.ok) {
      if (res.reason === "not_found") return writeErr(reply, 404, "LLM 配置不存在");
      return writeErr(reply, 409, "当前激活的 LLM 配置不能删除，请先激活其他配置");
    }
    return writeJSON(reply, 200, { deleted: id });
  });

  app.post("/api/llm/profiles/active", async (req: FastifyRequest, reply: FastifyReply) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const id = numOr(b.id, 0);
    if (id <= 0) return writeErr(reply, 400, "invalid id");
    const res = await activateProfile(pool, id);
    if (!res.ok) {
      if (res.reason === "not_found") return writeErr(reply, 404, "LLM 配置不存在");
      return writeErr(reply, 400, "Jev System One 配置仅可用于拦截判定模型，不能用于对话或任务");
    }
    return writeJSON(reply, 200, { ok: true });
  });

  // --- retry policy ---------------------------------------------------------

  app.get("/api/llm/retry-policy", async (_req: FastifyRequest, reply: FastifyReply) => {
    writeJSON(reply, 200, await getLlmRetryPolicy(pool));
  });

  app.post("/api/llm/retry-policy", async (req: FastifyRequest, reply: FastifyReply) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const rule = (v: unknown): RetryRule => {
      const o = (v ?? {}) as Record<string, unknown>;
      return { attempts: num(o.attempts), interval_ms: num(o.interval_ms) };
    };
    const saved = await setLlmRetryPolicy(pool, {
      connect: rule(b.connect),
      empty: rule(b.empty),
      stream: rule(b.stream),
      breaker: rule(b.breaker),
      intent: rule(b.intent),
    });
    writeJSON(reply, 200, saved);
  });

  // --- pool status ----------------------------------------------------------

  async function poolStatus(): Promise<Record<string, unknown>> {
    const enabled = await getBool(pool, "llm_pool_enabled", false);
    const bindFallback = await getBool(pool, "llm_pool_bind_fallback", false);
    const all = await listLlmProfiles(pool);
    const chain = all
      .slice()
      .sort((a, b) => (a.isDefault !== b.isDefault ? (a.isDefault ? -1 : 1) : b.priority - a.priority || a.id - b.id))
      .map((p) => ({
        profile_id: String(p.id),
        name: p.name,
        model: p.model,
        format: p.format,
        priority: p.priority,
        active: p.isDefault,
        excluded: p.poolExclude,
        state: "ok",
        fails: 0,
        trips: 0,
        cooldown_secs: 0,
      }));
    return { enabled, bind_fallback: bindFallback, chain };
  }

  app.get("/api/llm/pool", async (_req: FastifyRequest, reply: FastifyReply) => {
    writeJSON(reply, 200, await poolStatus());
  });

  app.post("/api/llm/pool/reset", async (_req: FastifyRequest, reply: FastifyReply) => {
    // No in-process breaker registry yet; reset is a no-op that returns status.
    writeJSON(reply, 200, await poolStatus());
  });

  // --- records --------------------------------------------------------------

  app.get("/api/llm/records", async (req: FastifyRequest, reply: FastifyReply) => {
    const result = await listLlmRecords(pool, {
      model: queryStr(req, "model") || undefined,
      session: queryStr(req, "session") || undefined,
      task: queryStr(req, "task") || undefined,
      page: queryInt(req, "page", 0),
      size: queryInt(req, "size", 50),
    });
    writeJSON(reply, 200, { records: result.records.map(llmRecordDTO), total: result.total });
  });

  app.delete("/api/llm/records", async (req: FastifyRequest, reply: FastifyReply) => {
    const task = queryStr(req, "task").trim();
    if (task === "") return writeErr(reply, 400, "missing task");
    const n = await deleteLlmRecordsByTask(pool, task);
    writeJSON(reply, 200, { deleted: n });
  });

  app.get("/api/llm/records/tasks", async (_req: FastifyRequest, reply: FastifyReply) => {
    const rows = await listLlmTasks(pool);
    writeJSON(reply, 200, { tasks: rows.map((r) => ({ task_id: r.taskId, count: r.count })) });
  });

  app.get("/api/llm/records/by-model", async (req: FastifyRequest, reply: FastifyReply) => {
    const task = queryStr(req, "task").trim();
    if (task === "") return writeErr(reply, 400, "missing task");
    const models = await tokenByModel(pool, task);
    writeJSON(reply, 200, {
      models: models.map((m) => ({
        model: m.model,
        calls: m.calls,
        input_tokens: m.inputTokens,
        output_tokens: m.outputTokens,
        cache_read_tokens: m.cacheReadTokens,
        cache_write_tokens: m.cacheWriteTokens,
      })),
    });
  });

  app.get("/api/llm/records/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = pathInt(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const rec = await getLlmRecord(pool, id);
    if (!rec) return writeErr(reply, 404, "not found");
    writeJSON(reply, 200, llmRecordDTO(rec));
  });

  // --- tokens / usage aggregates -------------------------------------------

  app.get("/api/tokens/usage", async (req: FastifyRequest, reply: FastifyReply) => {
    const days = queryInt(req, "days", 365);
    const byProfile = await usageByProfile(pool);
    const daily = await usageDaily(pool, days);
    writeJSON(reply, 200, {
      by_profile: byProfile.map((p) => ({
        profile_name: p.profileName,
        calls: p.calls,
        tasks: p.tasks,
        input_tokens: p.inputTokens,
        output_tokens: p.outputTokens,
        cache_read_tokens: p.cacheReadTokens,
        cache_write_tokens: p.cacheWriteTokens,
      })),
      daily: daily.map((d) => ({
        profile_name: d.profileName,
        date: d.date,
        input_tokens: d.inputTokens,
        output_tokens: d.outputTokens,
        cache_read_tokens: d.cacheReadTokens,
      })),
    });
  });

  // GET /api/tokens/daily?days=30 — global per-calendar-day token buckets.
  app.get("/api/tokens/daily", async (req: FastifyRequest, reply: FastifyReply) => {
    const days = queryInt(req, "days", 30);
    const buckets = await dailyTokenStats(pool, days);
    writeJSON(
      reply,
      200,
      buckets.map((b) => ({
        day: b.day,
        input_tokens: b.inputTokens,
        output_tokens: b.outputTokens,
        cache_read_tokens: b.cacheReadTokens,
      })),
    );
  });
}
