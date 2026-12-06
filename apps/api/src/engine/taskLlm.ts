import type { Pool } from "pg";
import { createProvider, detectFormat } from "@artex-x/norma";
import type { Format, Provider } from "@artex-x/norma";
import type { AppConfig } from "../config.js";
import { getAgentByKey } from "../db/agents.js";
import {
  getDefaultLlmProfile,
  getLlmProfile,
  getTaskChain,
  type LlmFormat,
  type LlmProfile,
} from "../db/llm.js";
import type { Task } from "../db/tasks.js";
import { wrapProvider } from "../subsystems/llmrec/recorder.js";

// Resolves the ordered LLM provider candidates for a task (mirrors the precedence
// in server/task_llm.go): pinned profile > task failover chain > global default
// profile > env/config defaults. The engine tries them in order and rotates on a
// model error. A profile carries everything needed to build a norma provider; the
// config fallback lets a freshly-installed instance run with just env vars.
//
// Every provider is wrapped in the llmrec RecordingProvider so all completions are
// metered into llm_usage (always) and, when settings.llm_record is on, traced into
// llm_records — mirroring the reference llmrec.Recorder. The taskId/explorationId
// are baked at construction; the per-call agent lane comes from the request's
// sessionId, so a provider shared by a planner + worker pool stays race-free.

/** Task attribution baked into every recorded completion. */
interface LlmOwner {
  /** Task registry id for llm_usage/llm_records; "" for non-task calls. */
  taskId: string;
  /** Exploration id fallback when the session id carries none. */
  explorationId: number;
}

export interface ResolvedLlm {
  profileId: number | null;
  name: string;
  model: string;
  format: Format;
  provider: Provider;
  contextWindowK: number;
  streaming: boolean;
  maxTokens: number;
}

function mapFormat(f: LlmFormat): Format {
  switch (f) {
    case "anthropic":
      return "anthropic";
    case "gemini":
      return "gemini";
    case "openai":
    case "openai-responses":
    case "jev":
    default:
      return "openai";
  }
}

function resolveBaseUrl(profileBase: string | null, fallback: string): string {
  const b = (profileBase ?? "").trim();
  return b !== "" ? b : fallback;
}

function buildFromProfile(profile: LlmProfile, cfg: AppConfig, pool: Pool, owner: LlmOwner): ResolvedLlm | null {
  const baseUrl = resolveBaseUrl(profile.baseUrl, cfg.llm.baseUrl);
  const apiKey = (profile.apiKey ?? "").trim() || cfg.llm.apiKey;
  const model = (profile.model ?? "").trim() || cfg.llm.model;
  if (!model) return null;
  const format = mapFormat(profile.format) === "openai" ? detectFormat(model, baseUrl, profile.format) : mapFormat(profile.format);
  const raw = createProvider({
    format,
    model,
    baseUrl,
    apiKey,
    proxy: profile.proxy ?? (cfg.llm.proxy || undefined),
    maxRetries: Math.max(1, profile.retryConnectAttempts || 3),
    maxTokens: profile.maxTokens > 0 ? profile.maxTokens : undefined,
    reasoningEffort: profile.reasoningEffort || undefined,
    enableThinking: profile.thinkingType === "enabled",
  });
  return {
    profileId: profile.id,
    name: profile.name,
    model,
    format,
    provider: wrapProvider(raw, { pool, ...owner, model, profileName: profile.name }),
    contextWindowK: profile.contextWindowK > 0 ? profile.contextWindowK : 0,
    streaming: profile.streaming,
    maxTokens: profile.maxTokens,
  };
}

function buildFromConfig(cfg: AppConfig, pool: Pool, owner: LlmOwner): ResolvedLlm | null {
  const model = cfg.llm.model.trim();
  const baseUrl = cfg.llm.baseUrl.trim();
  if (!model || !baseUrl) return null;
  const format = detectFormat(model, baseUrl, cfg.llm.provider);
  const raw = createProvider({
    format,
    model,
    baseUrl,
    apiKey: cfg.llm.apiKey,
    proxy: cfg.llm.proxy || undefined,
    maxRetries: 3,
  });
  return {
    profileId: null,
    name: "env",
    model,
    format,
    provider: wrapProvider(raw, { pool, ...owner, model, profileName: "env" }),
    contextWindowK: 0,
    streaming: true,
    maxTokens: 0,
  };
}

/** Returns the ordered, de-duplicated candidates for a task (best first). */
export async function resolveLlmCandidates(pool: Pool, cfg: AppConfig, task: Task): Promise<ResolvedLlm[]> {
  const seen = new Set<number>();
  const out: ResolvedLlm[] = [];
  const owner: LlmOwner = { taskId: String(task.id), explorationId: task.explorationId };
  const add = (r: ResolvedLlm | null): void => {
    if (!r) return;
    if (r.profileId !== null) {
      if (seen.has(r.profileId)) return;
      seen.add(r.profileId);
    }
    out.push(r);
  };

  if (task.llmProfileId) {
    const pinned = await getLlmProfile(pool, task.llmProfileId);
    if (pinned) add(buildFromProfile(pinned, cfg, pool, owner));
  }
  // Active profile (already rotated to by a previous run) comes before the chain.
  if (task.activeLlmProfileId && task.activeLlmProfileId !== task.llmProfileId) {
    const p = await getLlmProfile(pool, task.activeLlmProfileId);
    if (p) add(buildFromProfile(p, cfg, pool, owner));
  }
  let chain: Awaited<ReturnType<typeof getTaskChain>> = [];
  try {
    chain = await getTaskChain(pool, task.id);
  } catch {
    chain = [];
  }
  for (const entry of chain) {
    if (entry.status === "quota_exhausted") continue;
    add(buildFromProfile(entry.profile, cfg, pool, owner));
  }
  const def = await getDefaultLlmProfile(pool);
  if (def) add(buildFromProfile(def, cfg, pool, owner));
  add(buildFromConfig(cfg, pool, owner));

  // Filter out null entries (build may return null when model is missing).
  return out.filter((r): r is ResolvedLlm => r !== null);
}

export async function resolvePrimaryLlm(pool: Pool, cfg: AppConfig, task: Task): Promise<ResolvedLlm | null> {
  const list = await resolveLlmCandidates(pool, cfg, task);
  return list[0] ?? null;
}

/**
 * Resolves the provider for a standalone chat turn (mirrors the reference chat
 * handler's precedence): the conversation's pinned profile → the agent's own
 * binding (passed as `profileId`) → the global default profile → env/config.
 * Returns null only when no source yields a usable provider.
 */
export async function resolveChatProvider(pool: Pool, cfg: AppConfig, profileId: number | null): Promise<ResolvedLlm | null> {
  // Chat turns carry no task attribution; the session id (if any) still routes the
  // exploration/worker lane, so pass an empty owner and let parseSession fill it.
  const owner: LlmOwner = { taskId: "", explorationId: 0 };
  if (profileId) {
    const p = await getLlmProfile(pool, profileId);
    const r = p ? buildFromProfile(p, cfg, pool, owner) : null;
    if (r) return r;
  }
  const def = await getDefaultLlmProfile(pool);
  if (def) {
    const r = buildFromProfile(def, cfg, pool, owner);
    if (r) return r;
  }
  return buildFromConfig(cfg, pool, owner);
}

// --- per-role LLM resolution (for the task-detail sessions/settings UI) -------

/**
 * A single role's resolved LLM, mirroring reference taskLLMResolution
 * (server/task_resolution.go). Unlike ResolvedLlm this carries NO provider — it is
 * display-only: enough to label the badge (name/model) and explain unavailability
 * (reason). Source follows the same precedence: agent binding → explicit task
 * chain → global/default profile → environment (env vars) → none.
 */
export interface RoleLlmResolution {
  profile_id?: number;
  name: string;
  format: string;
  model: string;
  source: "agent_binding" | "task_chain" | "global_profile" | "environment" | "global";
  available: boolean;
  reason?: string;
}

function resolutionFromProfile(profile: LlmProfile | null, source: RoleLlmResolution["source"]): RoleLlmResolution {
  if (!profile) return { name: "", format: "", model: "", source, available: false, reason: "LLM 配置不存在" };
  const r: RoleLlmResolution = {
    profile_id: profile.id,
    name: profile.name,
    format: profile.format,
    model: profile.model,
    source,
    available: false,
  };
  // Reference treats a profile as usable only when it carries its own API key and a
  // model; otherwise it surfaces why and falls through to the next source.
  if (!(profile.apiKey ?? "").trim()) {
    r.reason = "LLM 配置未设置 API Key";
    return r;
  }
  if (!(profile.model ?? "").trim()) {
    r.reason = "LLM 配置格式或参数无效";
    return r;
  }
  r.available = true;
  return r;
}

/**
 * Resolves one role's LLM for display (mainagent/planner/worker). Mirrors the
 * engine's actual candidate precedence so the UI badge reflects how the task runs —
 * including the env-var fallback a freshly-installed instance relies on (no DB
 * profiles), which is why the sessions tab used to wrongly show "模型不可用".
 */
export async function resolveTaskRoleLlm(
  pool: Pool,
  cfg: AppConfig,
  task: Task,
  agentKey: string,
): Promise<RoleLlmResolution> {
  // 1) Agent's own binding wins when usable.
  const agent = await getAgentByKey(pool, agentKey);
  if (agent?.llmProfileId) {
    const p = await getLlmProfile(pool, agent.llmProfileId);
    if (p) {
      const r = resolutionFromProfile(p, "agent_binding");
      if (r.available) return r;
    }
  }
  // 2) Explicit per-task chain.
  const chain = await getTaskChain(pool, task.id);
  if (chain.length > 0) {
    const activeId =
      task.activeLlmProfileId ?? chain.find((e) => e.status !== "quota_exhausted")?.profile.id ?? null;
    if (activeId == null) {
      return { name: "", format: "", model: "", source: "task_chain", available: false, reason: "任务 LLM 配置链额度已耗尽" };
    }
    const p = await getLlmProfile(pool, activeId);
    return resolutionFromProfile(p, "task_chain");
  }
  // 3) Global default profile.
  const def = await getDefaultLlmProfile(pool);
  if (def) {
    const r = resolutionFromProfile(def, "global_profile");
    if (r.available) return r;
  }
  // 4) Environment (app config / env vars) — mirrors buildFromConfig.
  const model = cfg.llm.model.trim();
  const baseUrl = cfg.llm.baseUrl.trim();
  if (model && baseUrl) {
    return {
      name: "全局配置",
      format: cfg.llm.provider || detectFormat(model, baseUrl, cfg.llm.provider),
      model,
      source: "environment",
      available: true,
    };
  }
  // 5) Nothing usable.
  return { name: "", format: "", model: "", source: "global", available: false, reason: "没有可用的 LLM 配置" };
}
