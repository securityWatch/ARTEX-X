import type { Pool, QueryResultRow } from "pg";
import { cleanText, exec, query, queryOne, toNum, withTx } from "./query.js";

// LLM profile repository + per-task ordered failover chain (mirrors db/llm*.go
// and the task_llm_profiles table). A profile carries everything needed to build
// a provider client; the chain decides ordering and quota-skip state.

export type LlmFormat = "openai" | "anthropic" | "openai-responses" | "gemini" | "jev";

export interface LlmProfile {
  id: number;
  name: string;
  format: LlmFormat;
  baseUrl: string | null;
  proxy: string | null;
  model: string;
  apiKey: string | null;
  apiKeyHint: string | null;
  ratePerSecond: number;
  ratePerMinute: number;
  contextWindowK: number;
  reasoningEffort: string;
  thinkingType: string;
  isDefault: boolean;
  priority: number;
  poolExclude: boolean;
  streaming: boolean;
  maxTokens: number;
  maxTokensField: string;
  sessionHeaderKey: string;
  retryConnectAttempts: number;
  retryConnectIntervalMs: number;
  retryEmptyAttempts: number;
  retryEmptyIntervalMs: number;
  retryStreamAttempts: number;
  retryStreamIntervalMs: number;
}

interface LlmProfileRow extends QueryResultRow {
  id: string;
  name: string;
  format: LlmFormat;
  base_url: string | null;
  proxy: string | null;
  model: string;
  api_key: string | null;
  api_key_hint: string | null;
  rate_per_second: number;
  rate_per_minute: number;
  context_window_k: number;
  reasoning_effort: string;
  thinking_type: string;
  is_default: boolean;
  priority: number;
  pool_exclude: boolean;
  streaming: boolean;
  max_tokens: number;
  max_tokens_field: string;
  session_header_key: string;
  retry_connect_attempts: number;
  retry_connect_interval_ms: number;
  retry_empty_attempts: number;
  retry_empty_interval_ms: number;
  retry_stream_attempts: number;
  retry_stream_interval_ms: number;
}

const PROFILE_COLS = `id, name, format, base_url, proxy, model, api_key, api_key_hint, rate_per_second,
  rate_per_minute, context_window_k, reasoning_effort, thinking_type, is_default, priority, pool_exclude,
  streaming, max_tokens, max_tokens_field, session_header_key, retry_connect_attempts,
  retry_connect_interval_ms, retry_empty_attempts, retry_empty_interval_ms, retry_stream_attempts,
  retry_stream_interval_ms`;

// Same columns, table-qualified with alias p (for the chain join).
const PROFILE_COLS_P = `p.id, p.name, p.format, p.base_url, p.proxy, p.model, p.api_key, p.api_key_hint,
  p.rate_per_second, p.rate_per_minute, p.context_window_k, p.reasoning_effort, p.thinking_type, p.is_default,
  p.priority, p.pool_exclude, p.streaming, p.max_tokens, p.max_tokens_field, p.session_header_key,
  p.retry_connect_attempts, p.retry_connect_interval_ms, p.retry_empty_attempts, p.retry_empty_interval_ms,
  p.retry_stream_attempts, p.retry_stream_interval_ms`;

function mapProfile(r: LlmProfileRow): LlmProfile {
  return {
    id: toNum(r.id),
    name: r.name,
    format: r.format,
    baseUrl: r.base_url,
    proxy: r.proxy,
    model: r.model,
    apiKey: r.api_key,
    apiKeyHint: r.api_key_hint,
    ratePerSecond: r.rate_per_second,
    ratePerMinute: r.rate_per_minute,
    contextWindowK: r.context_window_k,
    reasoningEffort: r.reasoning_effort,
    thinkingType: r.thinking_type,
    isDefault: r.is_default,
    priority: r.priority,
    poolExclude: r.pool_exclude,
    streaming: r.streaming,
    maxTokens: r.max_tokens,
    maxTokensField: r.max_tokens_field,
    sessionHeaderKey: r.session_header_key,
    retryConnectAttempts: r.retry_connect_attempts,
    retryConnectIntervalMs: r.retry_connect_interval_ms,
    retryEmptyAttempts: r.retry_empty_attempts,
    retryEmptyIntervalMs: r.retry_empty_interval_ms,
    retryStreamAttempts: r.retry_stream_attempts,
    retryStreamIntervalMs: r.retry_stream_interval_ms,
  };
}

export async function listLlmProfiles(pool: Pool): Promise<LlmProfile[]> {
  const rows = await query<LlmProfileRow>(
    pool,
    `SELECT ${PROFILE_COLS} FROM llm_profiles ORDER BY is_default DESC, priority DESC, id`,
  );
  return rows.map(mapProfile);
}

export async function getLlmProfile(pool: Pool, id: number): Promise<LlmProfile | null> {
  const row = await queryOne<LlmProfileRow>(pool, `SELECT ${PROFILE_COLS} FROM llm_profiles WHERE id = $1`, [id]);
  return row ? mapProfile(row) : null;
}

export async function getDefaultLlmProfile(pool: Pool): Promise<LlmProfile | null> {
  const row = await queryOne<LlmProfileRow>(pool, `SELECT ${PROFILE_COLS} FROM llm_profiles WHERE is_default LIMIT 1`);
  return row ? mapProfile(row) : null;
}

export interface CreateLlmProfileInput {
  name: string;
  format: LlmFormat;
  model: string;
  baseUrl?: string | null;
  proxy?: string | null;
  apiKey?: string | null;
  ratePerSecond?: number;
  ratePerMinute?: number;
  contextWindowK?: number;
  reasoningEffort?: string;
  thinkingType?: string;
  isDefault?: boolean;
  priority?: number;
  poolExclude?: boolean;
  streaming?: boolean;
  maxTokens?: number;
  maxTokensField?: string;
  sessionHeaderKey?: string;
}

/** Creates a profile. When isDefault, clears the prior default atomically. */
export async function createLlmProfile(pool: Pool, input: CreateLlmProfileInput): Promise<LlmProfile> {
  return withTx(pool, async (tx) => {
    if (input.isDefault) await tx.query(`UPDATE llm_profiles SET is_default = false WHERE is_default`);
    const row = await queryOne<LlmProfileRow>(
      tx,
      `INSERT INTO llm_profiles(name, format, model, base_url, proxy, api_key, rate_per_second, rate_per_minute,
         context_window_k, reasoning_effort, thinking_type, is_default, priority, pool_exclude, streaming,
         max_tokens, max_tokens_field, session_header_key)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18)
       RETURNING ${PROFILE_COLS}`,
      [
        cleanText(input.name),
        input.format,
        cleanText(input.model),
        input.baseUrl ?? null,
        input.proxy ?? null,
        input.apiKey ?? null,
        input.ratePerSecond ?? 0,
        input.ratePerMinute ?? 0,
        input.contextWindowK ?? 0,
        input.reasoningEffort ?? "",
        input.thinkingType ?? "",
        input.isDefault ?? false,
        input.priority ?? 0,
        input.poolExclude ?? false,
        input.streaming ?? true,
        input.maxTokens ?? 0,
        input.maxTokensField ?? "",
        input.sessionHeaderKey ?? "",
      ],
    );
    return mapProfile(row!);
  });
}

export interface RetryOverride {
  connect: { attempts: number; interval_ms: number };
  empty: { attempts: number; interval_ms: number };
  stream: { attempts: number; interval_ms: number };
}

export interface SaveLlmProfileInput extends CreateLlmProfileInput {
  id?: number;
  apiKeyHint?: string | null;
  retry?: RetryOverride;
}

function clampRetryRule(r: { attempts: number; interval_ms: number }): { attempts: number; interval_ms: number } {
  let attempts = Math.trunc(Number(r.attempts) || 0);
  let interval = Math.trunc(Number(r.interval_ms) || 0);
  if (attempts < -1) attempts = -1;
  if (attempts > 20) attempts = 20;
  if (interval < 0) interval = 0;
  if (interval > 3600_000) interval = 3600_000;
  return { attempts, interval_ms: interval };
}

function clampRetry(r?: RetryOverride): RetryOverride {
  const z = { attempts: 0, interval_ms: 0 };
  return {
    connect: clampRetryRule(r?.connect ?? z),
    empty: clampRetryRule(r?.empty ?? z),
    stream: clampRetryRule(r?.stream ?? z),
  };
}

export type SaveProfileResult =
  | { ok: true; id: number }
  | { ok: false; reason: "jev_judge_only" };

/**
 * Inserts (id absent/0) or updates a profile (mirrors db.SaveProfile). Empty
 * api_key on update keeps the stored key; the api_key_hint is derived from the
 * last 4 chars. Jev profiles can't be the active/default profile.
 */
export async function saveLlmProfile(pool: Pool, input: SaveLlmProfileInput): Promise<SaveProfileResult> {
  const id = input.id ?? 0;
  if (input.format === "jev" && input.isDefault) return { ok: false, reason: "jev_judge_only" };
  if (input.format === "jev" && id !== 0) {
    const active = await queryOne<{ is_default: boolean }>(pool, `SELECT is_default FROM llm_profiles WHERE id = $1`, [id]);
    if (active?.is_default) return { ok: false, reason: "jev_judge_only" };
  }
  let hint = input.apiKeyHint ?? "";
  if ((input.apiKey ?? "").length >= 4) hint = "…" + (input.apiKey ?? "").slice(-4);
  const retry = clampRetry(input.retry);
  return withTx(pool, async (tx) => {
    if (id === 0) {
      if (input.isDefault) await tx.query(`UPDATE llm_profiles SET is_default = false WHERE is_default`);
      const row = await queryOne<{ id: string }>(
        tx,
        `INSERT INTO llm_profiles(name, format, model, base_url, proxy, api_key, api_key_hint, rate_per_second,
           rate_per_minute, context_window_k, reasoning_effort, thinking_type, is_default, priority, pool_exclude,
           streaming, max_tokens, max_tokens_field, session_header_key, retry_connect_attempts,
           retry_connect_interval_ms, retry_empty_attempts, retry_empty_interval_ms, retry_stream_attempts,
           retry_stream_interval_ms)
         VALUES ($1,$2,$3,NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),NULLIF($7,''),$8,$9,$10,$11,$12,$13,$14,$15,
           $16,$17,$18,$19,$20,$21,$22,$23,$24,$25)
         RETURNING id`,
        [
          cleanText(input.name), input.format, cleanText(input.model),
          input.baseUrl ?? "", input.proxy ?? "", input.apiKey ?? "", hint,
          input.ratePerSecond ?? 0, input.ratePerMinute ?? 0, input.contextWindowK ?? 0,
          input.reasoningEffort ?? "", input.thinkingType ?? "", input.isDefault ?? false,
          input.priority ?? 0, input.poolExclude ?? false, input.streaming ?? true,
          input.maxTokens ?? 0, input.maxTokensField ?? "", input.sessionHeaderKey ?? "",
          retry.connect.attempts, retry.connect.interval_ms, retry.empty.attempts,
          retry.empty.interval_ms, retry.stream.attempts, retry.stream.interval_ms,
        ],
      );
      return { ok: true as const, id: toNum(row!.id) };
    }
    if ((input.apiKey ?? "") === "") {
      await tx.query(
        `UPDATE llm_profiles SET name=$1,format=$2,base_url=NULLIF($3,''),proxy=NULLIF($4,''),model=$5,
           rate_per_second=$6,rate_per_minute=$7,context_window_k=$8,reasoning_effort=$9,thinking_type=$10,
           priority=$11,pool_exclude=$12,streaming=$13,max_tokens=$14,max_tokens_field=$15,session_header_key=$16,
           retry_connect_attempts=$17,retry_connect_interval_ms=$18,retry_empty_attempts=$19,
           retry_empty_interval_ms=$20,retry_stream_attempts=$21,retry_stream_interval_ms=$22 WHERE id=$23`,
        [
          cleanText(input.name), input.format, input.baseUrl ?? "", input.proxy ?? "", cleanText(input.model),
          input.ratePerSecond ?? 0, input.ratePerMinute ?? 0, input.contextWindowK ?? 0,
          input.reasoningEffort ?? "", input.thinkingType ?? "", input.priority ?? 0,
          input.poolExclude ?? false, input.streaming ?? true, input.maxTokens ?? 0,
          input.maxTokensField ?? "", input.sessionHeaderKey ?? "",
          retry.connect.attempts, retry.connect.interval_ms, retry.empty.attempts,
          retry.empty.interval_ms, retry.stream.attempts, retry.stream.interval_ms, id,
        ],
      );
      return { ok: true as const, id };
    }
    await tx.query(
      `UPDATE llm_profiles SET name=$1,format=$2,base_url=NULLIF($3,''),proxy=NULLIF($4,''),model=$5,
         api_key=$6,api_key_hint=NULLIF($7,''),rate_per_second=$8,rate_per_minute=$9,context_window_k=$10,
         reasoning_effort=$11,thinking_type=$12,priority=$13,pool_exclude=$14,streaming=$15,max_tokens=$16,
         max_tokens_field=$17,session_header_key=$18,retry_connect_attempts=$19,retry_connect_interval_ms=$20,
         retry_empty_attempts=$21,retry_empty_interval_ms=$22,retry_stream_attempts=$23,
         retry_stream_interval_ms=$24 WHERE id=$25`,
      [
        cleanText(input.name), input.format, input.baseUrl ?? "", input.proxy ?? "", cleanText(input.model),
        input.apiKey ?? "", hint, input.ratePerSecond ?? 0, input.ratePerMinute ?? 0, input.contextWindowK ?? 0,
        input.reasoningEffort ?? "", input.thinkingType ?? "", input.priority ?? 0, input.poolExclude ?? false,
        input.streaming ?? true, input.maxTokens ?? 0, input.maxTokensField ?? "", input.sessionHeaderKey ?? "",
        retry.connect.attempts, retry.connect.interval_ms, retry.empty.attempts, retry.empty.interval_ms,
        retry.stream.attempts, retry.stream.interval_ms, id,
      ],
    );
    return { ok: true as const, id };
  });
}

/** Lists every non-jev, keyed profile eligible for the failover chain (active first). */
export async function poolProfiles(pool: Pool): Promise<LlmProfile[]> {
  const rows = await query<LlmProfileRow>(
    pool,
    `SELECT ${PROFILE_COLS} FROM llm_profiles
     WHERE format <> 'jev' AND COALESCE(api_key,'') <> '' AND (is_default OR NOT pool_exclude)
     ORDER BY is_default DESC, priority DESC, id ASC`,
  );
  return rows.map(mapProfile);
}

export async function deleteLlmProfile(pool: Pool, id: number): Promise<void> {
  await exec(pool, `DELETE FROM llm_profiles WHERE id = $1`, [id]);
}

export type DeleteProfileResult =
  | { ok: true }
  | { ok: false; reason: "not_found" | "active" };

/** Deletes a non-active profile (mirrors db.DeleteProfile's active guard). */
export async function deleteProfileGuarded(pool: Pool, id: number): Promise<DeleteProfileResult> {
  return withTx(pool, async (tx) => {
    const row = await queryOne<{ is_default: boolean }>(
      tx,
      `SELECT is_default FROM llm_profiles WHERE id = $1 FOR UPDATE`,
      [id],
    );
    if (!row) return { ok: false as const, reason: "not_found" as const };
    if (row.is_default) return { ok: false as const, reason: "active" as const };
    await tx.query(`DELETE FROM llm_profiles WHERE id = $1`, [id]);
    return { ok: true as const };
  });
}

export type ActivateProfileResult =
  | { ok: true }
  | { ok: false; reason: "not_found" | "jev_judge_only" };

/** Activates a profile as the single default (mirrors db.SetActiveProfile). */
export async function activateProfile(pool: Pool, id: number): Promise<ActivateProfileResult> {
  return withTx(pool, async (tx) => {
    const row = await queryOne<{ format: LlmFormat }>(tx, `SELECT format FROM llm_profiles WHERE id = $1`, [id]);
    if (!row) return { ok: false as const, reason: "not_found" as const };
    if (row.format === "jev") return { ok: false as const, reason: "jev_judge_only" as const };
    await tx.query(`UPDATE llm_profiles SET is_default = false WHERE is_default AND id <> $1`, [id]);
    await tx.query(`UPDATE llm_profiles SET is_default = true WHERE id = $1`, [id]);
    return { ok: true as const };
  });
}

/** Sets exactly one default profile, clearing any previous default. */
export async function setDefaultLlmProfile(pool: Pool, id: number): Promise<void> {
  await withTx(pool, async (tx) => {
    await tx.query(`UPDATE llm_profiles SET is_default = false WHERE is_default AND id <> $1`, [id]);
    await tx.query(`UPDATE llm_profiles SET is_default = true WHERE id = $1`, [id]);
  });
}

// --- per-task ordered failover chain ---------------------------------------

export interface ChainEntry {
  profile: LlmProfile;
  position: number;
  status: "ready" | "quota_exhausted";
}

/** Loads a task's ordered failover chain (all entries, including quota-exhausted). */
export async function getTaskChain(pool: Pool, taskId: number): Promise<ChainEntry[]> {
  const rows = await query<LlmProfileRow & { position: number; chain_status: "ready" | "quota_exhausted" }>(
    pool,
    `SELECT ${PROFILE_COLS_P}, t.position, t.status AS chain_status
     FROM task_llm_profiles t JOIN llm_profiles p ON p.id = t.profile_id
     WHERE t.task_id = $1 ORDER BY t.position`,
    [taskId],
  );
  return rows.map((r) => ({ profile: mapProfile(r), position: r.position, status: r.chain_status }));
}

/** Replaces a task's chain with the given ordered profile ids. */
export async function setTaskChain(pool: Pool, taskId: number, profileIds: number[]): Promise<void> {
  await withTx(pool, async (tx) => {
    await tx.query(`DELETE FROM task_llm_profiles WHERE task_id = $1`, [taskId]);
    for (let i = 0; i < profileIds.length; i++) {
      await tx.query(
        `INSERT INTO task_llm_profiles(task_id, profile_id, position) VALUES ($1,$2,$3)
         ON CONFLICT (task_id, profile_id) DO UPDATE SET position = EXCLUDED.position`,
        [taskId, profileIds[i], i],
      );
    }
    await tx.query(`UPDATE tasks SET llm_chain_revision = llm_chain_revision + 1 WHERE id = $1`, [taskId]);
  });
}

/** Marks a chain entry quota-exhausted (skipped until the chain is reset). */
export async function markQuotaExhausted(taskId: number, profileId: number, err: string, pool: Pool): Promise<void> {
  await exec(
    pool,
    `UPDATE task_llm_profiles SET status = 'quota_exhausted', last_error = $3, exhausted_at = now()
     WHERE task_id = $1 AND profile_id = $2`,
    [taskId, profileId, cleanText(err)],
  );
}

/** Resets all chain entries to ready (clears quota-exhausted state). */
export async function resetTaskChain(pool: Pool, taskId: number): Promise<void> {
  await exec(
    pool,
    `UPDATE task_llm_profiles SET status = 'ready', last_error = NULL, exhausted_at = NULL WHERE task_id = $1`,
    [taskId],
  );
}
