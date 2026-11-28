import type { Pool, QueryResultRow } from "pg";
import { cleanText, exec, query, queryOne, toNum } from "./query.js";

// LLM call records (full request/response, gated debug feature) + the always-on
// llm_usage metering ledger (mirrors db/commands.go LLMRecord* and
// db/llm_usage.go). Both tables are created at runtime (not in schema.sql), so
// ensureLlmTables() runs the idempotent DDL once at startup.

const LLM_RECORDS_SCHEMA = `
CREATE TABLE IF NOT EXISTS llm_records (
    id            BIGSERIAL PRIMARY KEY,
    ts            TIMESTAMPTZ DEFAULT now(),
    model         TEXT,
    profile_name  TEXT,
    session_id    TEXT,
    task_id       TEXT,
    worker        TEXT,
    latency_ms    INTEGER,
    input_tokens  INTEGER,
    output_tokens INTEGER,
    cache_read    INTEGER,
    cache_write   INTEGER,
    status        TEXT,
    error         TEXT,
    request_body  TEXT,
    response_body TEXT,
    raw_request   TEXT,
    raw_response  TEXT
);
CREATE INDEX IF NOT EXISTS idx_llm_records_ts ON llm_records(ts);
CREATE INDEX IF NOT EXISTS idx_llm_records_session ON llm_records(session_id);
ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS task_id TEXT;
ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS worker TEXT;
ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS profile_name TEXT;
ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS raw_request TEXT;
ALTER TABLE llm_records ADD COLUMN IF NOT EXISTS raw_response TEXT;
`;

const LLM_USAGE_SCHEMA = `
CREATE TABLE IF NOT EXISTS llm_usage (
    id             BIGSERIAL PRIMARY KEY,
    ts             TIMESTAMPTZ NOT NULL DEFAULT now(),
    task_id        TEXT,
    exploration_id BIGINT,
    worker         TEXT,
    model          TEXT,
    profile_name   TEXT,
    latency_ms     INTEGER,
    input_tokens   INTEGER NOT NULL DEFAULT 0,
    output_tokens  INTEGER NOT NULL DEFAULT 0,
    cache_read     INTEGER NOT NULL DEFAULT 0,
    cache_write    INTEGER NOT NULL DEFAULT 0,
    status         TEXT
);
CREATE INDEX IF NOT EXISTS idx_llm_usage_task  ON llm_usage(task_id);
CREATE INDEX IF NOT EXISTS idx_llm_usage_model ON llm_usage(task_id, model);
CREATE INDEX IF NOT EXISTS idx_llm_usage_exp   ON llm_usage(exploration_id);
`;

/** Creates the runtime-managed llm_records + llm_usage tables (idempotent). */
export async function ensureLlmTables(pool: Pool): Promise<void> {
  await pool.query(LLM_RECORDS_SCHEMA);
  await pool.query(LLM_USAGE_SCHEMA);
}

// --- writers (mirror db/llm_usage.go InsertLLMUsage + db/commands.go InsertLLMRecord) ---

export interface LlmUsageInput {
  taskId: string;
  explorationId: number;
  worker: string;
  model: string;
  profileName: string;
  latencyMs: number;
  inputTokens: number;
  outputTokens: number;
  cacheRead: number;
  cacheWrite: number;
  status: string;
}

/**
 * Appends one row to the always-on llm_usage metering ledger. Best-effort: a lost
 * metering row must never break the LLM call, so callers swallow errors.
 */
export async function insertLlmUsage(pool: Pool, u: LlmUsageInput): Promise<void> {
  const expId = u.explorationId > 0 ? u.explorationId : null;
  await exec(
    pool,
    `INSERT INTO llm_usage(task_id, exploration_id, worker, model, profile_name, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status)
     VALUES (NULLIF($1,''),$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,$7,$8,$9,$10,$11)`,
    [
      u.taskId, expId, u.worker, u.model, u.profileName,
      u.latencyMs, u.inputTokens, u.outputTokens, u.cacheRead, u.cacheWrite, u.status,
    ],
  );
}

export interface LlmRecordInput {
  sessionId: string;
  taskId: string;
  worker: string;
  model: string;
  profileName: string;
  latencyMs: number;
  inputTokens: number;
  outputTokens: number;
  cacheRead: number;
  cacheWrite: number;
  status: string;
  error: string;
  requestBody: string;
  responseBody: string;
  rawRequest: string;
  rawResponse: string;
}

/** Stores one full LLM call record (gated debug feature). Best-effort. */
export async function insertLlmRecord(pool: Pool, r: LlmRecordInput): Promise<void> {
  await exec(
    pool,
    `INSERT INTO llm_records(model, profile_name, session_id, task_id, worker, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status, error, request_body, response_body, raw_request, raw_response)
     VALUES (NULLIF($1,''),NULLIF($2,''),NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,$7,$8,$9,$10,$11,NULLIF($12,''),NULLIF($13,''),NULLIF($14,''),NULLIF($15,''),NULLIF($16,''))`,
    [
      r.model, r.profileName, r.sessionId, r.taskId, r.worker,
      r.latencyMs, r.inputTokens, r.outputTokens, r.cacheRead, r.cacheWrite, r.status, r.error,
      cleanText(r.requestBody), cleanText(r.responseBody), cleanText(r.rawRequest), cleanText(r.rawResponse),
    ],
  );
}

export interface LlmRecord {
  id: number;
  ts: Date;
  model: string;
  profileName: string;
  sessionId: string;
  taskId: string;
  worker: string;
  latencyMs: number;
  inputTokens: number;
  outputTokens: number;
  cacheRead: number;
  cacheWrite: number;
  status: string;
  error: string;
  requestBody: string;
  responseBody: string;
  rawRequest: string;
  rawResponse: string;
}

interface LlmRecordRow extends QueryResultRow {
  id: string;
  ts: Date;
  model: string;
  profile_name: string;
  session_id: string;
  task_id: string;
  worker: string;
  latency_ms: number;
  input_tokens: number;
  output_tokens: number;
  cache_read: number;
  cache_write: number;
  status: string;
  error: string;
  request_body?: string | null;
  response_body?: string | null;
  raw_request?: string | null;
  raw_response?: string | null;
}

function mapRecord(r: LlmRecordRow): LlmRecord {
  return {
    id: toNum(r.id),
    ts: r.ts,
    model: r.model,
    profileName: r.profile_name,
    sessionId: r.session_id,
    taskId: r.task_id,
    worker: r.worker,
    latencyMs: r.latency_ms,
    inputTokens: r.input_tokens,
    outputTokens: r.output_tokens,
    cacheRead: r.cache_read,
    cacheWrite: r.cache_write,
    status: r.status,
    error: r.error,
    requestBody: r.request_body ?? "",
    responseBody: r.response_body ?? "",
    rawRequest: r.raw_request ?? "",
    rawResponse: r.raw_response ?? "",
  };
}

const LIST_COLS = `id, ts, COALESCE(model,'') AS model, COALESCE(profile_name,'') AS profile_name,
  COALESCE(session_id,'') AS session_id, COALESCE(task_id,'') AS task_id, COALESCE(worker,'') AS worker,
  COALESCE(latency_ms,0) AS latency_ms, COALESCE(input_tokens,0) AS input_tokens,
  COALESCE(output_tokens,0) AS output_tokens, COALESCE(cache_read,0) AS cache_read,
  COALESCE(cache_write,0) AS cache_write, COALESCE(status,'') AS status, COALESCE(error,'') AS error`;

export interface RecordFilter {
  model?: string;
  session?: string;
  task?: string;
  page?: number;
  size?: number;
}

export async function listLlmRecords(pool: Pool, filter: RecordFilter = {}): Promise<{ records: LlmRecord[]; total: number }> {
  const where: string[] = ["true"];
  const params: unknown[] = [];
  if (filter.model) {
    params.push(filter.model);
    where.push(`model = $${params.length}`);
  }
  if (filter.session) {
    params.push("%" + filter.session + "%");
    where.push(`session_id ILIKE $${params.length}`);
  }
  if (filter.task) {
    params.push(filter.task);
    where.push(`COALESCE(task_id,'') = $${params.length}`);
  }
  const whereSql = "WHERE " + where.join(" AND ");
  const size = filter.size && filter.size > 0 ? filter.size : 50;
  const page = filter.page && filter.page > 0 ? filter.page : 0;
  const totalRow = await queryOne<{ c: string }>(pool, `SELECT COUNT(*) AS c FROM llm_records ${whereSql}`, params);
  const rows = await query<LlmRecordRow>(
    pool,
    `SELECT ${LIST_COLS} FROM llm_records ${whereSql} ORDER BY id DESC LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
    [...params, size, page * size],
  );
  return { records: rows.map(mapRecord), total: toNum(totalRow?.c) };
}

export async function getLlmRecord(pool: Pool, id: number): Promise<LlmRecord | null> {
  const row = await queryOne<LlmRecordRow>(
    pool,
    `SELECT ${LIST_COLS}, request_body, response_body, raw_request, raw_response FROM llm_records WHERE id = $1`,
    [id],
  );
  return row ? mapRecord(row) : null;
}

export interface LlmTaskCount {
  taskId: string;
  count: number;
}

export async function listLlmTasks(pool: Pool): Promise<LlmTaskCount[]> {
  const rows = await query<{ task_id: string; n: string }>(
    pool,
    `SELECT task_id, COUNT(*) AS n FROM llm_records WHERE COALESCE(task_id,'') <> ''
     GROUP BY task_id ORDER BY MAX(id) DESC`,
  );
  return rows.map((r) => ({ taskId: r.task_id, count: toNum(r.n) }));
}

export async function deleteLlmRecordsByTask(pool: Pool, task: string): Promise<number> {
  return exec(pool, `DELETE FROM llm_records WHERE COALESCE(task_id,'') = $1`, [task]);
}

// --- usage aggregates (llm_usage ledger) ----------------------------------

export interface ModelTokenStat {
  model: string;
  calls: number;
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheWriteTokens: number;
}

export async function tokenByModel(pool: Pool, taskId: string): Promise<ModelTokenStat[]> {
  const rows = await query<{ model: string; calls: string; inp: string; out: string; cr: string; cw: string }>(
    pool,
    `SELECT COALESCE(NULLIF(model,''),'(unknown)') AS model, COUNT(*) AS calls,
            COALESCE(SUM(input_tokens),0) AS inp, COALESCE(SUM(output_tokens),0) AS out,
            COALESCE(SUM(cache_read),0) AS cr, COALESCE(SUM(cache_write),0) AS cw
     FROM llm_usage WHERE COALESCE(task_id,'') = $1
     GROUP BY 1 ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC, model`,
    [taskId],
  );
  return rows.map((r) => ({
    model: r.model,
    calls: toNum(r.calls),
    inputTokens: toNum(r.inp),
    outputTokens: toNum(r.out),
    cacheReadTokens: toNum(r.cr),
    cacheWriteTokens: toNum(r.cw),
  }));
}

export interface ProfileUsage {
  profileName: string;
  calls: number;
  tasks: number;
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheWriteTokens: number;
}

export async function usageByProfile(pool: Pool): Promise<ProfileUsage[]> {
  const rows = await query<{ profile_name: string; calls: string; tasks: string; inp: string; out: string; cr: string; cw: string }>(
    pool,
    `SELECT COALESCE(profile_name,'') AS profile_name, COUNT(*) AS calls,
            COUNT(DISTINCT task_id) AS tasks,
            COALESCE(SUM(input_tokens),0) AS inp, COALESCE(SUM(output_tokens),0) AS out,
            COALESCE(SUM(cache_read),0) AS cr, COALESCE(SUM(cache_write),0) AS cw
     FROM llm_usage GROUP BY profile_name
     ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC`,
  );
  return rows.map((r) => ({
    profileName: r.profile_name,
    calls: toNum(r.calls),
    tasks: toNum(r.tasks),
    inputTokens: toNum(r.inp),
    outputTokens: toNum(r.out),
    cacheReadTokens: toNum(r.cr),
    cacheWriteTokens: toNum(r.cw),
  }));
}

export interface ProfileDayUsage {
  profileName: string;
  date: string;
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
}

export async function usageDaily(pool: Pool, days: number): Promise<ProfileDayUsage[]> {
  const d = days > 0 ? days : 365;
  const rows = await query<{ profile_name: string; day: string; inp: string; out: string; cr: string }>(
    pool,
    `SELECT COALESCE(profile_name,'') AS profile_name,
            to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
            COALESCE(SUM(input_tokens),0) AS inp, COALESCE(SUM(output_tokens),0) AS out,
            COALESCE(SUM(cache_read),0) AS cr
     FROM llm_usage WHERE ts >= now() - ($1 * interval '1 day')
     GROUP BY profile_name, day ORDER BY day`,
    [d],
  );
  return rows.map((r) => ({
    profileName: r.profile_name,
    date: r.day,
    inputTokens: toNum(r.inp),
    outputTokens: toNum(r.out),
    cacheReadTokens: toNum(r.cr),
  }));
}

// --- intercept fallback-judge spend (worker='judge' ledger rows) -----------

export interface JudgeDayUsage {
  date: string; // YYYY-MM-DD (UTC)
  calls: number;
  input_tokens: number;
  output_tokens: number;
}

export interface JudgeUsageStat {
  calls: number;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
  daily: JudgeDayUsage[];
}

/** Returns the fallback judge's all-time spend + a per-day series (mirrors db.JudgeUsageStats). */
export async function judgeUsageStats(pool: Pool, days: number): Promise<JudgeUsageStat> {
  const d = days > 0 ? days : 30;
  const tot = await queryOne<{ c: string; inp: string; out: string; cr: string; cw: string }>(
    pool,
    `SELECT COUNT(*) AS c, COALESCE(SUM(input_tokens),0) AS inp, COALESCE(SUM(output_tokens),0) AS out,
            COALESCE(SUM(cache_read),0) AS cr, COALESCE(SUM(cache_write),0) AS cw
     FROM llm_usage WHERE worker = 'judge'`,
  );
  const rows = await query<{ day: string; c: string; inp: string; out: string }>(
    pool,
    `SELECT to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
            COUNT(*) AS c, COALESCE(SUM(input_tokens),0) AS inp, COALESCE(SUM(output_tokens),0) AS out
     FROM llm_usage
     WHERE worker = 'judge' AND ts >= now() - ($1 * interval '1 day')
     GROUP BY day ORDER BY day`,
    [d],
  );
  return {
    calls: toNum(tot?.c),
    input_tokens: toNum(tot?.inp),
    output_tokens: toNum(tot?.out),
    cache_read_tokens: toNum(tot?.cr),
    cache_write_tokens: toNum(tot?.cw),
    daily: rows.map((r) => ({ date: r.day, calls: toNum(r.c), input_tokens: toNum(r.inp), output_tokens: toNum(r.out) })),
  };
}

// --- token charts (activity-based daily + per-conversation) ---------------

export interface DailyTokenBucket {
  day: string;
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
}

export async function dailyTokenStats(pool: Pool, days: number): Promise<DailyTokenBucket[]> {
  const d = days > 0 ? days : 30;
  const rows = await query<{ day: string; inp: string; out: string; cr: string }>(
    pool,
    `SELECT to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
            COALESCE(SUM(input_tokens),0) AS inp, COALESCE(SUM(output_tokens),0) AS out,
            COALESCE(SUM(cache_read_tokens),0) AS cr
     FROM activity WHERE kind='result' AND created_at >= now() - ($1 * interval '1 day')
     GROUP BY day ORDER BY day`,
    [d],
  );
  return rows.map((r) => ({
    day: r.day,
    inputTokens: toNum(r.inp),
    outputTokens: toNum(r.out),
    cacheReadTokens: toNum(r.cr),
  }));
}

export interface ConvTokenSummary {
  llmProfileId: number | null;
  createdAt: Date;
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheWriteTokens: number;
}

export async function conversationTokens(pool: Pool): Promise<ConvTokenSummary[]> {
  const rows = await query<{ llm_profile_id: string | null; created_at: Date; inp: string; out: string; cr: string; cw: string }>(
    pool,
    `SELECT c.llm_profile_id, c.created_at,
            COALESCE(SUM(a.input_tokens),0) AS inp, COALESCE(SUM(a.output_tokens),0) AS out,
            COALESCE(SUM(a.cache_read_tokens),0) AS cr, COALESCE(SUM(a.cache_write_tokens),0) AS cw
     FROM conversation_activities a JOIN conversations c ON c.id = a.conversation_id
     GROUP BY c.id, c.llm_profile_id, c.created_at ORDER BY c.created_at DESC`,
  );
  return rows.map((r) => ({
    llmProfileId: r.llm_profile_id === null ? null : toNum(r.llm_profile_id),
    createdAt: r.created_at,
    inputTokens: toNum(r.inp),
    outputTokens: toNum(r.out),
    cacheReadTokens: toNum(r.cr),
    cacheWriteTokens: toNum(r.cw),
  }));
}
