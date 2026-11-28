import type { Queryable } from "./query.js";
import { query, queryOne, toNum } from "./query.js";

// Skill invocation ledger (mirrors db/skill_usage.go). One row per Skill() call,
// written from the Skill meta-tool's OnInvoke hook at runtime. This layer only
// covers the read aggregations the skills page consumes; the writer is wired in
// when the agent runtime binds the Skill tool (deferred). Rows deliberately
// outlive their task (no foreign keys), so deleting a task keeps its stats.

export interface SkillStat {
  skill: string;
  calls: number;
  tasks: number; // distinct tasks that loaded it (chat runs excluded)
  agents: string[]; // agent keys, comma-joined in SQL then split
  last_used: string | null;
}

export interface SkillCall {
  ts: string;
  agent_key: string;
  task_id: number;
  session_id: string;
  args_len: number;
}

function splitAgents(raw: unknown): string[] {
  const s = typeof raw === "string" ? raw : "";
  return s === "" ? [] : s.split(",");
}

function toIso(v: unknown): string | null {
  if (v === null || v === undefined) return null;
  if (v instanceof Date) return v.toISOString();
  const d = new Date(String(v));
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

/**
 * Aggregates the whole ledger grouped by skill, most-used first. Skills never
 * invoked are absent — callers merge against the on-disk list. Only resolved
 * calls count; misses are reported by missingSkillStats.
 *
 * NOTE: the reference merges archived-task aggregates here; that requires the
 * archive aggregator (not yet ported) and is deferred.
 */
export async function skillStats(pool: Queryable): Promise<SkillStat[]> {
  const rows = await query<Record<string, unknown>>(
    pool,
    `SELECT skill, COUNT(*) AS calls,
            COUNT(DISTINCT task_id) AS tasks,
            COALESCE(STRING_AGG(DISTINCT agent_key, ','), '') AS agents,
            MAX(ts) AS last_used
     FROM skill_usage
     WHERE found
     GROUP BY skill
     ORDER BY COUNT(*) DESC, skill`,
  );
  return rows.map((r) => ({
    skill: String(r.skill ?? ""),
    calls: toNum(r.calls),
    tasks: toNum(r.tasks),
    agents: splitAgents(r.agents),
    last_used: toIso(r.last_used),
  }));
}

/** Skill names agents asked for that do not exist, most-requested first. */
export async function missingSkillStats(pool: Queryable, limit: number): Promise<SkillStat[]> {
  if (limit <= 0 || limit > 200) limit = 20;
  const rows = await query<Record<string, unknown>>(
    pool,
    `SELECT skill, COUNT(*) AS calls,
            COALESCE(STRING_AGG(DISTINCT agent_key, ','), '') AS agents,
            MAX(ts) AS last_used
     FROM skill_usage
     WHERE NOT found
     GROUP BY skill
     ORDER BY COUNT(*) DESC, skill
     LIMIT $1`,
    [limit],
  );
  return rows.map((r) => ({
    skill: String(r.skill ?? ""),
    calls: toNum(r.calls),
    tasks: 0,
    agents: splitAgents(r.agents),
    last_used: toIso(r.last_used),
  }));
}

/** Most recent invocations of one skill, newest first (detail panel). */
export async function recentSkillCalls(pool: Queryable, skill: string, limit: number): Promise<SkillCall[]> {
  if (limit <= 0 || limit > 200) limit = 50;
  const rows = await query<Record<string, unknown>>(
    pool,
    `SELECT ts, COALESCE(agent_key,'') AS agent_key, COALESCE(task_id,0) AS task_id,
            COALESCE(session_id,'') AS session_id, args_len
     FROM skill_usage
     WHERE skill = $1 AND found
     ORDER BY ts DESC
     LIMIT $2`,
    [skill, limit],
  );
  return rows.map((r) => ({
    ts: toIso(r.ts) ?? "",
    agent_key: String(r.agent_key ?? ""),
    task_id: toNum(r.task_id),
    session_id: String(r.session_id ?? ""),
    args_len: toNum(r.args_len),
  }));
}

// Exported so the runtime writer (later milestone) can append ledger rows.
export interface SkillUsageInput {
  skill: string;
  agentKey: string;
  taskId: number;
  explorationId: number;
  intentId: number;
  sessionId: string;
  argsLen: number;
  found: boolean;
}

/** Appends one ledger row (best-effort at the call site). */
export async function insertSkillUsage(pool: Queryable, u: SkillUsageInput): Promise<void> {
  await queryOne(
    pool,
    `INSERT INTO skill_usage(skill, agent_key, task_id, exploration_id, intent_id, session_id, args_len, found)
     VALUES ($1, NULLIF($2,''), NULLIF($3,0), NULLIF($4,0), NULLIF($5,0), NULLIF($6,''), $7, $8)`,
    [u.skill, u.agentKey, u.taskId, u.explorationId, u.intentId, u.sessionId, u.argsLen, u.found],
  );
}
