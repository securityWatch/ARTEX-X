import type { Pool } from "pg";
import { exec, query, queryOne, toNum } from "./query.js";

// Built-in tool catalog + custom tools (mirrors db/tools.go). key + handler live
// in code; the row carries only the page-editable surface: description, parameter
// schema, agent binding, enabled flag, and (for custom tools) the exec spec. This
// milestone does NOT seed the catalog — routes operate over whatever rows exist
// (a fresh DB returns []) and the engine assembles tools at runtime.

export interface Tool {
  key: string;
  system: boolean;
  description: string;
  schema: unknown;
  agents: string[];
  enabled: boolean;
  kind: string; // builtin | command | script | http | shell
  exec: unknown;
  deferred: boolean;
  calls: number; // runtime ledger aggregate; not stored in tools
}

interface ToolRow {
  key: string;
  system: boolean;
  description: string;
  schema: unknown;
  agents: unknown;
  enabled: boolean;
  kind: string;
  exec: unknown;
  deferred: boolean;
}

const TOOL_COLS = `key, system, description, schema, agents, enabled, kind, exec, deferred`;

function mapTool(r: ToolRow): Tool {
  return {
    key: r.key,
    system: r.system,
    description: r.description,
    schema: r.schema ?? {},
    agents: Array.isArray(r.agents) ? r.agents.map(String) : [],
    enabled: r.enabled,
    kind: r.kind,
    exec: r.exec ?? {},
    deferred: r.deferred,
    calls: 0,
  };
}

/** Serializes a value for a jsonb parameter (pg infers jsonb from context). */
function json(v: unknown): string {
  return JSON.stringify(v ?? {});
}
function jsonArr(v: string[] | undefined): string {
  return JSON.stringify(v ?? []);
}

/** Inserts a built-in tool's code defaults ONCE (existing rows are never overwritten). */
export async function seedTool(pool: Pool, key: string, desc: string, schema: unknown, agents: string[]): Promise<void> {
  await exec(
    pool,
    `INSERT INTO tools(key, system, description, schema, agents, enabled)
     VALUES ($1, true, $2, $3, $4, true) ON CONFLICT (key) DO NOTHING`,
    [key, desc, json(schema), jsonArr(agents)],
  );
}

/** Overwrites a tool row with code-default values (explicit "reset"), keeping system=true. */
export async function upsertToolForce(pool: Pool, key: string, desc: string, schema: unknown, agents: string[]): Promise<void> {
  await exec(
    pool,
    `INSERT INTO tools(key, system, description, schema, agents, enabled)
     VALUES ($1, true, $2, $3, $4, true)
     ON CONFLICT (key) DO UPDATE SET description=EXCLUDED.description, schema=EXCLUDED.schema,
       agents=EXCLUDED.agents, enabled=true`,
    [key, desc, json(schema), jsonArr(agents)],
  );
}

export async function listTools(pool: Pool): Promise<Tool[]> {
  const rows = await query<ToolRow>(pool, `SELECT ${TOOL_COLS} FROM tools ORDER BY key`);
  return rows.map(mapTool);
}

export async function listCustomTools(pool: Pool): Promise<Tool[]> {
  const rows = await query<ToolRow>(pool, `SELECT ${TOOL_COLS} FROM tools WHERE system=false ORDER BY key`);
  return rows.map(mapTool);
}

export async function getTool(pool: Pool, key: string): Promise<Tool | null> {
  const row = await queryOne<ToolRow>(pool, `SELECT ${TOOL_COLS} FROM tools WHERE key=$1`, [key]);
  return row ? mapTool(row) : null;
}

/** Saves the page-editable fields of any tool (key is never changed). */
export async function updateTool(
  pool: Pool,
  key: string,
  desc: string,
  schema: unknown,
  agents: string[],
  enabled: boolean,
): Promise<void> {
  await exec(
    pool,
    `UPDATE tools SET description=$2, schema=$3, agents=$4, enabled=$5 WHERE key=$1`,
    [key, desc, json(schema), jsonArr(agents), enabled],
  );
}

export interface CustomToolInput {
  key: string;
  description: string;
  schema: unknown;
  agents: string[];
  enabled: boolean;
  kind: string;
  exec: unknown;
  deferred: boolean;
}

/** Inserts a user-defined tool (system=false). Fails on duplicate key. */
export async function createCustomTool(pool: Pool, t: CustomToolInput): Promise<void> {
  await exec(
    pool,
    `INSERT INTO tools(key, system, description, schema, agents, enabled, kind, exec, deferred)
     VALUES ($1, false, $2, $3, $4, $5, $6, $7, $8)`,
    [t.key, t.description, json(t.schema), jsonArr(t.agents), t.enabled, t.kind, json(t.exec), t.deferred],
  );
}

/** Updates a custom tool's editable fields (system=false only). */
export async function updateCustomTool(pool: Pool, t: CustomToolInput): Promise<void> {
  await exec(
    pool,
    `UPDATE tools SET description=$2, schema=$3, agents=$4, enabled=$5, kind=$6, exec=$7, deferred=$8
     WHERE key=$1 AND system=false`,
    [t.key, t.description, json(t.schema), jsonArr(t.agents), t.enabled, t.kind, json(t.exec), t.deferred],
  );
}

/** Removes a custom tool (system=false only). */
export async function deleteCustomTool(pool: Pool, key: string): Promise<void> {
  await exec(pool, `DELETE FROM tools WHERE key=$1 AND system=false`, [key]);
}

/** One tool invocation recorded into the tool_usage ledger. */
export interface ToolUsageRecord {
  toolKey: string;
  agentKey?: string | null;
  taskId?: number | null;
  explorationId?: number | null;
  intentId?: number | null;
  sessionId?: string | null;
}

/**
 * Appends a row to the tool_usage ledger for a single tool call (mirrors the
 * reference's per-invocation accounting that feeds the Tools page call counts).
 * Callers treat this as best-effort: a failure must never break the agent loop.
 */
export async function recordToolUsage(pool: Pool, r: ToolUsageRecord): Promise<void> {
  await exec(
    pool,
    `INSERT INTO tool_usage (tool_key, agent_key, task_id, exploration_id, intent_id, session_id)
     VALUES ($1,$2,$3,$4,$5,$6)`,
    [r.toolKey, r.agentKey ?? null, r.taskId ?? null, r.explorationId ?? null, r.intentId ?? null, r.sessionId ?? null],
  );
}

/** Per-tool call counts from the tool_usage ledger (best-effort decoration). */
export async function toolUsageCounts(pool: Pool): Promise<Map<string, number>> {
  const rows = await query<{ tool_key: string; n: string }>(
    pool,
    `SELECT tool_key, COUNT(*) AS n FROM tool_usage GROUP BY tool_key`,
  );
  const out = new Map<string, number>();
  for (const r of rows) out.set(r.tool_key, toNum(r.n));
  return out;
}
