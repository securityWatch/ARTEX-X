import type { Pool } from "pg";
import { exec, query, queryOne, toNum } from "./query.js";

// Agent triggers repository (mirrors db/triggers.go AgentTrigger section). A
// trigger binds 1..6 event conditions (interval / finding / goal-met / task-timeout
// / tool-call / task-create) to a custom agent key. tool_names is stored as TEXT
// JSON (empty string when unset) and decoded on read.

export interface AgentTrigger {
  id: number;
  agentKey: string;
  enabled: boolean;
  intervalSec: number;
  onFinding: boolean;
  onGoalMet: boolean;
  onTaskTimeout: boolean;
  onToolCall: boolean;
  onTaskCreate: boolean;
  intervalMessage: string;
  findingMessage: string;
  goalMessage: string;
  taskTimeoutMessage: string;
  toolCallMessage: string;
  taskCreateMessage: string;
  toolNames: string[];
  lastFire: Date | null;
}

/** Trigger input minus server-managed id/lastFire. */
export type AgentTriggerInput = Omit<AgentTrigger, "id" | "lastFire">;

interface TriggerRow {
  id: string;
  agent_key: string;
  enabled: boolean;
  interval_sec: number;
  on_finding: boolean;
  on_goal_met: boolean;
  on_task_timeout: boolean;
  on_tool_call: boolean;
  on_task_create: boolean;
  interval_message: string;
  finding_message: string;
  goal_message: string;
  task_timeout_message: string;
  tool_call_message: string;
  task_create_message: string;
  tool_names: string;
  last_fire: Date | null;
}

const TRIGGER_COLS = `id, agent_key, enabled, interval_sec, on_finding, on_goal_met, on_task_timeout,
  on_tool_call, on_task_create, interval_message, finding_message, goal_message,
  task_timeout_message, tool_call_message, task_create_message, tool_names, last_fire`;

function marshalToolNames(names: string[]): string {
  if (!names || names.length === 0) return "";
  return JSON.stringify(names);
}

function mapTrigger(r: TriggerRow): AgentTrigger {
  let toolNames: string[] = [];
  if (r.tool_names) {
    try {
      const parsed = JSON.parse(r.tool_names);
      if (Array.isArray(parsed)) toolNames = parsed.map(String);
    } catch {
      toolNames = [];
    }
  }
  return {
    id: toNum(r.id),
    agentKey: r.agent_key,
    enabled: r.enabled,
    intervalSec: r.interval_sec,
    onFinding: r.on_finding,
    onGoalMet: r.on_goal_met,
    onTaskTimeout: r.on_task_timeout,
    onToolCall: r.on_tool_call,
    onTaskCreate: r.on_task_create,
    intervalMessage: r.interval_message,
    findingMessage: r.finding_message,
    goalMessage: r.goal_message,
    taskTimeoutMessage: r.task_timeout_message,
    toolCallMessage: r.tool_call_message,
    taskCreateMessage: r.task_create_message,
    toolNames,
    lastFire: r.last_fire,
  };
}

/** Inserts a trigger for the given agent key and returns the new row. */
export async function createTrigger(pool: Pool, input: AgentTriggerInput): Promise<AgentTrigger> {
  const row = await queryOne<TriggerRow>(
    pool,
    `INSERT INTO agent_triggers(agent_key, enabled, interval_sec, on_finding, on_goal_met, on_task_timeout,
       on_tool_call, on_task_create, interval_message, finding_message, goal_message,
       task_timeout_message, tool_call_message, task_create_message, tool_names)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING ${TRIGGER_COLS}`,
    [
      input.agentKey,
      input.enabled,
      input.intervalSec,
      input.onFinding,
      input.onGoalMet,
      input.onTaskTimeout,
      input.onToolCall,
      input.onTaskCreate,
      input.intervalMessage,
      input.findingMessage,
      input.goalMessage,
      input.taskTimeoutMessage,
      input.toolCallMessage,
      input.taskCreateMessage,
      marshalToolNames(input.toolNames),
    ],
  );
  if (!row) throw new Error("createTrigger: insert returned no row");
  return mapTrigger(row);
}

/** Updates a trigger's config fields (last_fire untouched). */
export async function updateTrigger(pool: Pool, id: number, input: AgentTriggerInput): Promise<void> {
  await exec(
    pool,
    `UPDATE agent_triggers SET enabled=$2, interval_sec=$3, on_finding=$4, on_goal_met=$5, on_task_timeout=$6,
       on_tool_call=$7, on_task_create=$8, interval_message=$9, finding_message=$10, goal_message=$11,
       task_timeout_message=$12, tool_call_message=$13, task_create_message=$14, tool_names=$15
     WHERE id=$1`,
    [
      id,
      input.enabled,
      input.intervalSec,
      input.onFinding,
      input.onGoalMet,
      input.onTaskTimeout,
      input.onToolCall,
      input.onTaskCreate,
      input.intervalMessage,
      input.findingMessage,
      input.goalMessage,
      input.taskTimeoutMessage,
      input.toolCallMessage,
      input.taskCreateMessage,
      marshalToolNames(input.toolNames),
    ],
  );
}

export async function deleteTrigger(pool: Pool, id: number): Promise<void> {
  await exec(pool, `DELETE FROM agent_triggers WHERE id=$1`, [id]);
}

/** An agent's triggers, ordered by id. */
export async function listTriggersFor(pool: Pool, agentKey: string): Promise<AgentTrigger[]> {
  const rows = await query<TriggerRow>(
    pool,
    `SELECT ${TRIGGER_COLS} FROM agent_triggers WHERE agent_key=$1 ORDER BY id`,
    [agentKey],
  );
  return rows.map(mapTrigger);
}

/** All enabled triggers (for the scheduler; consumed in a later milestone). */
export async function listEnabledTriggers(pool: Pool): Promise<AgentTrigger[]> {
  const rows = await query<TriggerRow>(pool, `SELECT ${TRIGGER_COLS} FROM agent_triggers WHERE enabled ORDER BY id`);
  return rows.map(mapTrigger);
}

/** Records an interval trigger's fire time (now). */
export async function touchTriggerFire(pool: Pool, id: number): Promise<void> {
  await exec(pool, `UPDATE agent_triggers SET last_fire=now() WHERE id=$1`, [id]);
}

/** Removes every trigger of an agent (custom agent delete). */
export async function deleteTriggersForAgent(pool: Pool, agentKey: string): Promise<void> {
  await exec(pool, `DELETE FROM agent_triggers WHERE agent_key=$1`, [agentKey]);
}
