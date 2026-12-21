import type { Pool } from "pg";
import { queryOne, toNum } from "../db/query.js";
import type { Task } from "../db/tasks.js";

/**
 * Token / turn budgets. A zero value means "no explicit cap"; a positive value
 * is shared across the whole root task tree (task budget) or across all runs of
 * one intent (intent budget). Budget usage is read from terminal result rows so
 * a restart does not reset what was already spent.
 */

export interface BudgetConfig {
  taskTokens: number;
  taskTurns: number;
  intentTokens: number;
  intentTurns: number;
}

export interface BudgetUsage {
  tokens: number;
  turns: number;
}

export interface SessionBudget {
  config: BudgetConfig;
  usage: BudgetUsage;
  intentUsage: BudgetUsage;
  /** Remaining caps; null means unlimited. */
  maxTokens: number | null;
  maxTurns: number | null;
  /** Set when a configured cap is already exhausted. */
  exhausted: string | null;
}

function envInt(env: NodeJS.ProcessEnv, name: string): number {
  const raw = env[name];
  if (raw === undefined || raw.trim() === "") return 0;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

export function budgetDefaults(env: NodeJS.ProcessEnv = process.env): BudgetConfig {
  return {
    taskTokens: envInt(env, "ARTEX_X_TASK_BUDGET_TOKENS"),
    taskTurns: envInt(env, "ARTEX_X_TASK_BUDGET_TURNS"),
    intentTokens: envInt(env, "ARTEX_X_INTENT_BUDGET_TOKENS"),
    intentTurns: envInt(env, "ARTEX_X_INTENT_BUDGET_TURNS"),
  };
}

export function budgetForTask(
  task: Pick<Task, "budgetTokens" | "budgetTurns" | "intentBudgetTokens" | "intentBudgetTurns">,
  env: NodeJS.ProcessEnv = process.env,
): BudgetConfig {
  const d = budgetDefaults(env);
  return {
    taskTokens: task.budgetTokens > 0 ? task.budgetTokens : d.taskTokens,
    taskTurns: task.budgetTurns > 0 ? task.budgetTurns : d.taskTurns,
    intentTokens: task.intentBudgetTokens > 0 ? task.intentBudgetTokens : d.intentTokens,
    intentTurns: task.intentBudgetTurns > 0 ? task.intentBudgetTurns : d.intentTurns,
  };
}

/** Pure remainder calculation; `intentUsage` is omitted for a planner run. */
export function remainingBudget(
  config: BudgetConfig,
  usage: BudgetUsage,
  intentUsage: BudgetUsage | null = null,
): Pick<SessionBudget, "maxTokens" | "maxTurns" | "exhausted"> {
  const caps: number[] = [];
  const turnCaps: number[] = [];

  if (config.taskTokens > 0) {
    const left = config.taskTokens - usage.tokens;
    if (left <= 0) {
      return { maxTokens: 0, maxTurns: 0, exhausted: `task token budget exhausted (${usage.tokens}/${config.taskTokens})` };
    }
    caps.push(left);
  }
  if (config.taskTurns > 0) {
    const left = config.taskTurns - usage.turns;
    if (left <= 0) {
      return { maxTokens: 0, maxTurns: 0, exhausted: `task turn budget exhausted (${usage.turns}/${config.taskTurns})` };
    }
    turnCaps.push(left);
  }
  if (intentUsage !== null) {
    if (config.intentTokens > 0) {
      const left = config.intentTokens - intentUsage.tokens;
      if (left <= 0) {
        return {
          maxTokens: 0,
          maxTurns: 0,
          exhausted: `intent token budget exhausted (${intentUsage.tokens}/${config.intentTokens})`,
        };
      }
      caps.push(left);
    }
    if (config.intentTurns > 0) {
      const left = config.intentTurns - intentUsage.turns;
      if (left <= 0) {
        return {
          maxTokens: 0,
          maxTurns: 0,
          exhausted: `intent turn budget exhausted (${intentUsage.turns}/${config.intentTurns})`,
        };
      }
      turnCaps.push(left);
    }
  }
  return {
    maxTokens: caps.length > 0 ? Math.min(...caps) : null,
    maxTurns: turnCaps.length > 0 ? Math.min(...turnCaps) : null,
    exhausted: null,
  };
}

export async function taskTreeBudgetUsage(pool: Pool, rootTaskId: number): Promise<BudgetUsage> {
  const row = await queryOne<{ tokens: string; turns: string }>(
    pool,
    `SELECT COALESCE(SUM(COALESCE(a.input_tokens,0)+COALESCE(a.output_tokens,0)),0)::text AS tokens,
            COALESCE(SUM(COALESCE((a.metadata->>'turns')::int,0)),0)::text AS turns
       FROM activity a
       JOIN tasks t ON t.exploration_id = a.exploration_id
      WHERE a.kind='result' AND (t.id=$1 OR t.root_task_id=$1)`,
    [rootTaskId],
  );
  return { tokens: toNum(row?.tokens), turns: toNum(row?.turns) };
}

export async function intentBudgetUsage(pool: Pool, explorationId: number, intentId: number): Promise<BudgetUsage> {
  const row = await queryOne<{ tokens: string; turns: string }>(
    pool,
    `SELECT COALESCE(SUM(COALESCE(input_tokens,0)+COALESCE(output_tokens,0)),0)::text AS tokens,
            COALESCE(SUM(COALESCE((metadata->>'turns')::int,0)),0)::text AS turns
       FROM activity
      WHERE kind='result' AND exploration_id=$1 AND node_id=$2`,
    [explorationId, intentId],
  );
  return { tokens: toNum(row?.tokens), turns: toNum(row?.turns) };
}

export async function sessionBudget(
  pool: Pool,
  task: Task,
  intentId?: number,
): Promise<SessionBudget> {
  const config = budgetForTask(task);
  const rootTaskId = task.rootTaskId ?? task.id;
  const usage = await taskTreeBudgetUsage(pool, rootTaskId);
  const intentUsage = intentId === undefined ? null : await intentBudgetUsage(pool, task.explorationId, intentId);
  return {
    config,
    usage,
    intentUsage: intentUsage ?? { tokens: 0, turns: 0 },
    ...remainingBudget(config, usage, intentUsage),
  };
}
