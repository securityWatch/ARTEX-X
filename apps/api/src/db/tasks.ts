import type { Pool, QueryResultRow } from "pg";
import { cleanText, exec, query, queryOne, toNum, withTx } from "./query.js";

// Task repository (mirrors db/task_*.go). Tasks own an exploration_id (the
// reasoning graph) and carry lifecycle, LLM chain, and scheduling state.

export type TaskStatus = "created" | "running" | "paused" | "queued" | "done" | "failed" | "timeout";
export type TaskKind = "root" | "child" | "pivot";

export interface Task {
  id: number;
  name: string;
  categoryId: number | null;
  description: string;
  goal: string;
  explorationId: number;
  status: TaskStatus;
  paused: boolean;
  pauseReason: string;
  queued: boolean;
  queuedAt: Date | null;
  queueMode: string;
  llmProfileId: number | null;
  activeLlmProfileId: number | null;
  llmChainRevision: number;
  companyId: number | null;
  parentRef: string | null;
  parentTaskId: number | null;
  rootTaskId: number | null;
  taskKind: TaskKind;
  taskDepth: number;
  timeoutSeconds: number;
  budgetTokens: number;
  budgetTurns: number;
  intentBudgetTokens: number;
  intentBudgetTurns: number;
  stopReason: string;
  planHeartbeatSeconds: number;
  coverageEnabled: boolean;
  workerCount: number;
  shareGlobalAssets: boolean;
  remark: string;
  pinnedAt: Date | null;
  firstRunAt: Date | null;
  deadlineAt: Date | null;
  activeRunSeconds: number;
  runSegmentStartedAt: Date | null;
  archivedAt: Date | null;
  deletedAt: Date | null;
  completedAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

interface TaskRow extends QueryResultRow {
  id: string;
  name: string;
  category_id: string | null;
  description: string;
  goal: string;
  exploration_id: string;
  status: TaskStatus;
  paused: boolean;
  pause_reason: string;
  queued: boolean;
  queued_at: Date | null;
  queue_mode: string;
  llm_profile_id: string | null;
  active_llm_profile_id: string | null;
  llm_chain_revision: string;
  company_id: string | null;
  parent_ref: string | null;
  parent_task_id: string | null;
  root_task_id: string | null;
  task_kind: TaskKind;
  task_depth: number;
  timeout_seconds: number;
  budget_tokens: number;
  budget_turns: number;
  intent_budget_tokens: number;
  intent_budget_turns: number;
  stop_reason: string;
  plan_heartbeat_seconds: number;
  coverage_enabled: boolean;
  worker_count: number;
  share_global_assets: boolean;
  remark: string;
  pinned_at: Date | null;
  first_run_at: Date | null;
  deadline_at: Date | null;
  active_run_seconds: string;
  run_segment_started_at: Date | null;
  archived_at: Date | null;
  deleted_at: Date | null;
  completed_at: Date | null;
  created_at: Date;
  updated_at: Date;
}

const TASK_COLS = `id, name, category_id, description, goal, exploration_id, status, paused, pause_reason,
  queued, queued_at, queue_mode, llm_profile_id, active_llm_profile_id, llm_chain_revision, company_id,
  parent_ref, parent_task_id, root_task_id, task_kind, task_depth, timeout_seconds, stop_reason, plan_heartbeat_seconds,
  budget_tokens, budget_turns, intent_budget_tokens, intent_budget_turns,
  coverage_enabled, worker_count,
  share_global_assets, remark, pinned_at, first_run_at, deadline_at, active_run_seconds,
  run_segment_started_at, archived_at, deleted_at, completed_at, created_at, updated_at`;

function nullableNum(v: string | null): number | null {
  return v === null ? null : toNum(v);
}

export function mapTask(r: TaskRow): Task {
  return {
    id: toNum(r.id),
    name: r.name,
    categoryId: nullableNum(r.category_id),
    description: r.description,
    goal: r.goal,
    explorationId: toNum(r.exploration_id),
    status: r.status,
    paused: r.paused,
    pauseReason: r.pause_reason,
    queued: r.queued,
    queuedAt: r.queued_at,
    queueMode: r.queue_mode,
    llmProfileId: nullableNum(r.llm_profile_id),
    activeLlmProfileId: nullableNum(r.active_llm_profile_id),
    llmChainRevision: toNum(r.llm_chain_revision),
    companyId: nullableNum(r.company_id),
    parentRef: r.parent_ref,
    parentTaskId: nullableNum(r.parent_task_id),
    rootTaskId: nullableNum(r.root_task_id),
    taskKind: r.task_kind ?? "root",
    taskDepth: r.task_depth ?? 1,
    timeoutSeconds: r.timeout_seconds,
    budgetTokens: r.budget_tokens ?? 0,
    budgetTurns: r.budget_turns ?? 0,
    intentBudgetTokens: r.intent_budget_tokens ?? 0,
    intentBudgetTurns: r.intent_budget_turns ?? 0,
    stopReason: r.stop_reason,
    planHeartbeatSeconds: r.plan_heartbeat_seconds,
    coverageEnabled: r.coverage_enabled,
    workerCount: r.worker_count,
    shareGlobalAssets: r.share_global_assets,
    remark: r.remark,
    pinnedAt: r.pinned_at,
    firstRunAt: r.first_run_at,
    deadlineAt: r.deadline_at,
    activeRunSeconds: toNum(r.active_run_seconds),
    runSegmentStartedAt: r.run_segment_started_at,
    archivedAt: r.archived_at,
    deletedAt: r.deleted_at,
    completedAt: r.completed_at,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

export interface CreateTaskInput {
  name?: string;
  description: string;
  goal: string;
  explorationId: number;
  categoryId?: number | null;
  companyId?: number | null;
  parentTaskId?: number | null;
  rootTaskId?: number | null;
  taskKind?: TaskKind;
  taskDepth?: number;
  llmProfileId?: number | null;
  workerCount?: number;
  timeoutSeconds?: number;
  budgetTokens?: number;
  budgetTurns?: number;
  intentBudgetTokens?: number;
  intentBudgetTurns?: number;
  coverageEnabled?: boolean;
  planHeartbeatSeconds?: number;
  shareGlobalAssets?: boolean;
  remark?: string;
  paused?: boolean;
}

/** Inserts a task row bound to an existing exploration. */
export async function createTask(pool: Pool, input: CreateTaskInput): Promise<Task> {
  const row = await queryOne<TaskRow>(
    pool,
    `INSERT INTO tasks(name, description, goal, exploration_id, category_id, company_id, llm_profile_id,
        worker_count, timeout_seconds, coverage_enabled, plan_heartbeat_seconds, share_global_assets, remark, paused,
        parent_ref, parent_task_id, root_task_id, task_kind, task_depth,
        budget_tokens, budget_turns, intent_budget_tokens, intent_budget_turns)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23)
     RETURNING ${TASK_COLS}`,
    [
      cleanText(input.name ?? ""),
      cleanText(input.description),
      cleanText(input.goal),
      input.explorationId,
      input.categoryId ?? null,
      input.companyId ?? null,
      input.llmProfileId ?? null,
      input.workerCount ?? 0,
      input.timeoutSeconds ?? 0,
      input.coverageEnabled ?? true,
      input.planHeartbeatSeconds ?? 300,
      input.shareGlobalAssets ?? false,
      cleanText(input.remark ?? ""),
      input.paused ?? false,
      input.parentTaskId ? String(input.parentTaskId) : null,
      input.parentTaskId ?? null,
      input.rootTaskId ?? null,
      input.taskKind ?? (input.parentTaskId ? "child" : "root"),
      input.taskDepth ?? 1,
      input.budgetTokens ?? 0,
      input.budgetTurns ?? 0,
      input.intentBudgetTokens ?? 0,
      input.intentBudgetTurns ?? 0,
    ],
  );
  const task = mapTask(row!);
  if (task.rootTaskId === null) {
    await exec(pool, `UPDATE tasks SET root_task_id = $1 WHERE id = $1`, [task.id]);
    task.rootTaskId = task.id;
  }
  return task;
}

export type CreateTaskWithExplorationInput = Omit<CreateTaskInput, "explorationId">;

/**
 * Creates an exploration (with its origin fact) and a task bound to it in one
 * transaction, mirroring db/tasks.go CreateTaskWithOptions. The origin fact is
 * the exploration graph root every intent traces its lineage to.
 */
export async function createTaskWithExploration(
  pool: Pool,
  input: CreateTaskWithExplorationInput,
): Promise<Task> {
  return withTx(pool, async (tx) => {
    const expRow = await queryOne<{ id: string }>(
      tx,
      `INSERT INTO explorations(description, goal) VALUES ($1,$2) RETURNING id`,
      [cleanText(input.description), cleanText(input.goal)],
    );
    const explorationId = toNum(expRow?.id);
    const originPayload = JSON.stringify({
      summary: "任务起点：" + input.description + "；目标：" + input.goal,
      description: cleanText(input.description),
      goal: cleanText(input.goal),
    });
    await exec(
      tx,
      `INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
       VALUES ($1, 'fact', $2::jsonb, 0, 'origin', 'system')`,
      [explorationId, originPayload],
    );
    const row = await queryOne<TaskRow>(
      tx,
      `INSERT INTO tasks(name, description, goal, exploration_id, category_id, company_id, llm_profile_id,
          worker_count, timeout_seconds, coverage_enabled, plan_heartbeat_seconds, share_global_assets, remark, paused,
          parent_ref, parent_task_id, root_task_id, task_kind, task_depth,
          budget_tokens, budget_turns, intent_budget_tokens, intent_budget_turns)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23)
       RETURNING ${TASK_COLS}`,
      [
        cleanText(input.name ?? ""),
        cleanText(input.description),
        cleanText(input.goal),
        explorationId,
        input.categoryId ?? null,
        input.companyId ?? null,
        input.llmProfileId ?? null,
        input.workerCount ?? 0,
        input.timeoutSeconds ?? 0,
        input.coverageEnabled ?? true,
        input.planHeartbeatSeconds ?? 300,
        input.shareGlobalAssets ?? false,
        cleanText(input.remark ?? ""),
        input.paused ?? false,
        input.parentTaskId ? String(input.parentTaskId) : null,
        input.parentTaskId ?? null,
        input.rootTaskId ?? null,
        input.taskKind ?? (input.parentTaskId ? "child" : "root"),
        input.taskDepth ?? 1,
        input.budgetTokens ?? 0,
        input.budgetTurns ?? 0,
        input.intentBudgetTokens ?? 0,
        input.intentBudgetTurns ?? 0,
      ],
    );
    const task = mapTask(row!);
    if (task.rootTaskId === null) {
      await exec(tx, `UPDATE tasks SET root_task_id = $1 WHERE id = $1`, [task.id]);
      task.rootTaskId = task.id;
    }
    return task;
  });
}

/** Returns a live (not soft-deleted) task, or null. */
export async function getTask(pool: Pool, id: number): Promise<Task | null> {
  const row = await queryOne<TaskRow>(
    pool,
    `SELECT ${TASK_COLS} FROM tasks WHERE id = $1 AND deleted_at IS NULL`,
    [id],
  );
  return row ? mapTask(row) : null;
}

/** Returns a task including soft-deleted rows (for internal/runtime lookups). */
export async function getTaskAny(pool: Pool, id: number): Promise<Task | null> {
  const row = await queryOne<TaskRow>(pool, `SELECT ${TASK_COLS} FROM tasks WHERE id = $1`, [id]);
  return row ? mapTask(row) : null;
}

/** Returns `id` plus every live descendant task (recursive parent_task_id walk). */
export async function taskDescendantIds(pool: Pool, id: number): Promise<number[]> {
  const rows = await query<{ id: string }>(
    pool,
    `WITH RECURSIVE task_tree AS (
       SELECT id FROM tasks WHERE id = $1 AND deleted_at IS NULL
       UNION ALL
       SELECT child.id
         FROM tasks child
         JOIN task_tree parent ON child.parent_task_id = parent.id
        WHERE child.deleted_at IS NULL
     )
     SELECT id FROM task_tree`,
    [id],
  );
  return rows.map((r) => toNum(r.id));
}

/** 1-based depth (root=1). Uses the stored task_depth first. */
export async function taskDepth(pool: Pool, id: number): Promise<number> {
  const row = await queryOne<{ task_depth: number }>(
    pool,
    `SELECT task_depth FROM tasks WHERE id = $1 AND deleted_at IS NULL`,
    [id],
  );
  return row?.task_depth ?? 0;
}

/** Whether a task has any live child (port child or pivot). */
export async function hasChildTasks(pool: Pool, id: number): Promise<boolean> {
  const row = await queryOne<{ exists: boolean }>(
    pool,
    `SELECT EXISTS(SELECT 1 FROM tasks WHERE parent_task_id = $1 AND deleted_at IS NULL) AS exists`,
    [id],
  );
  return !!row?.exists;
}

/** Whether a task has a live child still doing work. */
export async function hasActiveChildTasks(pool: Pool, id: number): Promise<boolean> {
  const row = await queryOne<{ exists: boolean }>(
    pool,
    `SELECT EXISTS(
       SELECT 1 FROM tasks
        WHERE parent_task_id = $1 AND deleted_at IS NULL
          AND status IN ('created','running','paused','queued')
     ) AS exists`,
    [id],
  );
  return !!row?.exists;
}

/**
 * Task ids whose data is visible from `task`. Root tasks do not see pivot-task
 * findings/traffic (pivots are reachable only through their reporting child);
 * children see their own pivots.
 */
export async function taskVisibleIds(pool: Pool, task: Task, includeDescendants: boolean): Promise<number[]> {
  if (!includeDescendants) return [task.id];
  const ids = await taskDescendantIds(pool, task.id);
  if (task.parentTaskId !== null) return ids;
  const rows = await query<{ id: string }>(
    pool,
    `SELECT id FROM tasks WHERE id = ANY($1::bigint[]) AND task_kind <> 'pivot'`,
    [ids],
  );
  return rows.map((r) => toNum(r.id));
}

/** Loads many live tasks by id (order not preserved). */
export async function listTasksByIds(pool: Pool, ids: number[]): Promise<Task[]> {
  if (ids.length === 0) return [];
  const rows = await query<TaskRow>(
    pool,
    `SELECT ${TASK_COLS} FROM tasks WHERE id = ANY($1::bigint[]) AND deleted_at IS NULL`,
    [ids],
  );
  return rows.map(mapTask);
}

/**
 * Tasks that were live when the previous process exited. A graceful shutdown
 * parks an engine as paused with reason "shutdown"; a crash leaves status
 * "running". Manual pauses are deliberately not resumed.
 */
export async function listResumableTasks(pool: Pool): Promise<Task[]> {
  const rows = await query<TaskRow>(
    pool,
    `SELECT ${TASK_COLS} FROM tasks
      WHERE deleted_at IS NULL
        AND archived_at IS NULL
        AND (
          status = 'running'
          OR (status = 'paused' AND pause_reason IN ('shutdown','service_restart'))
        )
      ORDER BY id`,
  );
  return rows.map(mapTask);
}

/**
 * Copies the parent's operation constraints and authorized scope into a newly
 * created child. This is a creation-time snapshot: later parent edits are not
 * propagated yet, but the child never starts with a wider context than its
 * parent and can only add stricter local rules.
 */
export async function inheritTaskContext(pool: Pool, childTaskId: number, parentTaskId: number): Promise<void> {
  // Constraints are read live from the ancestor chain (listEffectiveConstraints),
  // so no copy is made here — copying would duplicate parent rules on every edit.
  await exec(
    pool,
    `INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, source, reason)
     SELECT $1, kind, company_id, domain, net, value, 'auto', 'inherited from parent task #' || $2::bigint::text
       FROM task_scope WHERE task_id = $2::bigint
     ON CONFLICT DO NOTHING`,
    [childTaskId, parentTaskId],
  );
}

/** Finds the task that owns an exploration (exploration_id is UNIQUE). */
export async function getTaskByExploration(pool: Pool, explorationId: number): Promise<Task | null> {
  const row = await queryOne<TaskRow>(
    pool,
    `SELECT ${TASK_COLS} FROM tasks WHERE exploration_id = $1`,
    [explorationId],
  );
  return row ? mapTask(row) : null;
}

export interface ListTasksFilter {
  status?: TaskStatus;
  includeArchived?: boolean;
  includeDeleted?: boolean;
  limit?: number;
  offset?: number;
}

/** Lists tasks (newest first) with optional status/archive filters. */
export async function listTasks(pool: Pool, filter: ListTasksFilter = {}): Promise<Task[]> {
  const where: string[] = [];
  const params: unknown[] = [];
  if (!filter.includeDeleted) where.push("deleted_at IS NULL");
  if (!filter.includeArchived) where.push("archived_at IS NULL");
  if (filter.status) {
    params.push(filter.status);
    where.push(`status = $${params.length}`);
  }
  const limit = filter.limit ?? 100;
  params.push(limit);
  const limitIdx = params.length;
  params.push(filter.offset ?? 0);
  const offsetIdx = params.length;
  const sql = `SELECT ${TASK_COLS} FROM tasks ${where.length ? "WHERE " + where.join(" AND ") : ""}
    ORDER BY pinned_at DESC NULLS LAST, created_at DESC LIMIT $${limitIdx} OFFSET $${offsetIdx}`;
  const rows = await query<TaskRow>(pool, sql, params);
  return rows.map(mapTask);
}

// TaskFacets — per-task derived counters the list/detail UI shows (goal progress,
// live workers, registered findings by severity). Mirrors the GoalsTotal/GoalsMet/
// InFlight/Findings fields of server/dto.go TaskDTO, which the reference fills from
// the reasoning graph + findings table rather than the tasks row itself.
export interface TaskFacets {
  goalsTotal: number;
  goalsMet: number;
  inFlight: number;
  findings: { critical: number; high: number; medium: number; low: number };
}

/** Batched derived counters for a set of tasks, keyed by task.id. */
export async function taskFacets(pool: Pool, tasks: Task[]): Promise<Map<number, TaskFacets>> {
  const out = new Map<number, TaskFacets>();
  if (tasks.length === 0) return out;
  for (const t of tasks) {
    out.set(t.id, { goalsTotal: 0, goalsMet: 0, inFlight: 0, findings: { critical: 0, high: 0, medium: 0, low: 0 } });
  }

  const expIds = [...new Set(tasks.map((t) => t.explorationId))];
  const nodeRows = await query<{ exploration_id: string; goals_total: string; goals_met: string; in_flight: string }>(
    pool,
    `SELECT exploration_id,
            count(*) FILTER (WHERE kind = 'goal') AS goals_total,
            count(*) FILTER (WHERE kind = 'goal' AND state = 'met') AS goals_met,
            count(*) FILTER (WHERE kind = 'intent' AND state = 'running') AS in_flight
       FROM exploration_nodes
      WHERE exploration_id = ANY($1::bigint[])
      GROUP BY exploration_id`,
    [expIds],
  );
  const byExp = new Map<number, { goalsTotal: number; goalsMet: number; inFlight: number }>();
  for (const r of nodeRows) {
    byExp.set(toNum(r.exploration_id), {
      goalsTotal: toNum(r.goals_total),
      goalsMet: toNum(r.goals_met),
      inFlight: toNum(r.in_flight),
    });
  }

  const taskIds = tasks.map((t) => t.id);
  const fRows = await query<{ task_id: string; critical: string; high: string; medium: string; low: string }>(
    pool,
    `SELECT task_id,
            count(*) FILTER (WHERE severity = 'critical') AS critical,
            count(*) FILTER (WHERE severity = 'high') AS high,
            count(*) FILTER (WHERE severity = 'medium') AS medium,
            count(*) FILTER (WHERE severity = 'low') AS low
       FROM findings
      WHERE task_id = ANY($1::bigint[])
      GROUP BY task_id`,
    [taskIds],
  );
  const byTask = new Map<number, TaskFacets["findings"]>();
  for (const r of fRows) {
    byTask.set(toNum(r.task_id), {
      critical: toNum(r.critical),
      high: toNum(r.high),
      medium: toNum(r.medium),
      low: toNum(r.low),
    });
  }

  for (const t of tasks) {
    const f = out.get(t.id);
    if (!f) continue;
    const e = byExp.get(t.explorationId);
    if (e) {
      f.goalsTotal = e.goalsTotal;
      f.goalsMet = e.goalsMet;
      f.inFlight = e.inFlight;
    }
    const s = byTask.get(t.id);
    if (s) f.findings = s;
  }
  return out;
}

/** Counts live tasks, optionally by status. */
export async function countTasks(pool: Pool, status?: TaskStatus): Promise<number> {
  const row = status
    ? await queryOne<{ c: string }>(pool, `SELECT count(*) AS c FROM tasks WHERE deleted_at IS NULL AND status = $1`, [status])
    : await queryOne<{ c: string }>(pool, `SELECT count(*) AS c FROM tasks WHERE deleted_at IS NULL`);
  return toNum(row?.c);
}

// --- lifecycle mutations ----------------------------------------------------

export async function setStatus(pool: Pool, id: number, status: TaskStatus, stopReason?: string): Promise<void> {
  if (status === "done" || status === "failed" || status === "timeout") {
    await exec(
      pool,
      `UPDATE tasks SET status = $1,
         stop_reason = COALESCE($3, stop_reason),
         completed_at = now(),
         active_run_seconds = active_run_seconds + COALESCE(EXTRACT(EPOCH FROM (now() - run_segment_started_at))::bigint, 0),
         run_segment_started_at = NULL
       WHERE id = $2 AND deleted_at IS NULL`,
      [status, id, stopReason ?? null],
    );
    return;
  }
  await exec(pool, `UPDATE tasks SET status = $1 WHERE id = $2 AND deleted_at IS NULL`, [status, id]);
}

export async function setPaused(pool: Pool, id: number, paused: boolean, reason = ""): Promise<void> {
  // Pausing settles the current run segment so paused wall-clock time is not
  // counted toward active_run_seconds; resuming restarts a fresh segment via
  // markRunning(). This mirrors the reference (active_run_seconds tracks only
  // live execution time).
  if (paused) {
    await exec(
      pool,
      `UPDATE tasks SET paused = $2, pause_reason = $3,
         active_run_seconds = active_run_seconds + COALESCE(EXTRACT(EPOCH FROM (now() - run_segment_started_at))::bigint, 0),
         run_segment_started_at = NULL,
         status = CASE WHEN $2 THEN 'paused' WHEN status = 'paused' THEN 'running' ELSE status END
       WHERE id = $1 AND deleted_at IS NULL`,
      [id, paused, cleanText(reason)],
    );
    return;
  }
  await exec(
    pool,
    `UPDATE tasks SET paused = $2, pause_reason = $3,
       status = CASE WHEN $2 THEN 'paused' WHEN status = 'paused' THEN 'running' ELSE status END
     WHERE id = $1 AND deleted_at IS NULL`,
    [id, paused, cleanText(reason)],
  );
}

export async function setQueued(pool: Pool, id: number, queued: boolean, mode = ""): Promise<void> {
  await exec(
    pool,
    `UPDATE tasks SET queued = $2, queue_mode = $3, queued_at = CASE WHEN $2 THEN now() ELSE NULL END
     WHERE id = $1 AND deleted_at IS NULL`,
    [id, queued, mode],
  );
}

/** Marks the task running and starts a run segment (accumulates active_run_seconds). */
export async function markRunning(pool: Pool, id: number): Promise<void> {
  await exec(
    pool,
    `UPDATE tasks SET status = 'running', paused = false, pause_reason = '',
       first_run_at = COALESCE(first_run_at, now()),
       run_segment_started_at = now()
     WHERE id = $1 AND deleted_at IS NULL`,
    [id],
  );
}

/** Accumulates the elapsed active run segment into active_run_seconds, then clears it. */
export async function settleRunSegment(pool: Pool, id: number): Promise<void> {
  await exec(
    pool,
    `UPDATE tasks SET
       active_run_seconds = active_run_seconds + COALESCE(EXTRACT(EPOCH FROM (now() - run_segment_started_at))::bigint, 0),
       run_segment_started_at = NULL
     WHERE id = $1 AND run_segment_started_at IS NOT NULL`,
    [id],
  );
}

/**
 * Crash-safe variant used before resuming a task: the last activity timestamp is
 * the best available "alive until" marker, so downtime after a crash is not
 * charged as scan time. Tasks with no activity simply keep their prior total.
 */
export async function settleInterruptedRunSegment(pool: Pool, id: number): Promise<void> {
  await exec(
    pool,
    `UPDATE tasks t SET
       active_run_seconds = active_run_seconds + GREATEST(0, EXTRACT(EPOCH FROM (
         COALESCE((SELECT MAX(a.created_at) FROM activity a WHERE a.exploration_id = t.exploration_id),
                  t.run_segment_started_at)
         - t.run_segment_started_at
       ))::bigint),
       run_segment_started_at = NULL
     WHERE t.id = $1 AND t.run_segment_started_at IS NOT NULL`,
    [id],
  );
}

export async function setLlmProfile(pool: Pool, id: number, profileId: number | null): Promise<void> {
  await exec(
    pool,
    `UPDATE tasks SET llm_profile_id = $2, active_llm_profile_id = COALESCE($2, active_llm_profile_id)
     WHERE id = $1 AND deleted_at IS NULL`,
    [id, profileId],
  );
}

export async function setActiveLlmProfile(pool: Pool, id: number, profileId: number | null): Promise<void> {
  await exec(pool, `UPDATE tasks SET active_llm_profile_id = $2 WHERE id = $1 AND deleted_at IS NULL`, [id, profileId]);
}

/** Bumps the LLM chain revision (invalidates in-memory chain caches). */
export async function bumpChainRevision(pool: Pool, id: number): Promise<number> {
  const row = await queryOne<{ llm_chain_revision: string }>(
    pool,
    `UPDATE tasks SET llm_chain_revision = llm_chain_revision + 1 WHERE id = $1 RETURNING llm_chain_revision`,
    [id],
  );
  return toNum(row?.llm_chain_revision);
}

export async function setDeadlineAt(pool: Pool, id: number, deadline: Date | null): Promise<void> {
  await exec(pool, `UPDATE tasks SET deadline_at = $2 WHERE id = $1 AND deleted_at IS NULL`, [id, deadline]);
}

export async function setWorkerCount(pool: Pool, id: number, count: number): Promise<void> {
  await exec(pool, `UPDATE tasks SET worker_count = $2 WHERE id = $1 AND deleted_at IS NULL`, [id, count]);
}

export async function setPinned(pool: Pool, id: number, pinned: boolean): Promise<void> {
  await exec(
    pool,
    `UPDATE tasks SET pinned_at = CASE WHEN $2 THEN now() ELSE NULL END WHERE id = $1 AND deleted_at IS NULL`,
    [id, pinned],
  );
}

/** Soft-deletes (sets deleted_at) and tears down the bound exploration atomically. */
export async function softDeleteTask(pool: Pool, id: number): Promise<boolean> {
  return withTx(pool, async (tx) => {
    const row = await queryOne<{ exploration_id: string }>(
      tx,
      `SELECT exploration_id FROM tasks WHERE id = $1 AND deleted_at IS NULL FOR UPDATE`,
      [id],
    );
    if (!row) return false;
    await exec(tx, `UPDATE tasks SET deleted_at = now() WHERE id = $1`, [id]);
    // explorations/tasks use ON DELETE RESTRICT; the task row stays (soft-deleted)
    // so we do not delete the exploration here.
    return true;
  });
}

// --- metadata / category (M6 control plane) --------------------------------

export interface TaskMetadataPatch {
  name?: string;
  remark?: string;
  pinned?: boolean;
  shareGlobalAssets?: boolean;
  workerCount?: number;
  budgetTokens?: number;
  budgetTurns?: number;
  intentBudgetTokens?: number;
  intentBudgetTurns?: number;
}

/** Field-level metadata update. Returns the updated task (or null if missing). */
export async function updateMetadata(pool: Pool, id: number, patch: TaskMetadataPatch): Promise<Task | null> {
  const sets: string[] = [];
  const params: unknown[] = [id];
  const pushVal = (col: string, value: unknown): void => {
    params.push(value);
    sets.push(`${col} = $${params.length}`);
  };
  if (patch.name !== undefined) pushVal("name", cleanText(patch.name));
  if (patch.remark !== undefined) pushVal("remark", cleanText(patch.remark));
  if (patch.shareGlobalAssets !== undefined) pushVal("share_global_assets", patch.shareGlobalAssets);
  if (patch.workerCount !== undefined) pushVal("worker_count", patch.workerCount);
  if (patch.budgetTokens !== undefined) pushVal("budget_tokens", patch.budgetTokens);
  if (patch.budgetTurns !== undefined) pushVal("budget_turns", patch.budgetTurns);
  if (patch.intentBudgetTokens !== undefined) pushVal("intent_budget_tokens", patch.intentBudgetTokens);
  if (patch.intentBudgetTurns !== undefined) pushVal("intent_budget_turns", patch.intentBudgetTurns);
  if (patch.pinned !== undefined) {
    params.push(patch.pinned);
    sets.push(`pinned_at = CASE WHEN $${params.length} THEN now() ELSE NULL END`);
  }
  if (sets.length === 0) return getTask(pool, id);
  const row = await queryOne<TaskRow>(
    pool,
    `UPDATE tasks SET ${sets.join(", ")} WHERE id = $1 AND deleted_at IS NULL RETURNING ${TASK_COLS}`,
    params,
  );
  return row ? mapTask(row) : null;
}

/** Assigns (or clears, when null) a task's category. Returns the updated task or null. */
export async function setCategory(pool: Pool, id: number, categoryId: number | null): Promise<Task | null> {
  const row = await queryOne<TaskRow>(
    pool,
    `UPDATE tasks SET category_id = $2 WHERE id = $1 AND deleted_at IS NULL RETURNING ${TASK_COLS}`,
    [id, categoryId],
  );
  return row ? mapTask(row) : null;
}

export interface DeleteTaskResult {
  deleted: boolean;
  deletedIntents: number;
  deletedFindings: number;
}

/**
 * Soft-deletes a task, marks its intents deleted, and optionally deletes its
 * findings. Traffic/evidence deletion belongs to the traffic subsystem (M8) and
 * is intentionally omitted here.
 */
export async function deleteTaskWithCounts(
  pool: Pool,
  id: number,
  opts: { alsoDeleteFindings?: boolean } = {},
): Promise<DeleteTaskResult> {
  return withTx(pool, async (tx) => {
    const row = await queryOne<{ exploration_id: string }>(
      tx,
      `SELECT exploration_id FROM tasks WHERE id = $1 AND deleted_at IS NULL FOR UPDATE`,
      [id],
    );
    if (!row) return { deleted: false, deletedIntents: 0, deletedFindings: 0 };
    const deletedIntents = await exec(
      tx,
      `UPDATE exploration_nodes SET state = 'deleted', completed_at = now()
       WHERE exploration_id = $1 AND kind = 'intent' AND state <> 'deleted'`,
      [row.exploration_id],
    );
    let deletedFindings = 0;
    if (opts.alsoDeleteFindings) {
      deletedFindings = await exec(tx, `DELETE FROM findings WHERE task_id = $1`, [id]);
    }
    await exec(tx, `UPDATE tasks SET deleted_at = now() WHERE id = $1`, [id]);
    return { deleted: true, deletedIntents, deletedFindings };
  });
}
