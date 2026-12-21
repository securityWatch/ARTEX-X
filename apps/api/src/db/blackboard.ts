import type { Pool, QueryResultRow } from "pg";
import { cleanJson, cleanText, exec, query, queryOne, toNum } from "./query.js";
import { getTask, taskDescendantIds, type Task } from "./tasks.js";

// Shared blackboard for the task tree. Global entries belong to the root task and
// are readable by every descendant; task entries are readable by their owner
// (plus the root for non-local visibility). Nothing is copied at task creation:
// reads resolve visibility live, so parent updates reach children immediately.

export type BlackboardScope = "global" | "task";
export type BlackboardVisibility = "tree" | "root_only" | "local";

export interface BlackboardEntry {
  id: number;
  rootTaskId: number;
  taskId: number;
  scope: BlackboardScope;
  namespace: string;
  key: string;
  value: unknown;
  visibility: BlackboardVisibility;
  createdAt: Date;
  updatedAt: Date;
  taskName?: string;
  taskKind?: string;
}

interface EntryRow extends QueryResultRow {
  id: string;
  root_task_id: string;
  task_id: string;
  scope: BlackboardScope;
  namespace: string;
  key: string;
  value: unknown;
  visibility: BlackboardVisibility;
  created_at: Date;
  updated_at: Date;
  task_name?: string;
  task_kind?: string;
}

function mapEntry(r: EntryRow): BlackboardEntry {
  return {
    id: toNum(r.id),
    rootTaskId: toNum(r.root_task_id),
    taskId: toNum(r.task_id),
    scope: r.scope,
    namespace: r.namespace,
    key: r.key,
    value: r.value ?? {},
    visibility: r.visibility,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
    taskName: r.task_name,
    taskKind: r.task_kind,
  };
}

async function ancestorIds(pool: Pool, task: Task): Promise<number[]> {
  const out: number[] = [];
  let parentId = task.parentTaskId;
  const seen = new Set<number>();
  while (parentId && !seen.has(parentId)) {
    seen.add(parentId);
    out.push(parentId);
    const parent = await getTask(pool, parentId);
    parentId = parent?.parentTaskId ?? null;
  }
  return out;
}

/**
 * Entries visible to `task`. Root tasks see global + their child boards (pivot
 * boards are excluded); child/pivot tasks also see ancestor tree entries.
 */
export async function listBlackboard(
  pool: Pool,
  task: Task,
  includeDescendants = true,
): Promise<BlackboardEntry[]> {
  const rootTaskId = task.rootTaskId ?? task.id;
  const allIds = await taskDescendantIds(pool, rootTaskId);
  const visible = new Set<number>([task.id]);
  if (task.parentTaskId === null) {
    if (includeDescendants) {
      const tasks = await query<{ id: string; task_kind: string }>(
        pool,
        `SELECT id, task_kind FROM tasks WHERE id = ANY($1::bigint[]) AND deleted_at IS NULL`,
        [allIds],
      );
      for (const row of tasks) if (row.task_kind !== "pivot") visible.add(toNum(row.id));
    }
  } else {
    for (const id of await ancestorIds(pool, task)) visible.add(id);
    if (includeDescendants) {
      for (const id of allIds) visible.add(id);
    }
  }
  const rows = await query<EntryRow>(
    pool,
    `SELECT b.id, b.root_task_id, b.task_id, b.scope, b.namespace, b.key, b.value,
            b.visibility, b.created_at, b.updated_at,
            COALESCE(t.name, '') AS task_name, COALESCE(t.task_kind, '') AS task_kind
       FROM task_blackboard b
       LEFT JOIN tasks t ON t.id = b.task_id
      WHERE b.root_task_id = $1
        AND (b.scope = 'global' OR b.task_id = ANY($2::bigint[]))
      ORDER BY b.updated_at DESC, b.id DESC`,
    [rootTaskId, [...visible]],
  );
  return rows
    .map(mapEntry)
    .filter((entry) => {
      if (entry.scope === "global") return entry.visibility !== "local" || task.parentTaskId === null;
      if (entry.visibility === "root_only") return task.parentTaskId === null;
      if (entry.visibility === "local") return entry.taskId === task.id;
      return true;
    });
}

export interface WriteBlackboardInput {
  scope?: BlackboardScope;
  namespace?: string;
  key: string;
  value?: unknown;
  visibility?: BlackboardVisibility;
}

/** Upserts one entry. Only a root task may write the global scope. */
export async function writeBlackboard(pool: Pool, task: Task, input: WriteBlackboardInput): Promise<BlackboardEntry> {
  const rootTaskId = task.rootTaskId ?? task.id;
  const scope: BlackboardScope = input.scope === "global" ? "global" : "task";
  if (scope === "global" && task.parentTaskId !== null) {
    throw new Error("子任务不能写入全局黑板，请提交给主任务");
  }
  const taskId = scope === "global" ? rootTaskId : task.id;
  const namespace = cleanText(input.namespace ?? "note") || "note";
  const key = cleanText(input.key);
  if (key === "") throw new Error("黑板 key 不能为空");
  const visibility: BlackboardVisibility =
    input.visibility === "root_only" || input.visibility === "local" ? input.visibility : "tree";
  const row = await queryOne<EntryRow>(
    pool,
    `INSERT INTO task_blackboard(root_task_id, task_id, scope, namespace, key, value, visibility)
     VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7)
     ON CONFLICT (root_task_id, scope, task_id, namespace, key) DO UPDATE
       SET value = EXCLUDED.value, visibility = EXCLUDED.visibility, updated_at = now()
     RETURNING id, root_task_id, task_id, scope, namespace, key, value, visibility, created_at, updated_at`,
    [rootTaskId, taskId, scope, namespace, key, JSON.stringify(cleanJson(input.value ?? {})), visibility],
  );
  return mapEntry(row!);
}

export async function deleteBlackboard(pool: Pool, task: Task, id: number): Promise<boolean> {
  const rootTaskId = task.rootTaskId ?? task.id;
  const n = await exec(
    pool,
    `DELETE FROM task_blackboard
      WHERE id = $1 AND root_task_id = $2 AND (task_id = $3 OR (scope = 'global' AND $4::bigint = root_task_id))`,
    [id, rootTaskId, task.id, task.id],
  );
  return n > 0;
}
