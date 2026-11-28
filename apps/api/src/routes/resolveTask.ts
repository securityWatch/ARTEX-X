import type { Db } from "../db/pool.js";
import { getTask, listTasks, type Task } from "../db/tasks.js";

/**
 * Resolves a ?task= query value to a task: a bare numeric string is a task id,
 * anything else is matched against task names (mirrors server ResolveTask).
 */
export async function resolveTask(pool: Db, raw: string): Promise<Task | null> {
  const s = (raw ?? "").trim();
  if (s === "") return null;
  const n = Number.parseInt(s, 10);
  if (!Number.isNaN(n) && String(n) === s) return getTask(pool, n);
  const tasks = await listTasks(pool, { limit: 1000 });
  return tasks.find((t) => t.name === s) ?? null;
}
