import type { Pool } from "pg";
import { exec, queryOne, toNum } from "./query.js";

export interface HoneypotFlag {
  rootTaskId: number;
  reason: string;
  createdAt: Date;
}

export async function getHoneypotFlag(pool: Pool, rootTaskId: number): Promise<HoneypotFlag | null> {
  const row = await queryOne<{ root_task_id: string; reason: string; created_at: Date }>(
    pool,
    `SELECT root_task_id, reason, created_at FROM task_honeypot_flags WHERE root_task_id=$1`,
    [rootTaskId],
  );
  return row ? { rootTaskId: toNum(row.root_task_id), reason: row.reason, createdAt: row.created_at } : null;
}

/** Flags the root task tree once; the first (strongest) reason is retained. */
export async function flagHoneypotRoot(pool: Pool, rootTaskId: number, reason: string): Promise<void> {
  await exec(
    pool,
    `INSERT INTO task_honeypot_flags(root_task_id, reason) VALUES ($1,$2)
     ON CONFLICT (root_task_id) DO NOTHING`,
    [rootTaskId, reason.slice(0, 1000)],
  );
}

export async function clearHoneypotFlag(pool: Pool, rootTaskId: number): Promise<boolean> {
  return (await exec(pool, `DELETE FROM task_honeypot_flags WHERE root_task_id=$1`, [rootTaskId])) > 0;
}
