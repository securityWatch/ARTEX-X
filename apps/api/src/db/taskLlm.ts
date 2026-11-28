import type { Pool } from "pg";
import { exec, query, toNum, withTx } from "./query.js";

// Ordered task-level LLM failover chain (task_llm_profiles). Saving the chain
// clears prior quota/failure state; the engine reads it to pick the active
// provider and fail over on quota exhaustion.

export interface TaskLlmChainEntry {
  profileId: number;
  position: number;
  status: string;
}

export async function getTaskLlmChain(pool: Pool, taskId: number): Promise<TaskLlmChainEntry[]> {
  const rows = await query<{ profile_id: string; position: number; status: string }>(
    pool,
    `SELECT profile_id, position, status FROM task_llm_profiles WHERE task_id = $1 ORDER BY position`,
    [taskId],
  );
  return rows.map((r) => ({ profileId: toNum(r.profile_id), position: r.position, status: r.status }));
}

/**
 * Replaces a task's LLM chain and updates the task's legacy llm_profile_id /
 * active_llm_profile_id pointers. Saves reset failure state (status='ready').
 */
export async function setTaskLlmChain(
  pool: Pool,
  taskId: number,
  profileIds: number[],
  activeId: number | null,
): Promise<void> {
  await withTx(pool, async (tx) => {
    await exec(tx, `DELETE FROM task_llm_profiles WHERE task_id = $1`, [taskId]);
    for (let i = 0; i < profileIds.length; i++) {
      await exec(tx, `INSERT INTO task_llm_profiles(task_id, profile_id, position) VALUES ($1,$2,$3)`, [
        taskId,
        profileIds[i],
        i,
      ]);
    }
    const first = profileIds.length > 0 ? profileIds[0] : null;
    await exec(
      tx,
      `UPDATE tasks SET llm_profile_id = $2, active_llm_profile_id = $3, llm_chain_revision = llm_chain_revision + 1
       WHERE id = $1 AND deleted_at IS NULL`,
      [taskId, first, activeId ?? first],
    );
  });
}
