import type { Pool, QueryResultRow } from "pg";
import { exec, query, queryOne, toNum } from "./query.js";

// Cold task archives (mirrors db/task_archives.go). PostgreSQL keeps compact
// metadata; the full payload lives in a versioned package under data/archives.
// This module implements the metadata + queue state machine used by the REST
// layer. The actual packaging/restore/delete worker lands in a later milestone,
// so queued rows stay in their *_queued state until that worker runs.

export interface TaskArchive {
  id: number;
  taskId: number;
  state: string;
  phase: string;
  progress: number;
  error: string;
  warnings: unknown;
  formatVersion: number;
  sha256: string;
  originalSize: number;
  compressedSize: number;
  taskName: string;
  taskDescription: string;
  taskGoal: string;
  originalStatus: string;
  categoryIdSnapshot: number | null;
  categoryNameSnapshot: string;
  sourceTaskIds: number[];
  remainingTimeoutSeconds: number;
  dataCounts: unknown;
  aggregateStats: unknown;
  archivedAt: Date | null;
  requestedAt: Date;
  createdAt: Date;
  updatedAt: Date;
}

interface ArchiveRow extends QueryResultRow {
  id: string;
  task_id: string;
  state: string;
  phase: string;
  progress: number;
  error: string;
  warnings: unknown;
  format_version: number;
  sha256: string;
  original_size: string;
  compressed_size: string;
  task_name: string;
  task_description: string;
  task_goal: string;
  original_status: string;
  category_id_snapshot: string | null;
  category_name_snapshot: string;
  source_task_ids: Array<string | number> | null;
  remaining_timeout_seconds: string;
  data_counts: unknown;
  aggregate_stats: unknown;
  archived_at: Date | null;
  requested_at: Date;
  created_at: Date;
  updated_at: Date;
}

const ARCHIVE_COLS = `id, task_id, state, phase, progress, error, warnings, format_version, sha256,
  original_size, compressed_size, task_name, task_description, task_goal, original_status,
  category_id_snapshot, category_name_snapshot, source_task_ids, remaining_timeout_seconds,
  data_counts, aggregate_stats, archived_at, requested_at, created_at, updated_at`;

function mapArchive(r: ArchiveRow): TaskArchive {
  return {
    id: toNum(r.id),
    taskId: toNum(r.task_id),
    state: r.state,
    phase: r.phase,
    progress: r.progress,
    error: r.error,
    warnings: r.warnings ?? [],
    formatVersion: r.format_version,
    sha256: r.sha256,
    originalSize: toNum(r.original_size),
    compressedSize: toNum(r.compressed_size),
    taskName: r.task_name,
    taskDescription: r.task_description,
    taskGoal: r.task_goal,
    originalStatus: r.original_status,
    categoryIdSnapshot: r.category_id_snapshot === null ? null : toNum(r.category_id_snapshot),
    categoryNameSnapshot: r.category_name_snapshot,
    sourceTaskIds: (r.source_task_ids ?? []).map((v) => toNum(v)),
    remainingTimeoutSeconds: toNum(r.remaining_timeout_seconds),
    dataCounts: r.data_counts ?? {},
    aggregateStats: r.aggregate_stats ?? {},
    archivedAt: r.archived_at,
    requestedAt: r.requested_at,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

export async function getTaskArchive(pool: Pool, id: number): Promise<TaskArchive | null> {
  const row = await queryOne<ArchiveRow>(pool, `SELECT ${ARCHIVE_COLS} FROM task_archives WHERE id = $1`, [id]);
  return row ? mapArchive(row) : null;
}

export async function getTaskArchiveByTask(pool: Pool, taskId: number): Promise<TaskArchive | null> {
  const row = await queryOne<ArchiveRow>(pool, `SELECT ${ARCHIVE_COLS} FROM task_archives WHERE task_id = $1`, [taskId]);
  return row ? mapArchive(row) : null;
}

export interface ArchiveListFilter {
  q?: string;
  state?: string;
  page?: number;
  size?: number;
}

export interface ArchiveListResult {
  archives: TaskArchive[];
  total: number;
  page: number;
  size: number;
}

export async function listTaskArchives(pool: Pool, filter: ArchiveListFilter = {}): Promise<ArchiveListResult> {
  const where: string[] = [];
  const params: unknown[] = [];
  if (filter.q && filter.q.trim() !== "") {
    params.push("%" + filter.q.trim() + "%");
    const i = params.length;
    where.push(`(task_name ILIKE $${i} OR task_description ILIKE $${i} OR task_goal ILIKE $${i})`);
  }
  if (filter.state && filter.state.trim() !== "") {
    params.push(filter.state.trim());
    where.push(`state = $${params.length}`);
  }
  const whereSql = where.length ? "WHERE " + where.join(" AND ") : "";
  const size = Math.min(Math.max(filter.size ?? 20, 1), 200);
  const page = Math.max(filter.page ?? 0, 0);
  const totalRow = await queryOne<{ c: string }>(pool, `SELECT count(*) AS c FROM task_archives ${whereSql}`, params);
  const rows = await query<ArchiveRow>(
    pool,
    `SELECT ${ARCHIVE_COLS} FROM task_archives ${whereSql}
     ORDER BY COALESCE(archived_at, requested_at) DESC, id DESC
     LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
    [...params, size, page * size],
  );
  return { archives: rows.map(mapArchive), total: toNum(totalRow?.c), page, size };
}

/**
 * Queues a task for archiving (state=archive_queued) with a metadata snapshot.
 * Returns null when the task does not exist (or is soft-deleted). Idempotent by
 * task_id: a re-queue resets the row to archive_queued.
 */
export async function queueTaskArchive(pool: Pool, taskId: number): Promise<TaskArchive | null> {
  const row = await queryOne<ArchiveRow>(
    pool,
    `INSERT INTO task_archives(task_id, state, phase, progress, task_name, task_description, task_goal,
        original_status, category_id_snapshot, category_name_snapshot, source_task_ids,
        remaining_timeout_seconds, requested_at)
     SELECT t.id, 'archive_queued', 'queued', 0, t.name, t.description, t.goal, t.status, t.category_id,
            COALESCE(c.name, ''),
            COALESCE((SELECT array_agg(r.source_task_id) FROM task_relations r WHERE r.task_id = t.id), '{}'),
            GREATEST(0, COALESCE(EXTRACT(EPOCH FROM (t.deadline_at - now()))::bigint, 0)),
            now()
     FROM tasks t LEFT JOIN task_categories c ON c.id = t.category_id
     WHERE t.id = $1 AND t.deleted_at IS NULL
     ON CONFLICT (task_id) DO UPDATE SET state='archive_queued', phase='queued', progress=0,
        error='', warnings='[]', requested_at=now()
     RETURNING ${ARCHIVE_COLS}`,
    [taskId],
  );
  return row ? mapArchive(row) : null;
}

export async function queueTaskArchiveRestore(pool: Pool, id: number): Promise<TaskArchive | null> {
  const row = await queryOne<ArchiveRow>(
    pool,
    `UPDATE task_archives SET state='restore_queued', phase='queued', progress=0, error=''
     WHERE id = $1 RETURNING ${ARCHIVE_COLS}`,
    [id],
  );
  return row ? mapArchive(row) : null;
}

export async function queueTaskArchiveDelete(pool: Pool, id: number): Promise<TaskArchive | null> {
  const row = await queryOne<ArchiveRow>(
    pool,
    `UPDATE task_archives SET state='delete_queued', phase='queued', progress=0, error=''
     WHERE id = $1 RETURNING ${ARCHIVE_COLS}`,
    [id],
  );
  return row ? mapArchive(row) : null;
}

/** Deletes an archive metadata row (used by the delete worker; exposed for tests). */
export async function deleteTaskArchiveRow(pool: Pool, id: number): Promise<void> {
  await exec(pool, `DELETE FROM task_archives WHERE id = $1`, [id]);
}

/** Lists archive rows currently in any of `states` (oldest-requested first). */
export async function listArchivesInStates(pool: Pool, states: string[], limit = 20): Promise<TaskArchive[]> {
  const rows = await query<ArchiveRow>(
    pool,
    `SELECT ${ARCHIVE_COLS} FROM task_archives WHERE state = ANY($1) ORDER BY requested_at ASC, id ASC LIMIT $2`,
    [states, limit],
  );
  return rows.map(mapArchive);
}

export interface ArchiveStatePatch {
  state?: string;
  phase?: string;
  progress?: number;
  error?: string;
  warnings?: unknown;
  sha256?: string;
  originalSize?: number;
  compressedSize?: number;
  dataCounts?: unknown;
  aggregateStats?: unknown;
  archivedAt?: Date | null;
}

/** Applies a partial state-machine update to one archive row (worker bookkeeping). */
export async function updateArchiveState(pool: Pool, id: number, patch: ArchiveStatePatch): Promise<void> {
  const sets: string[] = [];
  const params: unknown[] = [];
  const add = (col: string, val: unknown, jsonb = false) => {
    params.push(val);
    sets.push(`${col} = $${params.length}${jsonb ? "::jsonb" : ""}`);
  };
  if (patch.state !== undefined) add("state", patch.state);
  if (patch.phase !== undefined) add("phase", patch.phase);
  if (patch.progress !== undefined) add("progress", patch.progress);
  if (patch.error !== undefined) add("error", patch.error);
  if (patch.warnings !== undefined) add("warnings", JSON.stringify(patch.warnings ?? []), true);
  if (patch.sha256 !== undefined) add("sha256", patch.sha256);
  if (patch.originalSize !== undefined) add("original_size", patch.originalSize);
  if (patch.compressedSize !== undefined) add("compressed_size", patch.compressedSize);
  if (patch.dataCounts !== undefined) add("data_counts", JSON.stringify(patch.dataCounts ?? {}), true);
  if (patch.aggregateStats !== undefined) add("aggregate_stats", JSON.stringify(patch.aggregateStats ?? {}), true);
  if (patch.archivedAt !== undefined) add("archived_at", patch.archivedAt);
  if (sets.length === 0) return;
  params.push(id);
  await exec(pool, `UPDATE task_archives SET ${sets.join(", ")}, updated_at = now() WHERE id = $${params.length}`, params);
}
