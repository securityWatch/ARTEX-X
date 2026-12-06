import type { Pool, QueryResultRow } from "pg";
import { cleanText, exec, query, queryOne, toNum, withTx } from "./query.js";

// Task schedule repository (mirrors db/schedules.go). A schedule describes a
// once/weekly time window and binds 1..N tasks; a background runner (later
// milestone) resumes the bound tasks inside the window. This module covers the
// persistence + CRUD surface used by the REST layer.

export type ScheduleType = "once" | "weekly";
export type ScheduleTimezoneMode = "beijing" | "system";

export interface TaskSchedule {
  id: number;
  name: string;
  remark: string;
  enabled: boolean;
  timezoneMode: ScheduleTimezoneMode;
  scheduleType: ScheduleType;
  runDate: string;
  endDate: string;
  weekdays: number[];
  startTime: string;
  endTime: string;
  startImmediately: boolean;
  status: string;
  lastWindowKey: string;
  lastTransitionAt: Date | null;
  lastError: string;
  createdAt: Date;
  updatedAt: Date;
  taskIds: number[];
}

interface ScheduleRow extends QueryResultRow {
  id: string;
  name: string;
  remark: string;
  enabled: boolean;
  timezone_mode: ScheduleTimezoneMode;
  schedule_type: ScheduleType;
  run_date: string;
  end_date: string;
  weekdays: string;
  start_time: string;
  end_time: string;
  start_immediately: boolean;
  status: string;
  last_window_key: string;
  last_transition_at: Date | null;
  last_error: string;
  created_at: Date;
  updated_at: Date;
}

const SCHEDULE_COLS = `id, name, remark, enabled, timezone_mode, schedule_type,
  COALESCE(to_char(run_date,'YYYY-MM-DD'),'') AS run_date, weekdays,
  to_char(start_time,'HH24:MI:SS') AS start_time,
  COALESCE(to_char(end_date,'YYYY-MM-DD'),'') AS end_date,
  COALESCE(to_char(end_time,'HH24:MI:SS'),'') AS end_time,
  start_immediately, status, last_window_key, last_transition_at, last_error, created_at, updated_at`;

function parseWeekdays(raw: string): number[] {
  try {
    const v = JSON.parse(raw);
    return Array.isArray(v) ? v.filter((x) => typeof x === "number") : [];
  } catch {
    return [];
  }
}

function marshalWeekdays(days: number[]): string {
  return JSON.stringify(Array.isArray(days) ? days : []);
}

function mapSchedule(r: ScheduleRow, taskIds: number[] = []): TaskSchedule {
  return {
    id: toNum(r.id),
    name: r.name,
    remark: r.remark,
    enabled: r.enabled,
    timezoneMode: r.timezone_mode,
    scheduleType: r.schedule_type,
    runDate: r.run_date,
    endDate: r.end_date,
    weekdays: parseWeekdays(r.weekdays),
    startTime: r.start_time,
    endTime: r.end_time,
    startImmediately: r.start_immediately,
    status: r.status,
    lastWindowKey: r.last_window_key,
    lastTransitionAt: r.last_transition_at,
    lastError: r.last_error,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
    taskIds,
  };
}

async function taskIdsFor(pool: Pool, scheduleId: number): Promise<number[]> {
  const rows = await query<{ task_id: string }>(
    pool,
    `SELECT task_id FROM task_schedule_tasks WHERE schedule_id = $1 ORDER BY task_id`,
    [scheduleId],
  );
  return rows.map((r) => toNum(r.task_id));
}

export interface ScheduleInput {
  name: string;
  remark?: string;
  enabled?: boolean;
  timezoneMode: ScheduleTimezoneMode;
  scheduleType: ScheduleType;
  runDate?: string;
  endDate?: string;
  weekdays?: number[];
  startTime: string;
  endTime?: string;
  startImmediately?: boolean;
  taskIds?: number[];
}

export async function listTaskSchedules(pool: Pool): Promise<TaskSchedule[]> {
  const rows = await query<ScheduleRow>(pool, `SELECT ${SCHEDULE_COLS} FROM task_schedules ORDER BY id`);
  const out: TaskSchedule[] = [];
  for (const r of rows) out.push(mapSchedule(r, await taskIdsFor(pool, toNum(r.id))));
  return out;
}

export async function getTaskSchedule(pool: Pool, id: number): Promise<TaskSchedule | null> {
  const row = await queryOne<ScheduleRow>(pool, `SELECT ${SCHEDULE_COLS} FROM task_schedules WHERE id = $1`, [id]);
  if (!row) return null;
  return mapSchedule(row, await taskIdsFor(pool, id));
}

export async function createTaskSchedule(pool: Pool, input: ScheduleInput): Promise<TaskSchedule> {
  return withTx(pool, async (tx) => {
    const row = await queryOne<ScheduleRow>(
      tx,
      `INSERT INTO task_schedules(name, remark, enabled, timezone_mode, schedule_type, run_date, end_date,
          weekdays, start_time, end_time, start_immediately)
       VALUES ($1,$2,$3,$4,$5, NULLIF($6,'')::date, NULLIF($7,'')::date, $8, $9::time, NULLIF($10,'')::time, $11)
       RETURNING ${SCHEDULE_COLS}`,
      [
        cleanText(input.name),
        cleanText(input.remark ?? ""),
        input.enabled ?? true,
        input.timezoneMode,
        input.scheduleType,
        input.runDate ?? "",
        input.endDate ?? "",
        marshalWeekdays(input.weekdays ?? []),
        input.startTime,
        input.endTime ?? "",
        input.startImmediately ?? false,
      ],
    );
    const id = toNum(row!.id);
    for (const tid of input.taskIds ?? []) {
      await exec(tx, `INSERT INTO task_schedule_tasks(schedule_id, task_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, [id, tid]);
    }
    return mapSchedule(row!, input.taskIds ?? []);
  });
}

export async function updateTaskSchedule(pool: Pool, id: number, input: ScheduleInput): Promise<TaskSchedule | null> {
  return withTx(pool, async (tx) => {
    const row = await queryOne<ScheduleRow>(
      tx,
      `UPDATE task_schedules SET name=$2, remark=$3, enabled=$4, timezone_mode=$5, schedule_type=$6,
          run_date=NULLIF($7,'')::date, end_date=NULLIF($8,'')::date, weekdays=$9,
          start_time=$10::time, end_time=NULLIF($11,'')::time, start_immediately=$12
       WHERE id=$1 RETURNING ${SCHEDULE_COLS}`,
      [
        id,
        cleanText(input.name),
        cleanText(input.remark ?? ""),
        input.enabled ?? true,
        input.timezoneMode,
        input.scheduleType,
        input.runDate ?? "",
        input.endDate ?? "",
        marshalWeekdays(input.weekdays ?? []),
        input.startTime,
        input.endTime ?? "",
        input.startImmediately ?? false,
      ],
    );
    if (!row) return null;
    await exec(tx, `DELETE FROM task_schedule_tasks WHERE schedule_id = $1`, [id]);
    for (const tid of input.taskIds ?? []) {
      await exec(tx, `INSERT INTO task_schedule_tasks(schedule_id, task_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, [id, tid]);
    }
    return mapSchedule(row, input.taskIds ?? []);
  });
}

export async function deleteTaskSchedule(pool: Pool, id: number): Promise<void> {
  await exec(pool, `DELETE FROM task_schedules WHERE id = $1`, [id]);
}

export async function setTaskScheduleEnabled(pool: Pool, id: number, enabled: boolean): Promise<void> {
  await exec(
    pool,
    `UPDATE task_schedules SET enabled=$2,
       status = CASE WHEN $2 THEN 'waiting' WHEN status='paused' THEN 'paused' ELSE 'paused' END
     WHERE id=$1`,
    [id, enabled],
  );
}

/**
 * Persists the window-transition state written by the background runner:
 * status, the last fired window key (dedupe), the transition timestamp and an
 * optional last_error. Mirrors the reference scheduler's per-window bookkeeping.
 */
export async function setScheduleWindowState(
  pool: Pool,
  id: number,
  status: string,
  windowKey: string,
  transitionAt: Date,
  error = "",
): Promise<void> {
  await exec(
    pool,
    `UPDATE task_schedules
        SET status=$2, last_window_key=$3, last_transition_at=$4, last_error=$5
      WHERE id=$1`,
    [id, status, windowKey, transitionAt, cleanText(error)],
  );
}

export async function recordScheduleHistory(
  pool: Pool,
  scheduleId: number,
  taskId: number | null,
  action: string,
  success: boolean,
  message: string,
): Promise<void> {
  await exec(
    pool,
    `INSERT INTO task_schedule_history(schedule_id, task_id, action, success, message)
     VALUES ($1,$2,$3,$4,$5)`,
    [scheduleId, taskId && taskId > 0 ? taskId : null, cleanText(action), success, cleanText(message)],
  );
}

export interface ScheduleHistoryEntry {
  id: number;
  scheduleId: number;
  taskId: number | null;
  action: string;
  success: boolean;
  message: string;
  createdAt: Date;
}

export async function listScheduleHistory(pool: Pool, scheduleId: number, limit = 200): Promise<ScheduleHistoryEntry[]> {
  const rows = await query<{ id: string; schedule_id: string; task_id: string | null; action: string; success: boolean; message: string; created_at: Date }>(
    pool,
    `SELECT id, schedule_id, task_id, action, success, message, created_at
     FROM task_schedule_history WHERE schedule_id = $1 ORDER BY id DESC LIMIT $2`,
    [scheduleId, limit],
  );
  return rows.map((r) => ({
    id: toNum(r.id),
    scheduleId: toNum(r.schedule_id),
    taskId: r.task_id === null ? null : toNum(r.task_id),
    action: r.action,
    success: r.success,
    message: r.message,
    createdAt: r.created_at,
  }));
}

export async function scheduleRunStats(pool: Pool, id: number): Promise<{ runCount: number; lastRunAt: Date | null }> {
  const row = await queryOne<{ c: string; last: Date | null }>(
    pool,
    `SELECT COUNT(*) FILTER (WHERE task_id IS NULL AND action='running') AS c,
            MAX(created_at) FILTER (WHERE task_id IS NULL AND action='running') AS last
     FROM task_schedule_history WHERE schedule_id=$1`,
    [id],
  );
  return { runCount: toNum(row?.c), lastRunAt: row?.last ?? null };
}
