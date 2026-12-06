import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import type { Manager } from "../engine/manager.js";
import { getTask } from "../db/tasks.js";
import {
  createTaskSchedule,
  deleteTaskSchedule,
  getTaskSchedule,
  listScheduleHistory,
  listTaskSchedules,
  recordScheduleHistory,
  scheduleRunStats,
  setTaskScheduleEnabled,
  updateTaskSchedule,
  type ScheduleInput,
  type ScheduleTimezoneMode,
  type ScheduleType,
  type TaskSchedule,
} from "../db/schedules.js";
import { computeScheduleWindow } from "../engine/scheduleWindow.js";
import { writeErr, writeJSON } from "../http.js";

// Task schedules (mirrors server/schedules.go). A schedule describes a
// once/weekly time window and binds 1..N tasks; the background ScheduleRunner
// (engine/scheduleRunner.ts) opens the window and resumes bound tasks. This
// module exposes CRUD + pause/resume + an immediate best-effort run, and reports
// the computed next window so the UI can show when a plan will next fire.

export interface ScheduleRoutesDeps {
  pool: Db;
  manager: Manager;
}

function pathId(v: string | undefined): number | null {
  const n = Number.parseInt(v ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function idParam(req: FastifyRequest): number | null {
  return pathId((req.params as { id?: string }).id);
}

function normalizeIds(raw: unknown): number[] {
  if (!Array.isArray(raw)) return [];
  const out: number[] = [];
  const seen = new Set<number>();
  for (const v of raw) {
    const n = typeof v === "number" ? v : Number(v);
    if (Number.isFinite(n) && n > 0 && !seen.has(n)) {
      seen.add(n);
      out.push(n);
    }
  }
  return out;
}

function scheduleWire(s: TaskSchedule): Record<string, unknown> {
  const dto: Record<string, unknown> = {
    id: s.id,
    name: s.name,
    remark: s.remark,
    enabled: s.enabled,
    timezone_mode: s.timezoneMode,
    schedule_type: s.scheduleType,
    run_date: s.runDate,
    end_date: s.endDate,
    weekdays: s.weekdays,
    start_time: s.startTime,
    end_time: s.endTime,
    start_immediately: s.startImmediately,
    status: s.status,
    last_window_key: s.lastWindowKey,
    last_transition_at: s.lastTransitionAt ? s.lastTransitionAt.toISOString() : null,
    last_error: s.lastError,
    created_at: s.createdAt.toISOString(),
    updated_at: s.updatedAt.toISOString(),
    task_ids: s.taskIds,
  };
  return dto;
}

function scheduleType(raw: unknown): ScheduleType {
  return String(raw ?? "") === "once" ? "once" : "weekly";
}
function timezoneMode(raw: unknown): ScheduleTimezoneMode {
  return String(raw ?? "") === "system" ? "system" : "beijing";
}

function parseInput(body: Record<string, unknown>, existing: TaskSchedule | null): ScheduleInput {
  const enabled = body.enabled === undefined ? (existing ? existing.enabled : true) : !!body.enabled;
  return {
    name: String(body.name ?? existing?.name ?? "").trim(),
    remark: body.remark === undefined ? existing?.remark ?? "" : String(body.remark),
    enabled,
    timezoneMode: body.timezone_mode === undefined ? existing?.timezoneMode ?? "beijing" : timezoneMode(body.timezone_mode),
    scheduleType: body.schedule_type === undefined ? existing?.scheduleType ?? "weekly" : scheduleType(body.schedule_type),
    runDate: body.run_date === undefined ? existing?.runDate ?? "" : String(body.run_date),
    endDate: body.end_date === undefined ? existing?.endDate ?? "" : String(body.end_date),
    weekdays: Array.isArray(body.weekdays) ? normalizeIds(body.weekdays) : existing?.weekdays ?? [],
    startTime: body.start_time === undefined ? existing?.startTime ?? "" : String(body.start_time),
    endTime: body.end_time === undefined ? existing?.endTime ?? "" : String(body.end_time),
    startImmediately: body.start_immediately === undefined ? existing?.startImmediately ?? false : !!body.start_immediately,
    taskIds: body.task_ids === undefined ? existing?.taskIds ?? [] : normalizeIds(body.task_ids),
  };
}

export function scheduleRoutes(app: FastifyInstance, deps: ScheduleRoutesDeps): void {
  const { pool, manager } = deps;

  async function withStats(s: TaskSchedule): Promise<Record<string, unknown>> {
    const dto = scheduleWire(s);
    const stats = await scheduleRunStats(pool, s.id);
    dto.run_count = stats.runCount;
    if (stats.lastRunAt) dto.last_run_at = stats.lastRunAt.toISOString();
    dto.timezone = s.timezoneMode === "system" ? "system" : "Asia/Shanghai";
    dto.server_time = new Date().toISOString();
    // Surface the next window computed by the same logic the runner uses.
    if (s.enabled && s.status !== "completed") {
      const w = computeScheduleWindow(s, new Date());
      dto.next_start = w.nextStart ? w.nextStart.toISOString() : null;
      dto.next_end = w.nextEnd ? w.nextEnd.toISOString() : null;
    }
    return dto;
  }

  async function runTasks(s: TaskSchedule): Promise<{ started: number; errors: string[] }> {
    let started = 0;
    const errors: string[] = [];
    for (const taskId of s.taskIds) {
      const t = await getTask(pool, taskId);
      if (!t) {
        errors.push(`任务 #${taskId} 未找到`);
        continue;
      }
      if (t.status === "done" || t.status === "failed" || t.status === "timeout") {
        errors.push(`任务 #${taskId} 已结束，无法立即运行`);
        continue;
      }
      if (manager.isRunning(taskId)) {
        started++;
        continue;
      }
      await manager.resume(taskId);
      await recordScheduleHistory(pool, s.id, taskId, "resume", true, "立即运行");
      started++;
    }
    return { started, errors };
  }

  app.get("/api/schedules", async (_req: FastifyRequest, reply: FastifyReply) => {
    const rows = await listTaskSchedules(pool);
    const schedules: Record<string, unknown>[] = [];
    for (const s of rows) schedules.push(await withStats(s));
    return writeJSON(reply, 200, { schedules });
  });

  app.get("/api/schedules/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "计划编号无效");
    const s = await getTaskSchedule(pool, id);
    if (!s) return writeErr(reply, 404, "计划不存在");
    const dto = await withStats(s);
    const history = await listScheduleHistory(pool, id);
    dto.history = history.map((h) => ({
      id: h.id,
      schedule_id: h.scheduleId,
      task_id: h.taskId,
      action: h.action,
      success: h.success,
      message: h.message,
      created_at: h.createdAt.toISOString(),
    }));
    return writeJSON(reply, 200, dto);
  });

  app.post("/api/schedules", async (req: FastifyRequest, reply: FastifyReply) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const input = parseInput(b, null);
    if (input.name === "") return writeErr(reply, 400, "计划名称不能为空");
    const s = await createTaskSchedule(pool, input);
    if (input.startImmediately && s.enabled) await runTasks(s);
    return writeJSON(reply, 201, scheduleWire(s));
  });

  app.patch("/api/schedules/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "计划编号无效");
    const old = await getTaskSchedule(pool, id);
    if (!old) return writeErr(reply, 404, "计划不存在");
    const b = (req.body ?? {}) as Record<string, unknown>;
    const input = parseInput(b, old);
    if (input.name === "") return writeErr(reply, 400, "计划名称不能为空");
    const s = await updateTaskSchedule(pool, id, input);
    if (!s) return writeErr(reply, 404, "计划不存在");
    return writeJSON(reply, 200, scheduleWire(s));
  });

  app.patch("/api/schedules/:id/remark", async (req: FastifyRequest, reply: FastifyReply) => {
    return updateMetadata(req, reply);
  });
  app.patch("/api/schedules/:id/metadata", async (req: FastifyRequest, reply: FastifyReply) => {
    return updateMetadata(req, reply);
  });

  async function updateMetadata(req: FastifyRequest, reply: FastifyReply) {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "计划编号无效");
    const old = await getTaskSchedule(pool, id);
    if (!old) return writeErr(reply, 404, "计划不存在");
    const b = (req.body ?? {}) as Record<string, unknown>;
    const input = parseInput(b, old);
    if (b.name !== undefined && String(b.name).trim() === "") return writeErr(reply, 400, "计划名称不能为空");
    const s = await updateTaskSchedule(pool, id, input);
    if (!s) return writeErr(reply, 404, "计划不存在");
    return writeJSON(reply, 200, scheduleWire(s));
  }

  app.delete("/api/schedules/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "计划编号无效");
    await deleteTaskSchedule(pool, id);
    return writeJSON(reply, 200, { ok: true });
  });

  async function setEnabled(req: FastifyRequest, reply: FastifyReply, enabled: boolean) {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "计划编号无效");
    await setTaskScheduleEnabled(pool, id, enabled);
    if (enabled) {
      const s = await getTaskSchedule(pool, id);
      if (s && s.startImmediately) await runTasks(s);
    }
    return writeJSON(reply, 200, { ok: true, enabled });
  }

  app.post("/api/schedules/:id/pause", (req, reply) => setEnabled(req, reply, false));
  app.post("/api/schedules/:id/resume", (req, reply) => setEnabled(req, reply, true));

  app.post("/api/schedules/:id/run-now", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "计划编号无效");
    const s = await getTaskSchedule(pool, id);
    if (!s) return writeErr(reply, 404, "计划不存在");
    await recordScheduleHistory(pool, s.id, null, "running", true, "手动立即运行");
    const { started, errors } = await runTasks(s);
    return writeJSON(reply, 200, { ok: true, started, errors });
  });
}
