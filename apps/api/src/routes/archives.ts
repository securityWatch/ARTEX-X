import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import {
  deleteTaskArchiveRow,
  getTaskArchive,
  listTaskArchives,
  queueTaskArchive,
  queueTaskArchiveDelete,
  queueTaskArchiveRestore,
  type TaskArchive,
} from "../db/archives.js";
import { writeErr, writeJSON } from "../http.js";

// Cold task archives (mirrors server/task_archives.go). The REST surface queues
// work (archive / restore / delete) and reads metadata; the actual packaging
// worker lands in a later milestone, so queued rows remain in their *_queued
// state. Response shapes match the reference struct tags.

export interface ArchiveRoutesDeps {
  pool: Db;
}

function pathId(v: string | undefined): number | null {
  const n = Number.parseInt(v ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function idParam(req: FastifyRequest): number | null {
  return pathId((req.params as { id?: string }).id);
}

function normalizeTaskIds(raw: unknown): { ids: number[]; invalid: string[] } {
  const ids: number[] = [];
  const invalid: string[] = [];
  const seen = new Set<number>();
  if (!Array.isArray(raw)) return { ids, invalid };
  for (const v of raw) {
    const s = String(v).trim();
    const n = Number.parseInt(s, 10);
    if (!Number.isFinite(n) || n <= 0) {
      invalid.push(s);
      continue;
    }
    if (!seen.has(n)) {
      seen.add(n);
      ids.push(n);
    }
  }
  return { ids, invalid };
}

function archiveWire(a: TaskArchive): Record<string, unknown> {
  const dto: Record<string, unknown> = {
    id: a.id,
    task_id: a.taskId,
    state: a.state,
    phase: a.phase,
    progress: a.progress,
    error: a.error,
    warnings: a.warnings,
    format_version: a.formatVersion,
    original_size: a.originalSize,
    compressed_size: a.compressedSize,
    task_name: a.taskName,
    task_description: a.taskDescription,
    task_goal: a.taskGoal,
    original_status: a.originalStatus,
    category_name: a.categoryNameSnapshot,
    source_task_ids: a.sourceTaskIds,
    remaining_timeout_seconds: a.remainingTimeoutSeconds,
    data_counts: a.dataCounts,
    aggregate_stats: a.aggregateStats,
    requested_at: a.requestedAt.toISOString(),
    created_at: a.createdAt.toISOString(),
    updated_at: a.updatedAt.toISOString(),
  };
  if (a.sha256) dto.sha256 = a.sha256;
  if (a.categoryIdSnapshot !== null) dto.category_id = a.categoryIdSnapshot;
  if (a.archivedAt) dto.archived_at = a.archivedAt.toISOString();
  return dto;
}

export function archiveRoutes(app: FastifyInstance, deps: ArchiveRoutesDeps): void {
  const { pool } = deps;

  app.get("/api/task-archives", async (req: FastifyRequest, reply: FastifyReply) => {
    const q = req.query as { page?: string; size?: string; q?: string; state?: string };
    const result = await listTaskArchives(pool, {
      q: q.q,
      state: q.state,
      page: q.page ? Number.parseInt(q.page, 10) : undefined,
      size: q.size ? Number.parseInt(q.size, 10) : undefined,
    });
    return writeJSON(reply, 200, {
      items: result.archives.map(archiveWire),
      total: result.total,
      page: result.page,
      size: result.size,
    });
  });

  app.get("/api/task-archives/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "归档 id 无效");
    const a = await getTaskArchive(pool, id);
    if (!a) return writeErr(reply, 404, "归档不存在");
    return writeJSON(reply, 200, archiveWire(a));
  });

  app.post("/api/tasks/:id/archive", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "任务 id 无效");
    const a = await queueTaskArchive(pool, id);
    if (!a) return writeErr(reply, 404, "任务不存在");
    return writeJSON(reply, 202, archiveWire(a));
  });

  app.post("/api/tasks/archive/batch", async (req: FastifyRequest, reply: FastifyReply) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const { ids, invalid } = normalizeTaskIds(b.task_ids ?? b.taskIds);
    if (ids.length === 0 && invalid.length === 0) return writeErr(reply, 400, "task_ids 不能为空");
    if (ids.length > 100) return writeErr(reply, 400, "一次最多处理 100 个任务");
    const items: Array<Record<string, unknown>> = [];
    for (const bad of invalid) items.push({ id: bad, ok: false, queued: false, error: "任务 id 无效" });
    for (const taskId of ids) {
      const a = await queueTaskArchive(pool, taskId);
      if (a) items.push({ id: String(taskId), ok: true, queued: true, archive_id: a.id });
      else items.push({ id: String(taskId), ok: false, queued: false, error: "任务不存在" });
    }
    return writeJSON(reply, 202, { items });
  });

  app.post("/api/task-archives/:id/restore", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "归档 id 无效");
    const a = await queueTaskArchiveRestore(pool, id);
    if (!a) return writeErr(reply, 404, "归档不存在");
    return writeJSON(reply, 202, archiveWire(a));
  });

  app.delete("/api/task-archives/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "归档 id 无效");
    const a = await queueTaskArchiveDelete(pool, id);
    if (!a) return writeErr(reply, 404, "归档不存在");
    return writeJSON(reply, 202, archiveWire(a));
  });

  async function actionBatch(req: FastifyRequest, reply: FastifyReply, action: "restore" | "delete") {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const { ids, invalid } = normalizeTaskIds(b.archive_ids ?? b.archiveIds);
    if (ids.length === 0 && invalid.length === 0) return writeErr(reply, 400, "archive_ids 不能为空");
    if (ids.length > 100) return writeErr(reply, 400, "一次最多处理 100 个归档");
    const items: Array<Record<string, unknown>> = [];
    for (const bad of invalid) items.push({ id: bad, ok: false, queued: false, error: "归档 id 无效" });
    for (const aid of ids) {
      const a = action === "restore" ? await queueTaskArchiveRestore(pool, aid) : await queueTaskArchiveDelete(pool, aid);
      if (a) items.push({ id: String(aid), ok: true, queued: true, archive_id: a.id });
      else items.push({ id: String(aid), ok: false, queued: false, error: "归档不存在" });
    }
    return writeJSON(reply, 202, { items });
  }

  app.post("/api/task-archives/restore/batch", (req, reply) => actionBatch(req, reply, "restore"));
  app.post("/api/task-archives/delete/batch", (req, reply) => actionBatch(req, reply, "delete"));

  // Exposed for the (deferred) delete worker + tests: hard-removes a metadata row.
  app.delete("/api/task-archives/:id/purge", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "归档 id 无效");
    await deleteTaskArchiveRow(pool, id);
    return writeJSON(reply, 200, { ok: true });
  });
}
