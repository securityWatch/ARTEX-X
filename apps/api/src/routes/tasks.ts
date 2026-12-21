import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import {
  createTaskWithExploration,
  getTask,
  inheritTaskContext,
  listTasks,
  taskFacets,
  type Task,
} from "../db/tasks.js";
import { tokenResultTotal, tokenTotalsAll } from "../db/exploration.js";
import { getTemplate } from "../db/templates.js";
import { taskDTO } from "../dto/task.js";
import type { Manager } from "../engine/manager.js";
import { writeErr, writeJSON } from "../http.js";

// Task surface: create (optionally from a template) / list / get / lifecycle.
// The richer control / metadata / scope / goals / constraints / LLM / files /
// archives / schedules surface lives in dedicated route modules (taskMeta,
// taskScopeGoals, taskFiles, archives, schedules).

export interface TaskRoutesDeps {
  pool: Db;
  manager: Manager;
}

function intParam(req: FastifyRequest): number | null {
  const p = req.params as { id?: string };
  const n = Number.parseInt(p.id ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function str(v: unknown): string {
  return typeof v === "string" ? v.trim() : "";
}
function num(v: unknown): number | undefined {
  if (v === null || v === undefined) return undefined;
  const n = typeof v === "number" ? v : Number(v);
  return Number.isFinite(n) ? n : undefined;
}

export function taskRoutes(app: FastifyInstance, deps: TaskRoutesDeps): void {
  const { pool, manager } = deps;

  app.post("/api/tasks", async (req: FastifyRequest, reply: FastifyReply) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    // A template pre-fills description/goal/remark/category/worker/coverage; any
    // explicit body field still wins.
    const templateId = num(body.template_id) ?? num(body.templateId);
    const tpl = templateId ? await getTemplate(pool, templateId) : null;
    if (templateId && !tpl) return writeErr(reply, 404, "template not found");

    const description = str(body.description) || tpl?.description || "";
    const goal = str(body.goal) || tpl?.goal || "";
    if (!goal) return writeErr(reply, 400, "goal required");
    // Optional parent makes this task a child (or a pivot when the parent is
    // already a child). root_task_id is the stable anchor used by the tree view
    // and by descendant-scoped finding/traffic queries.
    const parentTaskId = num(body.parent_task_id) ?? num(body.parentTaskId);
    const parent = parentTaskId ? await getTask(pool, parentTaskId) : null;
    if (parentTaskId && !parent) return writeErr(reply, 404, "parent task not found");
    if (parent && (parent.taskDepth ?? 1) >= 3) return writeErr(reply, 400, "任务层级最多 3 层");
    const rootTaskId = parent ? (parent.rootTaskId ?? parent.id) : null;
    const taskKind = parent ? (parent.taskKind === "root" ? "child" : "pivot") : "root";
    const taskDepth = parent ? (parent.taskDepth ?? 1) + 1 : 1;
    const task = await createTaskWithExploration(pool, {
      name: str(body.name) || tpl?.name || "",
      description: description || goal,
      goal,
      workerCount: num(body.worker_count) ?? num(body.workerCount) ?? parent?.workerCount ?? tpl?.workerCount ?? 0,
      timeoutSeconds: num(body.timeout_seconds) ?? num(body.timeoutSeconds) ?? 0,
      budgetTokens: Math.max(0, Math.trunc(num(body.budget_tokens) ?? num(body.budgetTokens) ?? parent?.budgetTokens ?? 0)),
      budgetTurns: Math.max(0, Math.trunc(num(body.budget_turns) ?? num(body.budgetTurns) ?? parent?.budgetTurns ?? 0)),
      intentBudgetTokens: Math.max(
        0,
        Math.trunc(num(body.intent_budget_tokens) ?? num(body.intentBudgetTokens) ?? parent?.intentBudgetTokens ?? 0),
      ),
      intentBudgetTurns: Math.max(
        0,
        Math.trunc(num(body.intent_budget_turns) ?? num(body.intentBudgetTurns) ?? parent?.intentBudgetTurns ?? 0),
      ),
      llmProfileId: num(body.llm_profile_id) ?? num(body.llmProfileId) ?? parent?.llmProfileId ?? null,
      coverageEnabled:
        body.coverage_enabled === undefined ? (parent?.coverageEnabled ?? true) : !!body.coverage_enabled,
      planHeartbeatSeconds: num(body.plan_heartbeat_seconds) ?? undefined,
      shareGlobalAssets: !!(body.share_global_assets ?? body.shareGlobalAssets ?? parent?.shareGlobalAssets),
      remark: str(body.remark) || tpl?.remark || "",
      categoryId: num(body.category_id) ?? num(body.categoryId) ?? parent?.categoryId ?? tpl?.categoryId ?? null,
      parentTaskId: parent ? parent.id : null,
      rootTaskId,
      taskKind,
      taskDepth,
    });
    if (parent) await inheritTaskContext(pool, task.id, parent.id);
    // Kick off the engine immediately so a freshly created task actually starts
    // running — the console has no separate "start" affordance for created tasks.
    // Queued tasks stay queued (governed by the concurrency loop); skip if running.
    if (!task.queued && !manager.isRunning(task.id)) {
      void manager.start(task.id).catch(() => {});
    }
    (req as FastifyRequest & { auditTaskId?: number; auditDetail?: Record<string, unknown> }).auditTaskId = task.id;
    (req as FastifyRequest & { auditDetail?: Record<string, unknown> }).auditDetail = {
      parent_task_id: task.parentTaskId,
      root_task_id: task.rootTaskId,
      task_kind: task.taskKind,
      task_depth: task.taskDepth,
      worker_count: task.workerCount,
      name: task.name,
    };
    // Reference createTask writes the bare TaskDTO with 201 (not a {task:...} wrapper).
    return writeJSON(reply, 201, taskDTO(task));
  });

  app.get("/api/tasks", async (req: FastifyRequest, reply: FastifyReply) => {
    const q = req.query as { limit?: string; status?: string };
    const limit = q.limit ? Number.parseInt(q.limit, 10) : 100;
    const rows = await listTasks(pool, {
      limit: Number.isFinite(limit) ? limit : 100,
      status: (q.status as Task["status"]) || undefined,
    });
    const tokenMap = await tokenTotalsAll(pool);
    const facets = await taskFacets(pool, rows);
    return writeJSON(reply, 200, {
      tasks: rows.map((t) => taskDTO(t, tokenMap.get(t.explorationId), facets.get(t.id))),
    });
  });

  app.get("/api/tasks/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = intParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const t = await getTask(pool, id);
    if (!t) return writeErr(reply, 404, "task not found");
    const tokens = await tokenResultTotal(pool, t.explorationId);
    const facets = await taskFacets(pool, [t]);
    // Reference getTask writes the bare TaskDTO; the web client reads name/goal/id
    // directly off this response (running state comes from /api/stats).
    return writeJSON(reply, 200, taskDTO(t, tokens, facets.get(t.id)));
  });

  app.post("/api/tasks/:id/start", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = intParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const ok = await manager.start(id);
    if (!ok) return writeErr(reply, 409, "task already running or not found");
    return writeJSON(reply, 200, { ok: true, status: "running" });
  });

  app.post("/api/tasks/:id/stop", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = intParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const ok = manager.requestStop(id, "stopped");
    if (!ok) return writeErr(reply, 409, "task not running");
    return writeJSON(reply, 200, { ok: true });
  });

  app.post("/api/tasks/:id/pause", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = intParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const ok = manager.pause(id);
    if (!ok) return writeErr(reply, 409, "task not running");
    return writeJSON(reply, 200, { ok: true });
  });

  app.post("/api/tasks/:id/resume", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = intParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const ok = await manager.resume(id);
    if (!ok) return writeErr(reply, 409, "task already running or not found");
    return writeJSON(reply, 200, { ok: true });
  });
}
