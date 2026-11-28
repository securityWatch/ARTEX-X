import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import {
  createTemplate,
  deleteTemplate,
  listTemplates,
  patchTemplate,
  type Template,
  type TemplatePatch,
} from "../db/templates.js";
import { isUniqueViolation } from "../db/query.js";
import { writeErr, writeJSON } from "../http.js";

// Task template CRUD (mirrors server/task_templates.go). Templates are reusable
// description/goal/worker/intercept-rule presets.

export interface TemplateRoutesDeps {
  pool: Db;
}

function idParam(req: FastifyRequest): number | null {
  const p = req.params as { id?: string };
  const n = Number.parseInt(p.id ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function templateDTO(t: Template): Record<string, unknown> {
  return {
    id: t.id,
    name: t.name,
    description: t.description,
    goal: t.goal,
    remark: t.remark,
    category_id: t.categoryId,
    intercept_rules: t.interceptRules,
    worker_count: t.workerCount,
    created_at: t.createdAt.toISOString(),
    updated_at: t.updatedAt.toISOString(),
  };
}

function numOrNull(v: unknown): number | null {
  if (v === null || v === undefined || v === "") return null;
  const n = typeof v === "number" ? v : Number(v);
  return Number.isFinite(n) ? n : null;
}

export function templateRoutes(app: FastifyInstance, deps: TemplateRoutesDeps): void {
  const { pool } = deps;

  app.get("/api/task-templates", async (_req: FastifyRequest, reply: FastifyReply) => {
    const rows = await listTemplates(pool);
    return writeJSON(reply, 200, { templates: rows.map(templateDTO) });
  });

  app.post("/api/task-templates", async (req: FastifyRequest, reply: FastifyReply) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const name = String(b.name ?? "").trim();
    if (name === "") return writeErr(reply, 400, "模板名称不能为空");
    try {
      const t = await createTemplate(pool, {
        name,
        description: String(b.description ?? ""),
        goal: String(b.goal ?? ""),
        remark: typeof b.remark === "string" ? b.remark : "",
        categoryId: numOrNull(b.category_id ?? b.categoryId),
        interceptRules: Array.isArray(b.intercept_rules) ? b.intercept_rules : [],
        workerCount: numOrNull(b.worker_count ?? b.workerCount) ?? 0,
      });
      return writeJSON(reply, 201, templateDTO(t));
    } catch (err) {
      if (isUniqueViolation(err)) return writeErr(reply, 409, "模板名称已存在");
      throw err;
    }
  });

  app.patch("/api/task-templates/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "无效的模板编号");
    const b = (req.body ?? {}) as Record<string, unknown>;
    const patch: TemplatePatch = {};
    if (typeof b.name === "string") {
      if (b.name.trim() === "") return writeErr(reply, 400, "模板名称不能为空");
      patch.name = b.name;
    }
    if (typeof b.description === "string") patch.description = b.description;
    if (typeof b.goal === "string") patch.goal = b.goal;
    if (typeof b.remark === "string") patch.remark = b.remark;
    if (b.category_id !== undefined || b.categoryId !== undefined) patch.categoryId = numOrNull(b.category_id ?? b.categoryId);
    if (Array.isArray(b.intercept_rules)) patch.interceptRules = b.intercept_rules;
    if (b.worker_count !== undefined || b.workerCount !== undefined) {
      patch.workerCount = numOrNull(b.worker_count ?? b.workerCount) ?? 0;
    }
    if (Object.keys(patch).length === 0) return writeErr(reply, 400, "没有需要更新的字段");
    try {
      const t = await patchTemplate(pool, id, patch);
      if (!t) return writeErr(reply, 404, "模板不存在");
      return writeJSON(reply, 200, templateDTO(t));
    } catch (err) {
      if (isUniqueViolation(err)) return writeErr(reply, 409, "模板名称已存在");
      throw err;
    }
  });

  app.delete("/api/task-templates/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "无效的模板编号");
    const ok = await deleteTemplate(pool, id);
    if (!ok) return writeErr(reply, 404, "模板不存在");
    return writeJSON(reply, 200, { deleted: 1 });
  });
}
