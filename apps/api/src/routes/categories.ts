import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import {
  createCategory,
  deleteCategory,
  listCategories,
  renameCategory,
  type Category,
} from "../db/categories.js";
import { isUniqueViolation } from "../db/query.js";
import { writeErr, writeJSON } from "../http.js";

// Task category CRUD (mirrors server/task_categories.go). Categories group tasks
// in the console; deletion sets tasks.category_id NULL via FK.

export interface CategoryRoutesDeps {
  pool: Db;
}

function idParam(req: FastifyRequest): number | null {
  const p = req.params as { id?: string };
  const n = Number.parseInt(p.id ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function categoryDTO(c: Category): Record<string, unknown> {
  return {
    id: c.id,
    name: c.name,
    created_at: c.createdAt.toISOString(),
    updated_at: c.updatedAt.toISOString(),
    task_count: c.taskCount,
  };
}

export function categoryRoutes(app: FastifyInstance, deps: CategoryRoutesDeps): void {
  const { pool } = deps;

  app.get("/api/task-categories", async (_req: FastifyRequest, reply: FastifyReply) => {
    const rows = await listCategories(pool);
    return writeJSON(reply, 200, { categories: rows.map(categoryDTO) });
  });

  app.post("/api/task-categories", async (req: FastifyRequest, reply: FastifyReply) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const name = String(body.name ?? "").trim();
    if (name === "") return writeErr(reply, 400, "分类名称不能为空");
    try {
      const c = await createCategory(pool, name);
      return writeJSON(reply, 201, categoryDTO(c));
    } catch (err) {
      if (isUniqueViolation(err)) return writeErr(reply, 409, "分类名称已存在");
      throw err;
    }
  });

  app.patch("/api/task-categories/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "无效的分类编号");
    const body = (req.body ?? {}) as Record<string, unknown>;
    const name = String(body.name ?? "").trim();
    if (name === "") return writeErr(reply, 400, "分类名称不能为空");
    try {
      const c = await renameCategory(pool, id, name);
      if (!c) return writeErr(reply, 404, "分类不存在");
      return writeJSON(reply, 200, categoryDTO(c));
    } catch (err) {
      if (isUniqueViolation(err)) return writeErr(reply, 409, "分类名称已存在");
      throw err;
    }
  });

  app.delete("/api/task-categories/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "无效的分类编号");
    const ok = await deleteCategory(pool, id);
    if (!ok) return writeErr(reply, 404, "分类不存在");
    return writeJSON(reply, 200, { deleted: 1 });
  });
}
