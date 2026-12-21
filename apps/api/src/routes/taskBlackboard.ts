import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import { getTask } from "../db/tasks.js";
import {
  deleteBlackboard,
  listBlackboard,
  writeBlackboard,
  type BlackboardScope,
  type BlackboardVisibility,
} from "../db/blackboard.js";
import { queryStr, writeErr, writeJSON } from "../http.js";

// Shared blackboard surface for the task tree. Reads are visibility-filtered by
// the task hierarchy; only the root may write the global scope.

export interface TaskBlackboardDeps {
  pool: Db;
}

function pathId(raw: string | undefined): number | null {
  const n = Number.parseInt(raw ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

export function taskBlackboardRoutes(app: FastifyInstance, deps: TaskBlackboardDeps): void {
  app.get("/api/tasks/:id/blackboard", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = pathId((req.params as { id?: string }).id);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const task = await getTask(deps.pool, id);
    if (!task) return writeErr(reply, 404, "task not found");
    const includeDescendants = queryStr(req, "include_descendants") !== "0";
    const entries = await listBlackboard(deps.pool, task, includeDescendants);
    return writeJSON(reply, 200, {
      entries: entries.map((entry) => ({
        id: String(entry.id),
        root_task_id: String(entry.rootTaskId),
        task_id: String(entry.taskId),
        task_name: entry.taskName ?? "",
        task_kind: entry.taskKind ?? "",
        scope: entry.scope,
        namespace: entry.namespace,
        key: entry.key,
        value: entry.value,
        visibility: entry.visibility,
        created_at: entry.createdAt.toISOString(),
        updated_at: entry.updatedAt.toISOString(),
      })),
    });
  });

  app.post("/api/tasks/:id/blackboard", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = pathId((req.params as { id?: string }).id);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const task = await getTask(deps.pool, id);
    if (!task) return writeErr(reply, 404, "task not found");
    const body = (req.body ?? {}) as Record<string, unknown>;
    const key = typeof body.key === "string" ? body.key.trim() : "";
    if (key === "") return writeErr(reply, 400, "key required");
    const scope = body.scope === "global" ? ("global" as BlackboardScope) : ("task" as BlackboardScope);
    const visibility =
      body.visibility === "root_only" || body.visibility === "local"
        ? (body.visibility as BlackboardVisibility)
        : ("tree" as BlackboardVisibility);
    try {
      const entry = await writeBlackboard(deps.pool, task, {
        scope,
        visibility,
        namespace: typeof body.namespace === "string" ? body.namespace : "note",
        key,
        value: body.value ?? {},
      });
      return writeJSON(reply, 200, { id: String(entry.id) });
    } catch (error) {
      return writeErr(reply, 400, error instanceof Error ? error.message : String(error));
    }
  });

  app.delete("/api/tasks/:id/blackboard/:entryID", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = pathId((req.params as { id?: string }).id);
    const entryID = pathId((req.params as { entryID?: string }).entryID);
    if (id === null || entryID === null) return writeErr(reply, 400, "invalid id");
    const task = await getTask(deps.pool, id);
    if (!task) return writeErr(reply, 404, "task not found");
    const deleted = await deleteBlackboard(deps.pool, task, entryID);
    if (!deleted) return writeErr(reply, 404, "entry not found");
    return writeJSON(reply, 200, { deleted: true });
  });
}
