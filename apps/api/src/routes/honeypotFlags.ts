import type { FastifyInstance } from "fastify";
import type { Pool } from "pg";
import { getTask } from "../db/tasks.js";
import { clearHoneypotFlag, getHoneypotFlag } from "../db/honeypotFlags.js";
import { deleteDeceptionRoutes, listDeceptionRoutes } from "../db/deceptionRoutes.js";
import { writeErr, writeJSON } from "../http.js";

/** Read/clear the root task tree's honeypot suspicion flag after human review. */
export function honeypotFlagRoutes(app: FastifyInstance, deps: { pool: Pool }): void {
  async function resolveRoot(id: number): Promise<number | null> {
    const task = await getTask(deps.pool, id);
    if (!task) return null;
    return task.rootTaskId ?? task.id;
  }

  app.get("/api/tasks/:id/honeypot-flag", async (req, reply) => {
    const id = Number.parseInt((req.params as { id?: string }).id ?? "", 10);
    const rootId = Number.isFinite(id) ? await resolveRoot(id) : null;
    if (!rootId) return writeErr(reply, 404, "task not found");
    const flag = await getHoneypotFlag(deps.pool, rootId);
    return writeJSON(reply, 200, { flagged: !!flag, flag });
  });

  app.delete("/api/tasks/:id/honeypot-flag", async (req, reply) => {
    const id = Number.parseInt((req.params as { id?: string }).id ?? "", 10);
    const rootId = Number.isFinite(id) ? await resolveRoot(id) : null;
    if (!rootId) return writeErr(reply, 404, "task not found");
    const cleared = await clearHoneypotFlag(deps.pool, rootId);
    return writeJSON(reply, 200, { cleared, flagged: false });
  });

  app.get("/api/tasks/:id/deception-routes", async (req, reply) => {
    const id = Number.parseInt((req.params as { id?: string }).id ?? "", 10);
    const rootId = Number.isFinite(id) ? await resolveRoot(id) : null;
    if (!rootId) return writeErr(reply, 404, "task not found");
    return writeJSON(reply, 200, { routes: await listDeceptionRoutes(deps.pool, rootId) });
  });

  app.delete("/api/tasks/:id/deception-routes", async (req, reply) => {
    const id = Number.parseInt((req.params as { id?: string }).id ?? "", 10);
    const rootId = Number.isFinite(id) ? await resolveRoot(id) : null;
    if (!rootId) return writeErr(reply, 404, "task not found");
    const route = (req.query as { route?: string } | undefined)?.route;
    return writeJSON(reply, 200, { cleared: await deleteDeceptionRoutes(deps.pool, rootId, route) });
  });
}
