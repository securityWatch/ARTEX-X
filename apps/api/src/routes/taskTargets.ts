import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import { getTask } from "../db/tasks.js";
import { buildTaskTargets } from "../db/targets.js";
import { queryStr, writeErr, writeJSON } from "../http.js";
import type { Traffic } from "../subsystems/traffic/store.js";

// Target hierarchy for a task: domain/IP nodes with finding + traffic rollups
// and the owning task ids. Used by the task detail "目标视图" and by the traffic
// view to show which target/task a recorded host belongs to.

export interface TaskTargetsDeps {
  pool: Db;
  traffic: () => Traffic | null;
}

export function taskTargetsRoutes(app: FastifyInstance, deps: TaskTargetsDeps): void {
  app.get("/api/tasks/:id/targets", async (req: FastifyRequest, reply: FastifyReply) => {
    const raw = (req.params as { id?: string }).id ?? "";
    const id = Number.parseInt(raw, 10);
    if (!Number.isFinite(id) || id <= 0) return writeErr(reply, 400, "invalid id");
    const task = await getTask(deps.pool, id);
    if (!task) return writeErr(reply, 404, "task not found");
    const includeDescendants = queryStr(req, "include_descendants") !== "0";
    const result = await buildTaskTargets(deps.pool, task, deps.traffic(), includeDescendants);
    return writeJSON(reply, 200, result);
  });
}
