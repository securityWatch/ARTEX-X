import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import { getTask } from "../db/tasks.js";
import {
  decideDiscovery,
  listDiscoveries,
  type DiscoveryStatus,
} from "../db/discovery.js";
import type { Manager } from "../engine/manager.js";
import { queryStr, writeErr, writeJSON } from "../http.js";

// Discovery queue for the root task. Public discoveries arrive here from child
// tasks; unknown/out-of-scope entries wait for a human accept/reject. Internal
// discoveries never appear in this queue (they stay on the reporting child).

export interface TaskDiscoveriesDeps {
  pool: Db;
  manager: Manager;
}

function pathId(raw: string | undefined): number | null {
  const n = Number.parseInt(raw ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

const STATUSES = new Set<DiscoveryStatus>(["pending", "accepted", "duplicate", "rejected", "local"]);

export function taskDiscoveriesRoutes(app: FastifyInstance, deps: TaskDiscoveriesDeps): void {
  app.get("/api/tasks/:id/discoveries", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = pathId((req.params as { id?: string }).id);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const task = await getTask(deps.pool, id);
    if (!task) return writeErr(reply, 404, "task not found");
    const rootTaskId = task.rootTaskId ?? task.id;
    const statusRaw = queryStr(req, "status");
    const status = STATUSES.has(statusRaw as DiscoveryStatus) ? (statusRaw as DiscoveryStatus) : undefined;
    const events = (await listDiscoveries(deps.pool, rootTaskId, status)).filter((event) =>
      task.parentTaskId === null
        ? event.status !== "local"
        : event.reporterTaskId === task.id || event.ownerTaskId === task.id,
    );
    return writeJSON(reply, 200, {
      discoveries: events.map((event) => ({
        id: String(event.id),
        root_task_id: String(event.rootTaskId),
        reporter_task_id: event.reporterTaskId === null ? null : String(event.reporterTaskId),
        target: event.target,
        canonical_key: event.canonicalKey,
        target_kind: event.targetKind,
        reachability: event.reachability,
        scope_verdict: event.scopeVerdict,
        status: event.status,
        owner_task_id: event.ownerTaskId === null ? null : String(event.ownerTaskId),
        reason: event.reason,
        evidence: event.evidence,
        source: event.source,
        created_at: event.createdAt.toISOString(),
        updated_at: event.updatedAt.toISOString(),
      })),
    });
  });

  app.post("/api/tasks/:id/discoveries/:discoveryID/decide", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = pathId((req.params as { id?: string }).id);
    const discoveryID = pathId((req.params as { discoveryID?: string }).discoveryID);
    if (id === null || discoveryID === null) return writeErr(reply, 400, "invalid id");
    const task = await getTask(deps.pool, id);
    if (!task) return writeErr(reply, 404, "task not found");
    if (task.parentTaskId !== null) return writeErr(reply, 400, "only the root task can decide discoveries");
    const body = (req.body ?? {}) as Record<string, unknown>;
    const action = body.action === "reject" ? "reject" : "accept";
    const reason = typeof body.reason === "string" ? body.reason : "";
    try {
      const owner = await decideDiscovery(
        deps.pool,
        task,
        discoveryID,
        action,
        reason,
        (childId) => deps.manager.start(childId),
      );
      return writeJSON(reply, 200, { action, owner_task_id: owner === 0 ? null : String(owner) });
    } catch (error) {
      return writeErr(reply, 400, error instanceof Error ? error.message : String(error));
    }
  });
}
