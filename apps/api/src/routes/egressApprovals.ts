import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Pool } from "pg";
import { decideEgressApproval, listEgressApprovals } from "../db/egressApprovals.js";
import { writeErr, writeJSON } from "../http.js";

/** Human approval queue for temporary out-of-scope egress. */
export function egressApprovalRoutes(app: FastifyInstance, deps: { pool: Pool }): void {
  app.get("/api/egress-approvals", async (req, reply) => {
    const q = req.query as { status?: string; task_id?: string; limit?: string };
    const taskId = q.task_id ? Number.parseInt(q.task_id, 10) : undefined;
    const rows = await listEgressApprovals(deps.pool, {
      status: q.status || undefined,
      taskId: Number.isFinite(taskId) && taskId! > 0 ? taskId : undefined,
      limit: q.limit ? Number.parseInt(q.limit, 10) : 100,
    });
    return writeJSON(reply, 200, { approvals: rows });
  });

  const decide = async (req: FastifyRequest, reply: FastifyReply, forceAction?: "allow" | "deny") => {
    const id = Number.parseInt((req.params as { id?: string }).id ?? "", 10);
    if (!Number.isFinite(id) || id <= 0) return writeErr(reply, 400, "invalid id");
    const b = (req.body ?? {}) as { action?: string; ttl_seconds?: number; ttlSeconds?: number };
    const action = forceAction ?? (b.action === "allow" || b.action === "deny" ? b.action : null);
    if (!action) return writeErr(reply, 400, "action must be allow or deny");
    const ttl = Number(b.ttl_seconds ?? b.ttlSeconds ?? 1800);
    const out = await decideEgressApproval(deps.pool, id, action, Number.isFinite(ttl) ? ttl : 1800, "admin");
    if (!out) return writeErr(reply, 404, "pending approval not found");
    return writeJSON(reply, 200, { approval: out });
  };

  app.post("/api/egress-approvals/:id/decide", decide);
  app.post("/api/egress-approvals/:id/approve", async (req, reply) => decide(req, reply, "allow"));
  app.post("/api/egress-approvals/:id/deny", async (req, reply) => decide(req, reply, "deny"));
}
