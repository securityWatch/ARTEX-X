import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Pool } from "pg";
import { query } from "../db/query.js";

interface AuditRow {
  id: string;
  created_at: Date;
  kind: string;
  method: string;
  path: string;
  status_code: number;
  remote_addr: string;
  forwarded_for: string;
  user_agent: string;
  token_fingerprint: string;
  username: string;
  task_id: string | null;
  request_id: string;
  detail: Record<string, unknown>;
}

export function auditRoutes(app: FastifyInstance, deps: { pool: Pool }): void {
  app.get("/api/audit/requests", async (req: FastifyRequest, reply: FastifyReply) => {
    const q = req.query as { limit?: string; kind?: string; task_id?: string; offset?: string };
    const limit = Math.min(500, Math.max(1, Number.parseInt(q.limit ?? "100", 10) || 100));
    const offset = Math.max(0, Number.parseInt(q.offset ?? "0", 10) || 0);
    const params: unknown[] = [];
    const where: string[] = [];
    if (q.kind) {
      params.push(q.kind);
      where.push(`kind = $${params.length}`);
    }
    if (q.task_id) {
      params.push(Number.parseInt(q.task_id, 10));
      where.push(`task_id = $${params.length}`);
    }
    params.push(limit, offset);
    const rows = await query<AuditRow>(
      deps.pool,
      `SELECT id, created_at, kind, method, path, status_code, remote_addr, forwarded_for,
              user_agent, token_fingerprint, username, task_id, request_id, detail
         FROM request_audit
         ${where.length ? `WHERE ${where.join(" AND ")}` : ""}
        ORDER BY id DESC
        LIMIT $${params.length - 1} OFFSET $${params.length}`,
      params,
    );
    return reply.send({
      items: rows.map((r) => ({
        id: Number(r.id),
        created_at: r.created_at.toISOString(),
        kind: r.kind,
        method: r.method,
        path: r.path,
        status_code: r.status_code,
        remote_addr: r.remote_addr,
        forwarded_for: r.forwarded_for,
        user_agent: r.user_agent,
        token_fingerprint: r.token_fingerprint,
        username: r.username,
        task_id: r.task_id === null ? null : Number(r.task_id),
        request_id: r.request_id,
        detail: r.detail,
      })),
    });
  });
}
