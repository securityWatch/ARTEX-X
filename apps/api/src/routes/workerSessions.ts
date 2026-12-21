import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Pool } from "pg";
import { query } from "../db/query.js";

interface SessionRow {
  session_key: string;
  intent_id: string;
  worker: string;
  status: string;
  message_count: string;
  error: string;
  created_at: Date;
  updated_at: Date;
  completed_at: Date | null;
}

interface ToolRow {
  id: string;
  tool_use_id: string;
  tool: string;
  input: unknown;
  status: string;
  output: string;
  is_error: boolean;
  started_at: Date;
  finished_at: Date | null;
  duration_ms: string;
}

export function workerSessionRoutes(app: FastifyInstance, deps: { pool: Pool }): void {
  app.get("/api/tasks/:id/worker-sessions", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = Number.parseInt((req.params as { id: string }).id, 10);
    if (!Number.isFinite(id)) return reply.code(400).send({ error: "invalid task id" });
    const q = req.query as { intent_id?: string; limit?: string };
    const limit = Math.min(200, Math.max(1, Number.parseInt(q.limit ?? "50", 10) || 50));
    const params: unknown[] = [id];
    let where = "task_id = $1";
    if (q.intent_id) {
      params.push(Number.parseInt(q.intent_id, 10));
      where += ` AND intent_id = $${params.length}`;
    }
    params.push(limit);
    const rows = await query<SessionRow>(
      deps.pool,
      `SELECT session_key, intent_id, worker, status, error, created_at, updated_at, completed_at,
              jsonb_array_length(messages)::text AS message_count
         FROM worker_sessions
        WHERE ${where}
        ORDER BY id DESC
        LIMIT $${params.length}`,
      params,
    );
    return reply.send({
      items: rows.map((r) => ({
        session_key: r.session_key,
        intent_id: Number(r.intent_id),
        worker: r.worker,
        status: r.status,
        message_count: Number(r.message_count),
        error: r.error,
        created_at: r.created_at.toISOString(),
        updated_at: r.updated_at.toISOString(),
        completed_at: r.completed_at?.toISOString() ?? null,
      })),
    });
  });

  app.get("/api/tasks/:id/worker-sessions/:key/tools", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = Number.parseInt((req.params as { id: string }).id, 10);
    const key = (req.params as { key: string }).key;
    if (!Number.isFinite(id) || !key) return reply.code(400).send({ error: "invalid task/session" });
    const rows = await query<ToolRow>(
      deps.pool,
      `SELECT id, tool_use_id, tool, input, status, output, is_error, started_at, finished_at, duration_ms
         FROM worker_tool_runs
        WHERE task_id = $1 AND session_key = $2
        ORDER BY id`,
      [id, key],
    );
    return reply.send({
      items: rows.map((r) => ({
        id: Number(r.id),
        tool_use_id: r.tool_use_id,
        tool: r.tool,
        input: r.input,
        status: r.status,
        output: r.output,
        is_error: r.is_error,
        started_at: r.started_at.toISOString(),
        finished_at: r.finished_at?.toISOString() ?? null,
        duration_ms: Number(r.duration_ms),
      })),
    });
  });
}
