import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import { listLogsBefore, recentLogs } from "../db/logs.js";
import { logSink } from "../logsink.js";
import { queryInt, startSSE, writeErr, writeJSON } from "../http.js";

// Backend log endpoints, mirroring server/server.go getLogs/getLogsHistory/
// streamLogs. The in-memory ring (logsink.ts) is the live source; the DB backs
// history pagination.

interface LogDeps {
  pool: Db;
}

export function logRoutes(app: FastifyInstance, deps: LogDeps): void {
  const { pool } = deps;

  // GET /api/logs?since=<seq>&limit=<n> — recent ring lines (newest last).
  app.get("/api/logs", async (req: FastifyRequest, reply: FastifyReply) => {
    const since = queryInt(req, "since", 0);
    const limit = queryInt(req, "limit", 500);
    const { lines, cursor } = logSink.recent(since, limit);
    writeJSON(reply, 200, { items: lines, cursor });
  });

  // GET /api/logs/history?before=<db_id>&limit=<n> — older rows from the DB.
  app.get("/api/logs/history", async (req: FastifyRequest, reply: FastifyReply) => {
    const before = queryInt(req, "before", 0);
    let limit = queryInt(req, "limit", 200);
    if (limit > 500) limit = 500;
    let rows;
    try {
      rows = before <= 0 ? await recentLogs(pool, limit) : await listLogsBefore(pool, before, limit);
    } catch (err) {
      return writeErr(reply, 500, `db: ${String(err)}`);
    }
    const items = rows.map((r) => ({
      seq: 0,
      db_id: r.id,
      ts: r.createdAt.toISOString(),
      level: r.level,
      tag: r.tag,
      text: r.text,
    }));
    writeJSON(reply, 200, { items, has_more: rows.length === limit });
  });

  // GET /api/logs/stream?since=<seq> — live SSE tail with history replay.
  app.get("/api/logs/stream", async (req: FastifyRequest, reply: FastifyReply) => {
    let since = queryInt(req, "since", 0);
    const sse = startSSE(reply);
    // Subscribe BEFORE replaying so no line is lost; the closure refers to the
    // mutable `since`, which is advanced to the replay cursor right after.
    const unsub = logSink.subscribe((l) => {
      if (l.seq <= since) return;
      since = l.seq;
      sse.send(JSON.stringify(l));
    });
    const { lines, cursor } = logSink.recent(since, 1000);
    for (const l of lines) sse.send(JSON.stringify(l));
    if (cursor > since) since = cursor;

    const ping = setInterval(() => sse.ping(), 20_000);
    sse.onClose(() => {
      clearInterval(ping);
      unsub();
    });
  });
}
