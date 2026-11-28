import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import type { Manager } from "../engine/manager.js";
import { queryStr, writeErr, writeJSON } from "../http.js";
import { resolveTask } from "./resolveTask.js";

// Small odds-and-ends endpoints that don't belong to a larger subsystem:
//   POST /api/gc      — GC stub (asset store GC not yet wired → removed 0)
//   GET  /api/audit   — per-task guard audit trail (guard slots empty for now)
//   POST /api/active  — mark a task active and resume its engine (idempotent)
// Mirrors server/server.go getAudit/gc/setActive.

export interface MiscDeps {
  pool: Db;
  manager: Manager;
}

export function miscRoutes(app: FastifyInstance, deps: MiscDeps): void {
  const { pool, manager } = deps;

  app.post("/api/gc", async (_req: FastifyRequest, reply: FastifyReply) => {
    writeJSON(reply, 200, { removed: 0 });
  });

  app.get("/api/audit", async (req: FastifyRequest, reply: FastifyReply) => {
    const t = await resolveTask(pool, queryStr(req, "task"));
    if (!t) {
      writeJSON(reply, 200, []);
      return;
    }
    // Guard audit/attribution slots are populated once the guard subsystem
    // records per-task decisions; until then the shape is empty arrays.
    writeJSON(reply, 200, { entries: [], attributions: [] });
  });

  app.post("/api/active", async (req: FastifyRequest, reply: FastifyReply) => {
    const body = req.body;
    const in_ = body && typeof body === "object" && !Array.isArray(body) ? (body as Record<string, unknown>) : {};
    const id = typeof in_.id === "string" ? in_.id : "";
    const t = await resolveTask(pool, id);
    if (!t) {
      writeErr(reply, 404, "task not found");
      return;
    }
    // Queued tasks are only opened for viewing (concurrency is governed by the
    // reconcile loop); everything else resumes its engine when not already running.
    if (!t.queued && !manager.isRunning(t.id)) {
      void manager.start(t.id).catch(() => {});
    }
    writeJSON(reply, 200, { active: id });
  });
}
