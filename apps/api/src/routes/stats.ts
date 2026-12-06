import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import { query, queryOne, toNum } from "../db/query.js";
import { getDefaultLlmProfile } from "../db/llm.js";
import type { AppConfig } from "../config.js";
import { writeJSON } from "../http.js";

// GET /api/stats — dashboard counters (mirrors server/server.go stats, reduced to
// the DB-backed parts; engine/traffic live state lands with their subsystems).

interface StatsDeps {
  pool: Db;
  config: AppConfig;
}

export function statsRoutes(app: FastifyInstance, deps: StatsDeps): void {
  const { pool, config } = deps;

  app.get("/api/stats", async (_req: FastifyRequest, reply: FastifyReply) => {
    const out: Record<string, unknown> = { engine_mode: "idle" };

    let llmConfigured = config.llm.apiKey.trim() !== "" || config.llm.model.trim() !== "";
    if (!llmConfigured) {
      try {
        llmConfigured = (await getDefaultLlmProfile(pool)) !== null;
      } catch {
        llmConfigured = false;
      }
    }
    out.llm_configured = llmConfigured;

    try {
      const rows = await query<{ type: string; c: string }>(pool, `SELECT type, count(*) AS c FROM assets GROUP BY type`);
      const counts: Record<string, number> = {};
      let total = 0;
      for (const r of rows) {
        const n = toNum(r.c);
        counts[r.type] = n;
        total += n;
      }
      out.assets = total;
      out.asset_counts = counts;
    } catch {
      /* leave assets unset on read failure */
    }

    try {
      const row = await queryOne<{ c: string }>(pool, `SELECT count(*) AS c FROM tasks WHERE deleted_at IS NULL`);
      out.tasks = toNum(row?.c);
    } catch {
      /* ignore */
    }

    writeJSON(reply, 200, out);
  });
}
