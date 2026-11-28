import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import { exploration } from "../db/exploration.js";
import { countsByType } from "../db/assets.js";
import { writeErr } from "../http.js";
import { queryStr } from "../http.js";
import { resolveTask } from "./resolveTask.js";
import { renderReport } from "../subsystems/report/report.js";

// Deliverable Markdown report (mirrors GET /api/report → getReport). Findings are
// the task's kind='finding' exploration nodes; asset counts are the global
// rollup for the six asset types, exactly as the reference reports them.

const REPORT_ASSET_TYPES = ["root_domain", "ip", "subdomain", "app", "service", "endpoint"] as const;

export function reportRoutes(app: FastifyInstance, deps: { pool: Db }): void {
  const { pool } = deps;

  app.get("/api/report", async (req: FastifyRequest, reply: FastifyReply) => {
    const task = await resolveTask(pool, queryStr(req, "task"));
    if (!task) {
      writeErr(reply, 404, "no active task");
      return;
    }
    // Reference ListByKind is newest-first (id DESC); ours is ASC, so reverse to
    // preserve the stable-sort tie order before severity sorting.
    const findings = (await exploration(pool, task.explorationId).listByKind("finding", 1000)).reverse();

    const global = await countsByType(pool);
    const assetCounts: Record<string, number> = {};
    for (const ty of REPORT_ASSET_TYPES) {
      const c = global[ty] ?? 0;
      if (c > 0) assetCounts[ty] = Math.min(c, 100000);
    }

    const md = renderReport({
      title: task.description,
      goal: task.goal,
      generatedAt: new Date(),
      assetCounts,
      findings,
    });
    reply.code(200).header("Content-Type", "text/markdown; charset=utf-8").send(md);
  });
}
