import type { Pool } from "pg";
import { exec, query, toNum } from "./query.js";
import type { QuarantinedRoute, StoredQuarantinedRoute } from "../agent/deception.js";

/** Persisted route-level decoy quarantine rows for a task tree. */
export async function upsertDeceptionRoutes(
  pool: Pool,
  rootTaskId: number,
  routes: readonly QuarantinedRoute[],
): Promise<number> {
  let inserted = 0;
  for (const r of routes) {
    const route = r.route.slice(0, 500);
    if (!route) continue;
    const out = await exec(
      pool,
      `INSERT INTO task_deception_routes(root_task_id, host, route, reason, provenance, sample_exchange_id)
       VALUES ($1,$2,$3,$4,$5,$6)
       ON CONFLICT (root_task_id, host, route) DO UPDATE SET
         reason = EXCLUDED.reason,
         provenance = EXCLUDED.provenance,
         sample_exchange_id = EXCLUDED.sample_exchange_id
       WHERE task_deception_routes.sample_exchange_id IS DISTINCT FROM EXCLUDED.sample_exchange_id
          OR task_deception_routes.reason IS DISTINCT FROM EXCLUDED.reason`,
      [rootTaskId, r.host.slice(0, 255), route, r.reason.slice(0, 2000), r.provenance, r.sampleExchangeId],
    );
    inserted += out;
  }
  return inserted;
}

export async function listDeceptionRoutes(pool: Pool, rootTaskId: number): Promise<StoredQuarantinedRoute[]> {
  const rows = await query<{
    host: string;
    route: string;
    reason: string;
    provenance: string;
    sample_exchange_id: string;
    created_at: Date;
  }>(
    pool,
    `SELECT host, route, reason, provenance, sample_exchange_id, created_at
       FROM task_deception_routes WHERE root_task_id=$1 ORDER BY created_at, route`,
    [rootTaskId],
  );
  return rows.map((r) => ({
    host: r.host,
    route: r.route,
    reason: r.reason,
    provenance: (r.provenance === "active_or_rendered" ? "active_or_rendered" : "unrendered_only") as
      StoredQuarantinedRoute["provenance"],
    sampleExchangeId: r.sample_exchange_id,
    createdAt: r.created_at,
  }));
}

export async function deleteDeceptionRoutes(pool: Pool, rootTaskId: number, route?: string): Promise<number> {
  if (route === undefined) {
    return exec(pool, `DELETE FROM task_deception_routes WHERE root_task_id=$1`, [rootTaskId]);
  }
  return exec(pool, `DELETE FROM task_deception_routes WHERE root_task_id=$1 AND route=$2`, [
    rootTaskId,
    route,
  ]);
}

/** Small helper for tests or diagnostics: total quarantined rows. */
export async function countDeceptionRoutes(pool: Pool, rootTaskId: number): Promise<number> {
  const rows = await query<{ n: string }>(
    pool,
    `SELECT count(*)::text AS n FROM task_deception_routes WHERE root_task_id=$1`,
    [rootTaskId],
  );
  return toNum(rows[0]?.n);
}
