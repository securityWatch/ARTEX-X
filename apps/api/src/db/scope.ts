import type { Pool, QueryResultRow } from "pg";
import { cleanText, exec, query, queryOne, toNum } from "./query.js";

// Task test-scope repository (mirrors db/task_scope.go). The scope is the
// authorized testing boundary and the coverage denominator.

export type ScopeKind = "company" | "root_domain" | "subdomain" | "ip" | "cidr" | "icp" | "keyword";
export type ScopeSource = "auto" | "agent" | "manual";

export interface TaskScope {
  id: number;
  taskId: number;
  kind: ScopeKind;
  companyId: number | null;
  domain: string | null;
  net: string | null;
  value: string | null;
  source: ScopeSource;
  reason: string | null;
  createdAt: Date;
}

interface ScopeRow extends QueryResultRow {
  id: string;
  task_id: string;
  kind: ScopeKind;
  company_id: string | null;
  domain: string | null;
  net: string | null;
  value: string | null;
  source: ScopeSource;
  reason: string | null;
  created_at: Date;
}

function mapScope(r: ScopeRow): TaskScope {
  return {
    id: toNum(r.id),
    taskId: toNum(r.task_id),
    kind: r.kind,
    companyId: r.company_id === null ? null : toNum(r.company_id),
    domain: r.domain,
    net: r.net,
    value: r.value,
    source: r.source,
    reason: r.reason,
    createdAt: r.created_at,
  };
}

export interface AddScopeInput {
  kind: ScopeKind;
  companyId?: number | null;
  domain?: string | null;
  net?: string | null;
  value?: string | null;
  source?: ScopeSource;
  reason?: string | null;
}

/** Adds a scope row (idempotent on the natural-key unique index). */
export async function addTaskScope(pool: Pool, taskId: number, s: AddScopeInput): Promise<void> {
  await exec(
    pool,
    `INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, source, reason)
     VALUES ($1,$2,$3,$4,$5::cidr,$6,$7,$8)
     ON CONFLICT DO NOTHING`,
    [
      taskId,
      s.kind,
      s.companyId ?? null,
      s.domain ?? null,
      s.net ?? null,
      s.value ?? null,
      s.source ?? "auto",
      s.reason ? cleanText(s.reason) : null,
    ],
  );
}

/** Bulk-adds scope rows. */
export async function addTaskScopeBulk(pool: Pool, taskId: number, rows: AddScopeInput[]): Promise<void> {
  for (const r of rows) await addTaskScope(pool, taskId, r);
}

export async function listTaskScope(pool: Pool, taskId: number): Promise<TaskScope[]> {
  const rows = await query<ScopeRow>(
    pool,
    `SELECT id, task_id, kind, company_id, domain, net::text AS net, value, source, reason, created_at
     FROM task_scope WHERE task_id = $1 ORDER BY id`,
    [taskId],
  );
  return rows.map(mapScope);
}

export async function countTaskScope(pool: Pool, taskId: number): Promise<number> {
  const row = await queryOne<{ c: string }>(pool, `SELECT count(*) AS c FROM task_scope WHERE task_id = $1`, [taskId]);
  return toNum(row?.c);
}

export async function removeTaskScope(pool: Pool, id: number): Promise<void> {
  await exec(pool, `DELETE FROM task_scope WHERE id = $1`, [id]);
}

// --- coverage --------------------------------------------------------------

export interface CoverageTypeRow {
  type: string;
  denominator: number;
  tested: number;
  backlog: number;
}

/** Asset ids (for a task) anchored to a fact node in the task's exploration. */
export async function testedAssetIds(pool: Pool, taskId: number): Promise<number[]> {
  const rows = await query<{ asset_id: string }>(
    pool,
    `SELECT DISTINCT a.asset_id
     FROM exploration_anchors a
     JOIN exploration_nodes n ON n.id = a.node_id AND n.kind = 'fact'
     JOIN tasks t ON t.exploration_id = n.exploration_id
     WHERE t.id = $1`,
    [taskId],
  );
  return rows.map((r) => toNum(r.asset_id));
}

/** Per-asset-type coverage: denominator (task assets), tested (fact-anchored), backlog. */
export async function taskCoverage(pool: Pool, taskId: number): Promise<CoverageTypeRow[]> {
  const rows = await query<{ type: string; denominator: string; tested: string }>(
    pool,
    `WITH task_assets AS (
        SELECT id, type FROM assets WHERE $1 = ANY(task_ids)
     ),
     tested AS (
        SELECT DISTINCT a.asset_id
        FROM exploration_anchors a
        JOIN exploration_nodes n ON n.id = a.node_id AND n.kind = 'fact'
        JOIN tasks t ON t.exploration_id = n.exploration_id
        WHERE t.id = $1
     )
     SELECT ta.type AS type,
            count(*) AS denominator,
            count(*) FILTER (WHERE ta.id IN (SELECT asset_id FROM tested)) AS tested
     FROM task_assets ta
     GROUP BY ta.type
     ORDER BY ta.type`,
    [taskId],
  );
  return rows.map((r) => {
    const denominator = toNum(r.denominator);
    const tested = toNum(r.tested);
    return { type: r.type, denominator, tested, backlog: Math.max(0, denominator - tested) };
  });
}
