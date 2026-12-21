import type { Pool, QueryResultRow } from "pg";
import { cleanJson, cleanText, exec, query, queryOne, toNum } from "./query.js";

// Findings repository (mirrors db/findings.go). A finding is the durable record
// of a confirmed vulnerability; it links back to its exploration node and the
// assets it affects (asset_ids JSONB array).

export type Severity = "critical" | "high" | "medium" | "low" | "";

export interface Finding {
  id: number;
  taskId: number | null;
  nodeId: number | null;
  vulnclass: string;
  name: string;
  severity: string;
  summary: string;
  evidence: string;
  worker: string;
  assetIds: number[];
  status: string;
  report: string;
  verificationStatus: string;
  verificationNote: string;
  proofQuote: string;
  poeLevel: number;
  createdAt: Date;
}

export interface NewFinding {
  taskId: number | null;
  nodeId: number | null;
  vulnclass: string;
  name: string;
  severity: string;
  summary: string;
  evidence: string;
  worker: string;
  assetIds: number[];
  verificationStatus?: string;
  verificationNote?: string;
  proofQuote?: string;
  poeLevel?: number;
}

export interface FindingRow extends QueryResultRow {
  id: string;
  task_id: string | null;
  node_id: string | null;
  vulnclass: string;
  name: string;
  severity: string;
  summary: string;
  evidence: string;
  worker: string;
  asset_ids: number[] | null;
  status: string;
  report: string;
  verification_status: string;
  verification_note: string;
  proof_quote: string;
  poe_level: number;
  created_at: Date;
}

export const FINDING_COLS = `id, task_id, node_id, vulnclass, name, severity, summary, evidence, worker,
  asset_ids, status, report, verification_status, verification_note, proof_quote, poe_level, created_at`;

export function mapFinding(r: FindingRow): Finding {
  return {
    id: toNum(r.id),
    taskId: r.task_id === null ? null : toNum(r.task_id),
    nodeId: r.node_id === null ? null : toNum(r.node_id),
    vulnclass: r.vulnclass,
    name: r.name,
    severity: r.severity,
    summary: r.summary,
    evidence: r.evidence,
    worker: r.worker,
    assetIds: (r.asset_ids ?? []).map((a) => toNum(a)),
    status: r.status,
    report: r.report,
    verificationStatus: r.verification_status ?? "unverified",
    verificationNote: r.verification_note ?? "",
    proofQuote: r.proof_quote ?? "",
    poeLevel: r.poe_level ?? 0,
    createdAt: r.created_at,
  };
}

/** Inserts a finding and returns its id. */
export async function insertFinding(pool: Pool, f: NewFinding): Promise<number> {
  const row = await queryOne<{ id: string }>(
    pool,
    `INSERT INTO findings(task_id, node_id, vulnclass, name, severity, summary, evidence, worker, asset_ids,
                          verification_status, verification_note, proof_quote, poe_level)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11,$12,$13) RETURNING id`,
    [
      f.taskId,
      f.nodeId,
      cleanText(f.vulnclass),
      cleanText(f.name),
      cleanText(f.severity),
      cleanText(f.summary),
      cleanText(f.evidence),
      cleanText(f.worker),
      JSON.stringify(cleanJson(f.assetIds ?? [])),
      cleanText(f.verificationStatus ?? "unverified"),
      cleanText(f.verificationNote ?? ""),
      cleanText(f.proofQuote ?? ""),
      f.poeLevel ?? 0,
    ],
  );
  return toNum(row?.id);
}

export async function getFinding(pool: Pool, id: number): Promise<Finding | null> {
  const row = await queryOne<FindingRow>(pool, `SELECT ${FINDING_COLS} FROM findings WHERE id = $1`, [id]);
  return row ? mapFinding(row) : null;
}

export interface ListFindingsFilter {
  taskId?: number;
  taskIds?: number[];
  severity?: string;
  status?: string;
  q?: string;
  limit?: number;
  offset?: number;
}

/** Builds a reusable WHERE clause + params from a finding filter (no pagination). */
function findingWhere(filter: ListFindingsFilter): { clause: string; params: unknown[] } {
  const where: string[] = [];
  const params: unknown[] = [];
  if (filter.taskId !== undefined) {
    params.push(filter.taskId);
    where.push(`task_id = $${params.length}`);
  }
  if (filter.taskIds && filter.taskIds.length > 0) {
    params.push(filter.taskIds);
    where.push(`task_id = ANY($${params.length}::bigint[])`);
  }
  if (filter.severity) {
    params.push(filter.severity);
    where.push(`severity = $${params.length}`);
  }
  if (filter.status) {
    params.push(filter.status);
    where.push(`status = $${params.length}`);
  }
  if (filter.q && filter.q.trim() !== "") {
    params.push("%" + filter.q.trim() + "%");
    const i = params.length;
    where.push(`(name ILIKE $${i} OR summary ILIKE $${i} OR vulnclass ILIKE $${i})`);
  }
  return { clause: where.length ? "WHERE " + where.join(" AND ") : "", params };
}

/** Lists findings (newest first), optionally filtered by task/severity/status/q. */
export async function listFindings(pool: Pool, filter: ListFindingsFilter = {}): Promise<Finding[]> {
  const { clause, params } = findingWhere(filter);
  const p = [...params];
  p.push(filter.limit ?? 200);
  const limitIdx = p.length;
  p.push(filter.offset ?? 0);
  const offsetIdx = p.length;
  const rows = await query<FindingRow>(
    pool,
    `SELECT ${FINDING_COLS} FROM findings ${clause}
     ORDER BY created_at DESC, id DESC LIMIT $${limitIdx} OFFSET $${offsetIdx}`,
    p,
  );
  return rows.map(mapFinding);
}

/** Counts findings matching a filter (no pagination). */
export async function countFindingsFiltered(pool: Pool, filter: ListFindingsFilter = {}): Promise<number> {
  const { clause, params } = findingWhere(filter);
  const row = await queryOne<{ c: string }>(pool, `SELECT count(*) AS c FROM findings ${clause}`, params);
  return toNum(row?.c);
}

/** Severity + status histograms for a filter. */
export async function findingsStatsFiltered(
  pool: Pool,
  filter: ListFindingsFilter = {},
): Promise<{ severity: Record<string, number>; status: Record<string, number> }> {
  const { clause, params } = findingWhere(filter);
  const sevRows = await query<{ severity: string; c: string }>(
    pool,
    `SELECT severity, count(*) AS c FROM findings ${clause} GROUP BY severity`,
    params,
  );
  const statRows = await query<{ status: string; c: string }>(
    pool,
    `SELECT status, count(*) AS c FROM findings ${clause} GROUP BY status`,
    params,
  );
  const severity: Record<string, number> = {};
  for (const r of sevRows) severity[r.severity || "unknown"] = toNum(r.c);
  const status: Record<string, number> = {};
  for (const r of statRows) status[r.status || "unknown"] = toNum(r.c);
  return { severity, status };
}

// --- full whole-table finding stats (mirrors db/findings.go FilteredFindingStats)

/** One entry in the 发现 page's task filter: a task with at least one finding. */
export interface FindingTaskOption {
  id: number;
  name: string;
  description: string;
  count: number;
}

/** Report/case distinct counts for the current filter (mirrors FindingDistinctStats). */
export interface FindingDistinctStats {
  total: number;
  reports: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unassessed: number;
}

/** Whole-table aggregate powering the 发现 page stat cards + vuln-class filter
 * (mirrors db.FindingStats). `vulnclasses` and `tasks` stay global so a filter
 * never removes other options; counts follow the filter. */
export interface FindingStatsFull {
  distinct?: FindingDistinctStats;
  total: number;
  pending: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  vulnclasses: string[];
  tasks: FindingTaskOption[];
}

interface SeverityBucketRow extends QueryResultRow {
  total: string;
  pending: string;
  critical: string;
  high: string;
  medium: string;
  low: string;
}

interface FindingTaskRow extends QueryResultRow {
  id: string;
  name: string | null;
  description: string | null;
  c: string;
}

/**
 * findingStatsFull returns the whole-table finding aggregate, then overrides the
 * counts with the filtered projection so the stat cards always match the list.
 * `vulnclasses` and `tasks` remain whole-table so a filter never drops choices.
 */
export async function findingStatsFull(pool: Pool, filter: FindingFilter = {}): Promise<FindingStatsFull> {
  const base = await queryOne<SeverityBucketRow>(
    pool,
    `SELECT COUNT(*) AS total,
            COUNT(*) FILTER (WHERE status = 'pending') AS pending,
            COUNT(*) FILTER (WHERE severity = 'critical') AS critical,
            COUNT(*) FILTER (WHERE severity = 'high') AS high,
            COUNT(*) FILTER (WHERE severity = 'medium') AS medium,
            COUNT(*) FILTER (WHERE severity = 'low') AS low
       FROM findings`,
  );
  const vcRows = await query<{ vulnclass: string }>(
    pool,
    `SELECT DISTINCT vulnclass FROM findings WHERE vulnclass <> '' ORDER BY vulnclass`,
  );
  const taskRows = await query<FindingTaskRow>(
    pool,
    `SELECT f.task_id AS id, COALESCE(t.name, '') AS name, COALESCE(t.description, '') AS description,
            COUNT(*) AS c
       FROM findings f
       LEFT JOIN tasks t ON f.task_id = t.id
      WHERE f.task_id IS NOT NULL
      GROUP BY f.task_id, t.name, t.description
      ORDER BY MAX(f.created_at) DESC`,
  );
  const st: FindingStatsFull = {
    total: toNum(base?.total),
    pending: toNum(base?.pending),
    critical: toNum(base?.critical),
    high: toNum(base?.high),
    medium: toNum(base?.medium),
    low: toNum(base?.low),
    vulnclasses: vcRows.map((r) => r.vulnclass),
    tasks: taskRows.map((r) => ({
      id: toNum(r.id),
      name: r.name ?? "",
      description: r.description ?? "",
      count: toNum(r.c),
    })),
  };
  // Filtered projection: same row filters as the list; options stay global.
  const { clause, params } = findingFilterWhere(filter);
  const frow = await queryOne<SeverityBucketRow & { dtotal: string }>(
    pool,
    `SELECT COUNT(*) AS total,
            COUNT(*) FILTER (WHERE f.status = 'pending') AS pending,
            COUNT(*) FILTER (WHERE f.severity = 'critical') AS critical,
            COUNT(*) FILTER (WHERE f.severity = 'high') AS high,
            COUNT(*) FILTER (WHERE f.severity = 'medium') AS medium,
            COUNT(*) FILTER (WHERE f.severity = 'low') AS low,
            COUNT(DISTINCT CASE WHEN m.case_id IS NULL THEN 'f:' || f.id ELSE 'c:' || m.case_id END) AS dtotal
       FROM findings f
       LEFT JOIN tasks t ON t.id = f.task_id
       LEFT JOIN finding_case_members m ON m.finding_id = f.id` + clause,
    params,
  );
  st.total = toNum(frow?.total);
  st.pending = toNum(frow?.pending);
  st.critical = toNum(frow?.critical);
  st.high = toNum(frow?.high);
  st.medium = toNum(frow?.medium);
  st.low = toNum(frow?.low);
  st.distinct = {
    total: toNum(frow?.dtotal),
    reports: st.total,
    critical: st.critical,
    high: st.high,
    medium: st.medium,
    low: st.low,
    unassessed: st.total - st.critical - st.high - st.medium - st.low,
  };
  return st;
}

/** Counts findings, optionally by task. */
export async function countFindings(pool: Pool, taskId?: number): Promise<number> {
  const row =
    taskId === undefined
      ? await queryOne<{ c: string }>(pool, `SELECT count(*) AS c FROM findings`)
      : await queryOne<{ c: string }>(pool, `SELECT count(*) AS c FROM findings WHERE task_id = $1`, [taskId]);
  return toNum(row?.c);
}

/** Severity histogram for a task. */
export async function severityCounts(pool: Pool, taskId: number): Promise<Record<string, number>> {
  const rows = await query<{ severity: string; c: string }>(
    pool,
    `SELECT severity, count(*) AS c FROM findings WHERE task_id = $1 GROUP BY severity`,
    [taskId],
  );
  const out: Record<string, number> = {};
  for (const r of rows) out[r.severity || "unknown"] = toNum(r.c);
  return out;
}

/** Updates a finding's disposition status. */
export async function updateFindingStatus(pool: Pool, id: number, status: string): Promise<void> {
  await exec(pool, `UPDATE findings SET status = $2 WHERE id = $1`, [id, cleanText(status)]);
}

/** Sets a finding's long-form report (Markdown). */
export async function setFindingReport(pool: Pool, id: number, report: string): Promise<void> {
  await exec(pool, `UPDATE findings SET report = $2 WHERE id = $1`, [id, cleanText(report)]);
}

/** Binds (or clears, when null) the finding's manual-report conversation. */
export async function setFindingReportConversationID(pool: Pool, id: number, conversationId: number | null): Promise<void> {
  await exec(pool, `UPDATE findings SET report_conversation_id = $2 WHERE id = $1`, [id, conversationId]);
}

/** Resolves a reporter conversation back to its finding (report_conversation_id). */
export async function findingIdByReportConversation(pool: Pool, conversationId: number): Promise<number> {
  const row = await queryOne<{ id: string }>(
    pool,
    `SELECT id FROM findings WHERE report_conversation_id = $1 ORDER BY id DESC LIMIT 1`,
    [conversationId],
  );
  return toNum(row?.id);
}

export interface FindingPatch {
  status?: string;
  severity?: string;
  name?: string;
  vulnclass?: string;
}

/** Updates any subset of a finding's mutable fields in one statement. */
export async function updateFindingFields(pool: Pool, id: number, patch: FindingPatch): Promise<void> {
  const sets: string[] = [];
  const params: unknown[] = [id];
  const set = (col: string, val: string | undefined): void => {
    if (val !== undefined) {
      params.push(cleanText(val));
      sets.push(`${col} = $${params.length}`);
    }
  };
  set("status", patch.status);
  set("severity", patch.severity);
  set("name", patch.name);
  set("vulnclass", patch.vulnclass);
  if (sets.length === 0) return;
  await exec(pool, `UPDATE findings SET ${sets.join(", ")} WHERE id = $1`, params);
}

/** Deletes a finding, returning whether a row was removed. */
export async function deleteFinding(pool: Pool, id: number): Promise<boolean> {
  const n = await exec(pool, `DELETE FROM findings WHERE id = $1`, [id]);
  return n > 0;
}

/** Bulk-deletes findings by id, returning the affected count. */
export async function deleteFindingsByIDs(pool: Pool, ids: number[]): Promise<number> {
  if (ids.length === 0) return 0;
  return exec(pool, `DELETE FROM findings WHERE id = ANY($1::bigint[])`, [ids]);
}

/** Bulk-deletes findings matching a filter (empty filter deletes all). Returns count. */
export async function deleteFindingsFiltered(pool: Pool, filter: ListFindingsFilter = {}): Promise<number> {
  const { clause, params } = findingWhere(filter);
  return exec(pool, `DELETE FROM findings ${clause}`, params);
}

// --- global findings view filter (mirrors db/findings.go FindingFilter) ------

/** Sentinel task filter selecting findings with no live task (never had one, or
 * the originating task was deleted → FK ON DELETE SET NULL). */
export const FINDING_UNASSIGNED_TASK = "__unassigned__";

/** Richer filter for the global findings view (groups / export / list). Numeric
 * taskId is a string so the `__unassigned__` sentinel can be expressed. Empty
 * string / undefined means "no filter on that column". AssetScope is resolved by
 * the asset-tree milestone; until then it is ignored (the asset tree UI has not
 * shipped, so no tree keys are reachable). */
export interface FindingFilter {
  severity?: string;
  status?: string;
  vulnclass?: string;
  taskId?: string;
  taskIds?: number[];
  query?: string;
  sort?: string; // "severity" | else time
  timeDirection?: string; // "asc" | "desc"
  from?: string; // RFC3339, inclusive
  to?: string; // RFC3339, inclusive
}

function timeOrder(f: FindingFilter): "ASC" | "DESC" {
  return f.timeDirection === "asc" ? "ASC" : "DESC";
}

/** Builds the WHERE clause + params shared by the global findings queries.
 * The caller must alias findings as `f` and LEFT JOIN tasks as `t`. */
export function findingFilterWhere(f: FindingFilter): { clause: string; params: unknown[] } {
  const conds: string[] = [];
  const params: unknown[] = [];
  const addEq = (col: string, val: string | undefined): void => {
    if (val === undefined || val === "") return;
    params.push(val);
    conds.push(`f.${col} = $${params.length}`);
  };
  addEq("severity", f.severity);
  addEq("status", f.status);
  addEq("vulnclass", f.vulnclass);
  const from = (f.from ?? "").trim();
  if (from !== "") {
    const d = new Date(from);
    if (!Number.isNaN(d.getTime())) {
      params.push(d);
      conds.push(`f.created_at >= $${params.length}`);
    }
  }
  const to = (f.to ?? "").trim();
  if (to !== "") {
    const d = new Date(to);
    if (!Number.isNaN(d.getTime())) {
      params.push(d);
      conds.push(`f.created_at <= $${params.length}`);
    }
  }
  const taskIdRaw = (f.taskId ?? "").trim();
  if (taskIdRaw === FINDING_UNASSIGNED_TASK) {
    conds.push("(f.task_id IS NULL OR t.id IS NULL)");
  } else {
    const tid = Number.parseInt(taskIdRaw, 10);
    if (Number.isFinite(tid) && tid > 0) {
      params.push(tid);
      conds.push(`f.task_id = $${params.length}`);
    }
  }
  if (f.taskIds && f.taskIds.length > 0) {
    params.push(f.taskIds);
    conds.push(`f.task_id = ANY($${params.length}::bigint[])`);
  }
  const q = (f.query ?? "").trim();
  if (q !== "") {
    const escaped = q.replace(/\\/g, "\\\\").replace(/%/g, "\\%").replace(/_/g, "\\_");
    params.push("%" + escaped + "%");
    const p = `$${params.length}`;
    conds.push(
      `(COALESCE(f.name,'') ILIKE ${p} ESCAPE '\\' OR f.vulnclass ILIKE ${p} ESCAPE '\\' ` +
        `OR f.summary ILIKE ${p} ESCAPE '\\' OR f.evidence ILIKE ${p} ESCAPE '\\' ` +
        `OR COALESCE(f.report,'') ILIKE ${p} ESCAPE '\\')`,
    );
  }
  return { clause: conds.length ? " WHERE " + conds.join(" AND ") : "", params };
}

/** One task-level bucket in the global findings view (mirrors FindingGroup). */
export interface FindingGroup {
  task_id: number | null;
  task_name: string;
  task_description: string;
  task_status: string;
  task_stop_reason: string;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: Date;
}

interface FindingGroupRow extends QueryResultRow {
  task_id: string | null;
  task_name: string;
  task_description: string;
  task_status: string;
  task_stop_reason: string;
  count: string;
  critical: string;
  high: string;
  medium: string;
  low: string;
  last_found_at: Date;
}

/** Pages findings grouped by task (the global findings view's task-group page).
 * groupTotal and findingTotal are independent totals so clients can page groups
 * without losing the exact export/selection finding count. Mirrors
 * db/findings.go ListFindingGroups. */
export async function listFindingGroups(
  pool: Pool,
  filter: FindingFilter,
  page: number,
  pageSize: number,
): Promise<{ groups: FindingGroup[]; groupTotal: number; findingTotal: number }> {
  const pg = page <= 0 ? 1 : page;
  const size = pageSize <= 0 ? 10 : pageSize;
  const { clause, params } = findingFilterWhere(filter);
  const grouped =
    ` FROM findings f LEFT JOIN tasks t ON f.task_id=t.id` +
    clause +
    ` GROUP BY t.id, t.name, t.description, t.status, t.paused, t.queued, t.stop_reason`;
  const countRow = await queryOne<{ c: string; s: string }>(
    pool,
    `SELECT COUNT(*), COALESCE(SUM(finding_count),0) FROM (SELECT COUNT(*) AS finding_count` +
      grouped +
      `) grouped_findings`,
    params,
  );
  const groupTotal = toNum(countRow?.c);
  const findingTotal = toNum(countRow?.s);
  if (groupTotal === 0 || pg > Math.floor((groupTotal - 1) / size) + 1) {
    return { groups: [], groupTotal, findingTotal };
  }
  const baseOrder = "MAX(f.created_at) " + timeOrder(filter) + ", t.id DESC NULLS LAST";
  const order =
    filter.sort === "severity"
      ? `MAX(CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) DESC, ` +
        baseOrder
      : baseOrder;
  const pageArgs = [...params, size, (pg - 1) * size];
  const rows = await query<FindingGroupRow>(
    pool,
    `SELECT t.id, COALESCE(t.name,''), COALESCE(t.description,''), COALESCE(
        CASE WHEN t.status IN ('done','failed','timeout') THEN t.status
             WHEN t.queued THEN 'queued' WHEN t.paused THEN 'paused' ELSE t.status END, ''),
        COALESCE(t.stop_reason,''), COUNT(*),
        COUNT(*) FILTER (WHERE f.severity='critical'),
        COUNT(*) FILTER (WHERE f.severity='high'),
        COUNT(*) FILTER (WHERE f.severity='medium'),
        COUNT(*) FILTER (WHERE f.severity='low'),
        MAX(f.created_at)` +
      grouped +
      ` ORDER BY ` +
      order +
      ` LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
    pageArgs,
  );
  const groups = rows.map((r) => ({
    task_id: r.task_id === null ? null : toNum(r.task_id),
    task_name: r.task_name,
    task_description: r.task_description,
    task_status: r.task_status,
    task_stop_reason: r.task_stop_reason,
    count: toNum(r.count),
    critical: toNum(r.critical),
    high: toNum(r.high),
    medium: toNum(r.medium),
    low: toNum(r.low),
    last_found_at: r.last_found_at,
  }));
  return { groups, groupTotal, findingTotal };
}

// --- export (mirrors db/findings.go ListFindingsForExport) -------------------

/** A finding row plus its originating task's description for the export report. */
export interface FindingExportRow {
  finding: Finding;
  taskDescription: string;
}

interface FindingExportRowDb extends FindingRow {
  task_description: string;
}

// Qualified column list (a LEFT JOIN tasks makes the bare FINDING_COLS columns
// ambiguous). Keeps the full report body, which the export Markdown/JSON needs.
const FINDING_EXPORT_COLS = `f.id, f.task_id, f.node_id, f.vulnclass, f.name, f.severity, f.summary, f.evidence, f.worker,
  f.asset_ids, f.status, f.report, f.created_at, COALESCE(t.description, '') AS task_description`;

/** Findings for the发现 page 导出, full report included, unpaged. When ids is
 * non-empty it exports exactly those (勾选导出), ignoring the filter; otherwise it
 * applies the filter. Ordered by severity desc then time desc, matching the
 * 汇总报告 group order. */
export async function listFindingsForExport(
  pool: Pool,
  filter: FindingFilter,
  ids: number[],
): Promise<FindingExportRow[]> {
  const order = `ORDER BY CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.created_at DESC`;
  let rows: FindingExportRowDb[];
  if (ids.length > 0) {
    rows = await query<FindingExportRowDb>(
      pool,
      `SELECT ${FINDING_EXPORT_COLS} FROM findings f LEFT JOIN tasks t ON f.task_id = t.id
        WHERE f.id = ANY($1::bigint[]) ${order}`,
      [ids],
    );
  } else {
    const { clause, params } = findingFilterWhere(filter);
    rows = await query<FindingExportRowDb>(
      pool,
      `SELECT ${FINDING_EXPORT_COLS} FROM findings f LEFT JOIN tasks t ON f.task_id = t.id ${clause} ${order}`,
      params,
    );
  }
  return rows.map((r) => ({ finding: mapFinding(r), taskDescription: r.task_description ?? "" }));
}
