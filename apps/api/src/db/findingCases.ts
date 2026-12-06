import type { Pool } from "pg";
import { exec, queryOne, query, toNum, type Queryable } from "./query.js";
import { FINDING_COLS, findingFilterWhere, getFinding, mapFinding, type Finding, type FindingFilter, type FindingRow } from "./findings.js";
import { withEvidenceTx } from "./findingTraffic.js";

// Finding-case (vuln grouping / 漏洞组) repository (mirrors db/finding_cases.go):
// GetFindingCase / FindingCaseMembers / FindingCaseEvents / FindingCaseSuggestions
// reads, plus UpdateFindingCaseReport / RemoveFindingCaseMember writes. A case
// collapses several findings that describe the
// same root cause into one reviewable group. Mutation (merge / member removal /
// report version / suggestion resolve) lands with the write-side chunk.

export interface FindingCase {
  id: string;
  task_id: string | null;
  title: string;
  reason: string;
  severity: string;
  severity_reason: string;
  report?: string;
  version: number;
  report_version: number;
  active: boolean;
  count: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  created_at: Date;
}

export interface FindingCaseEvent {
  id: string;
  action: string;
  actor: string;
  reason: string;
  finding_ids: unknown;
  created_at: Date;
}

export interface FindingCaseSuggestion {
  id: string;
  task_id: string;
  left_id: string;
  right_id: string;
  title: string;
  reason: string;
  state: string;
  finding_ids: string[];
}

const CASE_COLS = `c.id,c.task_id,c.title,c.reason,c.severity,c.severity_reason,c.report,c.version,c.report_version,c.active,c.created_at`;

interface CaseRow {
  id: string;
  task_id: string | null;
  title: string;
  reason: string;
  severity: string;
  severity_reason: string;
  report: string;
  version: string;
  report_version: string;
  active: boolean;
  created_at: Date;
}

interface SeverityCountsRow {
  n: string;
  critical: string;
  high: string;
  medium: string;
  low: string;
}

function mapCase(r: CaseRow): FindingCase {
  const c: FindingCase = {
    id: String(toNum(r.id)),
    task_id: r.task_id === null ? null : String(toNum(r.task_id)),
    title: r.title,
    reason: r.reason,
    severity: r.severity,
    severity_reason: r.severity_reason,
    version: toNum(r.version),
    report_version: toNum(r.report_version),
    active: r.active,
    count: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    created_at: r.created_at,
  };
  if (r.report !== "" && r.report !== null && r.report !== undefined) c.report = r.report;
  return c;
}

const SEVERITY_COUNTS = `SELECT count(*) AS n,
  count(*) FILTER(WHERE severity='critical') AS critical,
  count(*) FILTER(WHERE severity='high') AS high,
  count(*) FILTER(WHERE severity='medium') AS medium,
  count(*) FILTER(WHERE severity='low') AS low
  FROM findings f JOIN finding_case_members m ON m.finding_id=f.id WHERE m.case_id=$1`;

async function applyCounts(q: Queryable, c: FindingCase): Promise<void> {
  const row = await queryOne<SeverityCountsRow>(q, SEVERITY_COUNTS, [toNum(c.id)]);
  if (!row) return;
  c.count = toNum(row.n);
  c.critical = toNum(row.critical);
  c.high = toNum(row.high);
  c.medium = toNum(row.medium);
  c.low = toNum(row.low);
}

/** Loads a case with its per-severity member counts, or null when missing. */
export async function getFindingCase(q: Queryable, id: number): Promise<FindingCase | null> {
  const row = await queryOne<CaseRow>(q, `SELECT ${CASE_COLS} FROM finding_cases c WHERE id=$1`, [id]);
  if (!row) return null;
  const c = mapCase(row);
  await applyCounts(q, c);
  return c;
}

/** One page of member findings (oldest id first) + total member count. */
export async function findingCaseMembers(
  q: Queryable,
  id: number,
  page: number,
  size: number,
): Promise<{ items: Finding[]; total: number }> {
  const countRow = await queryOne<{ n: string }>(q, `SELECT count(*) AS n FROM finding_case_members WHERE case_id=$1`, [id]);
  const total = toNum(countRow?.n);
  const offset = Math.max(0, (page - 1) * size);
  const rows = await query<FindingRow>(
    q,
    `SELECT ${FINDING_COLS} FROM findings f JOIN finding_case_members m ON m.finding_id=f.id
     WHERE m.case_id=$1 ORDER BY f.id LIMIT $2 OFFSET $3`,
    [id, size, offset],
  );
  return { items: rows.map(mapFinding), total };
}

/** Full audit trail for a case, newest first. */
export async function findingCaseEvents(q: Queryable, id: number): Promise<FindingCaseEvent[]> {
  const rows = await query<{
    id: string;
    action: string;
    actor: string;
    reason: string;
    finding_ids: unknown;
    created_at: Date;
  }>(q, `SELECT id,action,actor,reason,finding_ids,created_at FROM finding_case_events WHERE case_id=$1 ORDER BY id DESC`, [id]);
  return rows.map((r) => ({
    id: String(toNum(r.id)),
    action: r.action,
    actor: r.actor,
    reason: r.reason,
    finding_ids: r.finding_ids,
    created_at: r.created_at,
  }));
}

// Member ids for a suggestion group: prefer the grouping table, falling back to
// the left_id/right_id anchors for rows predating the group table.
async function suggestionMembers(q: Queryable, suggestionID: number, taskID: number): Promise<number[]> {
  const rows = await query<{ finding_id: string }>(
    q,
    `SELECT sm.finding_id FROM finding_case_suggestion_members sm
     JOIN findings f ON f.id=sm.finding_id AND f.task_id=$2
     WHERE sm.suggestion_id=$1 ORDER BY sm.finding_id`,
    [suggestionID, taskID],
  );
  if (rows.length > 0) return rows.map((r) => toNum(r.finding_id));
  const fallback = await query<{ finding_id: string }>(
    q,
    `SELECT x.finding_id FROM (
       SELECT s.left_id AS finding_id FROM finding_case_suggestions s WHERE s.id=$1
       UNION SELECT s.right_id FROM finding_case_suggestions s WHERE s.id=$1
     ) x JOIN findings f ON f.id=x.finding_id AND f.task_id=$2 ORDER BY x.finding_id`,
    [suggestionID, taskID],
  );
  return fallback.map((r) => toNum(r.finding_id));
}

/** Pending merge suggestions (optionally scoped to one task), with member ids. */
export async function findingCaseSuggestions(q: Queryable, taskID: number): Promise<FindingCaseSuggestion[]> {
  const rows = await query<{
    id: string;
    task_id: string;
    left_id: string;
    right_id: string;
    title: string;
    reason: string;
    state: string;
  }>(
    q,
    `SELECT id,task_id,left_id,right_id,title,reason,state
     FROM finding_case_suggestions WHERE state='pending' AND ($1::bigint=0 OR task_id=$1) ORDER BY id DESC`,
    [taskID],
  );
  const out: FindingCaseSuggestion[] = [];
  for (const r of rows) {
    const ids = await suggestionMembers(q, toNum(r.id), toNum(r.task_id));
    if (ids.length < 2) continue;
    out.push({
      id: String(toNum(r.id)),
      task_id: String(toNum(r.task_id)),
      left_id: String(ids[0]),
      right_id: String(ids[1]),
      title: r.title,
      reason: r.reason,
      state: r.state,
      finding_ids: ids.map((n) => String(n)),
    });
  }
  return out;
}

function validSeverity(s: string): boolean {
  return s === "critical" || s === "high" || s === "medium" || s === "low";
}

// Marks a pending suggestion accepted once all its members sit in one active
// case, and obsolete once fewer than two members survive or a block forbids a
// pair (mirrors sweepFindingCaseSuggestions).
const SWEEP_ACCEPT = `UPDATE finding_case_suggestions s SET state='accepted'
  WHERE s.task_id=$1 AND s.state='pending'
    AND (SELECT count(*) FROM finding_case_suggestion_members sm
         WHERE sm.suggestion_id=s.id
           AND EXISTS (SELECT 1 FROM findings f WHERE f.id=sm.finding_id AND f.task_id=s.task_id)) >= 2
    AND (SELECT count(*) FROM finding_case_suggestion_members sm
         JOIN findings f ON f.id=sm.finding_id AND f.task_id=s.task_id
         JOIN finding_case_members cm ON cm.finding_id=sm.finding_id
         JOIN finding_cases c ON c.id=cm.case_id AND c.active
         WHERE sm.suggestion_id=s.id) >= 2
    AND (SELECT count(DISTINCT cm.case_id) FROM finding_case_suggestion_members sm
         JOIN findings f ON f.id=sm.finding_id AND f.task_id=s.task_id
         JOIN finding_case_members cm ON cm.finding_id=sm.finding_id
         JOIN finding_cases c ON c.id=cm.case_id AND c.active
         WHERE sm.suggestion_id=s.id) = 1
    AND NOT EXISTS (SELECT 1 FROM finding_case_suggestion_members sm
                    JOIN findings f ON f.id=sm.finding_id AND f.task_id=s.task_id
                    LEFT JOIN finding_case_members cm ON cm.finding_id=sm.finding_id
                    LEFT JOIN finding_cases c ON c.id=cm.case_id AND c.active
                    WHERE sm.suggestion_id=s.id AND c.id IS NULL)`;

const SWEEP_OBSOLETE = `UPDATE finding_case_suggestions s SET state='obsolete'
  WHERE s.task_id=$1 AND s.state='pending' AND (
    (SELECT count(*) FROM finding_case_suggestion_members sm
     JOIN findings f ON f.id=sm.finding_id AND f.task_id=s.task_id
     WHERE sm.suggestion_id=s.id) < 2
    OR EXISTS (SELECT 1
              FROM finding_case_suggestion_members a
              JOIN finding_case_suggestion_members b
                ON b.suggestion_id=a.suggestion_id AND a.finding_id < b.finding_id
              JOIN findings fa ON fa.id=a.finding_id AND fa.task_id=s.task_id
              JOIN findings fb ON fb.id=b.finding_id AND fb.task_id=s.task_id
              JOIN finding_case_blocks bl ON bl.left_id=a.finding_id AND bl.right_id=b.finding_id
              WHERE a.suggestion_id=s.id))`;

async function sweepFindingCaseSuggestions(tx: Queryable, taskID: number): Promise<void> {
  await query(tx, SWEEP_ACCEPT, [taskID]);
  await query(tx, SWEEP_OBSOLETE, [taskID]);
}

export type UpdateCaseReportResult = "ok" | "conflict" | "invalid";

/**
 * Saves the unified case report with optimistic versioning (mirrors
 * UpdateFindingCaseReport). Requires a non-empty title/report/reason and a valid
 * severity; bumps report_version to the caller's version and logs an event.
 */
export async function updateFindingCaseReport(
  pool: Pool,
  cid: number,
  version: number,
  title: string,
  report: string,
  severity: string,
  reason: string,
): Promise<UpdateCaseReportResult> {
  if (!validSeverity(severity) || report.trim() === "" || reason.trim() === "" || title.trim() === "") {
    return "invalid";
  }
  return withEvidenceTx(pool, async (tx) => {
    const row = await queryOne<CaseRow>(tx, `SELECT ${CASE_COLS} FROM finding_cases c WHERE id=$1 FOR UPDATE`, [cid]);
    if (!row) return "conflict";
    const c = mapCase(row);
    if (!c.active || c.version !== version) return "conflict";
    if (c.title === title && (c.report ?? "") === report && c.severity === severity && c.severity_reason === reason && c.report_version === version) {
      return "ok";
    }
    await query(
      tx,
      `UPDATE finding_cases SET title=$2,report=$3,severity=$4,severity_reason=$5,report_version=$6 WHERE id=$1`,
      [cid, title, report, severity, reason, version],
    );
    await query(tx, `INSERT INTO finding_case_events(case_id,action,actor,reason) VALUES($1,'report_updated','reporter',$2)`, [
      cid,
      "统一报告已更新；评级依据：" + reason,
    ]);
    return "ok";
  });
}

export type RemoveMemberResult = "ok" | "notfound" | "conflict" | "invalid";

/**
 * Detaches one finding from its case, records a block against the remaining
 * members, logs a detach event, and re-sweeps suggestions (mirrors
 * RemoveFindingCaseMember).
 */
export async function removeFindingCaseMember(pool: Pool, cid: number, fid: number, reason: string): Promise<RemoveMemberResult> {
  const c = await getFindingCase(pool, cid);
  if (!c) return "notfound";
  return withEvidenceTx(pool, async (tx) => {
    const originRow = await queryOne<{ origin_task_id: string }>(tx, `SELECT origin_task_id FROM finding_cases WHERE id=$1`, [cid]);
    const origin = toNum(originRow?.origin_task_id);
    await query(tx, `SELECT pg_advisory_xact_lock($1)`, [5100000000000000 + origin]);
    // A deleted task retains its findings and folder history.
    await query(tx, `SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, [origin]);
    const cur = await queryOne<{ case_id: string }>(tx, `SELECT case_id FROM finding_case_members WHERE finding_id=$1`, [fid]);
    if (!cur) {
      // A repeated removal is idempotent; otherwise the finding is not in the case.
      const removed = await queryOne<{ ok: boolean }>(
        tx,
        `SELECT EXISTS(SELECT 1 FROM finding_case_events WHERE case_id=$1 AND finding_ids @> jsonb_build_array($2::bigint)) AS ok`,
        [cid, fid],
      );
      return removed?.ok ? "ok" : "invalid";
    }
    if (toNum(cur.case_id) !== cid) return "conflict";
    await query(
      tx,
      `INSERT INTO finding_case_blocks(left_id,right_id,reason)
       SELECT LEAST($1,finding_id),GREATEST($1,finding_id),$3 FROM finding_case_members WHERE case_id=$2 AND finding_id<>$1 ON CONFLICT DO NOTHING`,
      [fid, cid, reason],
    );
    await query(
      tx,
      `INSERT INTO finding_case_events(case_id,action,actor,reason,finding_ids) VALUES($1,'detach','human',$2,jsonb_build_array($3::bigint))`,
      [cid, reason, fid],
    );
    await query(tx, `DELETE FROM finding_case_members WHERE case_id=$1 AND finding_id=$2`, [cid, fid]);
    await sweepFindingCaseSuggestions(tx, origin);
    return "ok";
  });
}

// --- merge / suggestion resolve -------------------------------------------

/**
 * Domain error carrying an HTTP status so the route can render it directly
 * (mirrors caseHTTPError: conflict -> 409, everything else -> 400).
 */
export class FindingCaseError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
    this.name = "FindingCaseError";
  }
}

const CASE_CONFLICT_MSG = "漏洞组已变更，请重新读取证据后再操作";

/** Validates, dedups, and sorts finding ids; requires at least two (mirrors sortedFindingIDs). */
function sortedFindingIDs(ids: number[]): number[] {
  const set = new Set<number>();
  const out: number[] = [];
  for (const id of ids) {
    if (!Number.isFinite(id) || id <= 0) throw new FindingCaseError("无效漏洞编号", 400);
    if (!set.has(id)) {
      set.add(id);
      out.push(id);
    }
  }
  out.sort((a, b) => a - b);
  if (out.length < 2) throw new FindingCaseError("至少需要两条漏洞记录", 400);
  return out;
}

/** Takes the task advisory lock and row-locks the task (mirrors lockCaseTask). */
async function lockCaseTask(tx: Queryable, taskID: number): Promise<void> {
  if (taskID <= 0) throw new FindingCaseError("归并需要仍存在的同一任务", 400);
  await query(tx, `SELECT pg_advisory_xact_lock($1)`, [5100000000000000 + taskID]);
  const row = await queryOne<{ id: string }>(tx, `SELECT id FROM tasks WHERE id=$1 FOR UPDATE`, [taskID]);
  if (!row) throw new FindingCaseError("归并需要仍存在的同一任务", 400);
}

/**
 * Collapses the given same-task findings into one active case (mirrors
 * mergeFindingCase). Absorbs any case they already belong to, blocks merges
 * forbidden by an earlier human veto, records a merge event, optionally drops
 * excluded members behind a block, and re-sweeps suggestions. Returns the case id.
 */
export async function mergeFindingCase(
  pool: Pool,
  taskID: number,
  findingIDs: number[],
  title: string,
  reason: string,
  actor: string,
  suggestionID = 0,
  dropped: number[] = [],
): Promise<number> {
  const ids = sortedFindingIDs(findingIDs);
  if (title.trim() === "" || reason.trim() === "") {
    throw new FindingCaseError("必须提供漏洞名称及基于证据的归并理由", 400);
  }
  const keptIDs = [...ids];
  return withEvidenceTx(pool, async (tx) => {
    await lockCaseTask(tx, taskID);
    if (suggestionID > 0) {
      const s = await queryOne<{ state: string }>(tx, `SELECT state FROM finding_case_suggestions WHERE id=$1 FOR UPDATE`, [suggestionID]);
      if (!s) throw new FindingCaseError("疑似重复分组不存在", 400);
      if (s.state !== "pending") throw new FindingCaseError(CASE_CONFLICT_MSG, 409);
    }
    const groupSet = new Set<number>();
    for (const id of ids) {
      const row = await queryOne<{ task_id: string | null; case_id: string }>(
        tx,
        `SELECT f.task_id, COALESCE(m.case_id,0) AS case_id FROM findings f
         LEFT JOIN finding_case_members m ON m.finding_id=f.id WHERE f.id=$1`,
        [id],
      );
      if (!row) throw new FindingCaseError("只能归并同一任务的漏洞", 400);
      if (row.task_id === null || toNum(row.task_id) !== taskID) {
        throw new FindingCaseError("只能归并同一任务的漏洞", 400);
      }
      const g = toNum(row.case_id);
      if (g > 0) groupSet.add(g);
    }
    const groups = [...groupSet].sort((a, b) => a - b);
    const all = new Set<number>(ids);
    for (const g of groups) {
      const rows = await query<{ finding_id: string }>(tx, `SELECT finding_id FROM finding_case_members WHERE case_id=$1`, [g]);
      for (const r of rows) all.add(toNum(r.finding_id));
    }
    const merged = [...all].sort((a, b) => a - b);
    const raw = JSON.stringify(merged);
    const blocked = await queryOne<{ blocked: boolean }>(
      tx,
      `SELECT EXISTS(SELECT 1 FROM finding_case_blocks
         WHERE left_id IN(SELECT value::bigint FROM jsonb_array_elements_text($1::jsonb))
           AND right_id IN(SELECT value::bigint FROM jsonb_array_elements_text($1::jsonb))) AS blocked`,
      [raw],
    );
    if (blocked?.blocked) throw new FindingCaseError("人工已否决或撤销这些记录的归并", 400);
    let cid: number;
    if (groups.length > 0) {
      cid = groups[0]!;
    } else {
      const ins = await queryOne<{ id: string }>(
        tx,
        `INSERT INTO finding_cases(task_id,origin_task_id,title,reason) VALUES($1,$1,$2,$3) RETURNING id`,
        [taskID, title, reason],
      );
      cid = toNum(ins?.id);
    }
    let changed = 0;
    for (const id of merged) {
      changed += await exec(
        tx,
        `INSERT INTO finding_case_members(finding_id,case_id) VALUES($1,$2)
         ON CONFLICT(finding_id) DO UPDATE SET case_id=EXCLUDED.case_id WHERE finding_case_members.case_id<>EXCLUDED.case_id`,
        [id, cid],
      );
    }
    for (const g of groups) {
      if (g !== cid) {
        await query(tx, `UPDATE finding_cases SET active=false,version=version+1 WHERE id=$1`, [g]);
      }
    }
    if (changed > 0) {
      await query(tx, `UPDATE finding_cases SET version=version+1 WHERE id=$1`, [cid]);
      await query(tx, `INSERT INTO finding_case_events(case_id,action,actor,reason,finding_ids) VALUES($1,'merge',$2,$3,$4)`, [
        cid,
        actor,
        reason,
        raw,
      ]);
    }
    for (const excluded of dropped) {
      if (all.has(excluded)) {
        throw new FindingCaseError(`排除的记录 #${excluded} 已与所选记录在同一文件夹，请先移出该文件夹后再确认`, 400);
      }
      for (const kept of keptIDs) {
        await query(
          tx,
          `INSERT INTO finding_case_blocks(left_id,right_id,reason)
           VALUES(LEAST($1::bigint,$2::bigint),GREATEST($1::bigint,$2::bigint),'人工确认分组时排除')
           ON CONFLICT DO NOTHING`,
          [excluded, kept],
        );
      }
    }
    if (suggestionID > 0) {
      await query(tx, `UPDATE finding_case_suggestions SET state='accepted' WHERE id=$1 AND state='pending'`, [suggestionID]);
    }
    await sweepFindingCaseSuggestions(tx, taskID);
    return cid;
  });
}

/**
 * Accepts or rejects a pending merge suggestion (mirrors
 * ResolveFindingCaseSuggestion). Accept merges the kept members and marks the
 * card accepted; reject records pairwise veto blocks and marks it rejected.
 * Returns the resulting case id (0 when rejected).
 */
export async function resolveFindingCaseSuggestion(
  pool: Pool,
  id: number,
  accept: boolean,
  exclude: number[],
): Promise<number> {
  const s = await queryOne<{ task_id: string; title: string; reason: string; state: string }>(
    pool,
    `SELECT task_id,title,reason,state FROM finding_case_suggestions WHERE id=$1`,
    [id],
  );
  if (!s) throw new FindingCaseError("疑似重复分组不存在", 400);
  if (s.state !== "pending") throw new FindingCaseError(CASE_CONFLICT_MSG, 409);
  const taskID = toNum(s.task_id);
  const members = await suggestionMembers(pool, id, taskID);
  if (members.length < 2) throw new FindingCaseError("疑似重复分组成员不足", 400);
  const memberSet = new Set(members);
  const excludeSet = new Set<number>();
  for (const fid of exclude) {
    if (!memberSet.has(fid)) throw new FindingCaseError(`排除记录 #${fid} 不属于该分组`, 400);
    excludeSet.add(fid);
  }
  const kept = members.filter((fid) => !excludeSet.has(fid));
  if (accept) {
    if (kept.length < 2) throw new FindingCaseError("至少保留两条记录", 400);
    return mergeFindingCase(pool, taskID, kept, s.title, s.reason, "human", id, exclude);
  }
  if (exclude.length > 0) throw new FindingCaseError("否决分组时不能排除记录", 400);
  await withEvidenceTx(pool, async (tx) => {
    await lockCaseTask(tx, taskID);
    const cur = await queryOne<{ state: string }>(tx, `SELECT state FROM finding_case_suggestions WHERE id=$1 FOR UPDATE`, [id]);
    if (!cur || cur.state !== "pending") throw new FindingCaseError(CASE_CONFLICT_MSG, 409);
    const ms = await suggestionMembers(tx, id, taskID);
    for (let i = 0; i < ms.length; i++) {
      for (let j = i + 1; j < ms.length; j++) {
        const left = await queryOne<{ case_id: string }>(
          tx,
          `SELECT m.case_id FROM finding_case_members m JOIN finding_cases c ON c.id=m.case_id AND c.active WHERE m.finding_id=$1`,
          [ms[i]],
        );
        const right = await queryOne<{ case_id: string }>(
          tx,
          `SELECT m.case_id FROM finding_case_members m JOIN finding_cases c ON c.id=m.case_id AND c.active WHERE m.finding_id=$1`,
          [ms[j]],
        );
        if (left && right && toNum(left.case_id) === toNum(right.case_id)) continue;
        await query(
          tx,
          `INSERT INTO finding_case_blocks(left_id,right_id,reason)
           VALUES(LEAST($1::bigint,$2::bigint),GREATEST($1::bigint,$2::bigint),'人工否决') ON CONFLICT DO NOTHING`,
          [ms[i], ms[j]],
        );
      }
    }
    await query(tx, `UPDATE finding_case_suggestions SET state='rejected' WHERE id=$1`, [id]);
    await sweepFindingCaseSuggestions(tx, taskID);
  });
  return 0;
}

// --- global finding-cases view (list / contexts / summary / stats) -----------

/** One row of the finding-cases list: a case folder (case set, finding_id 0) or
 * an ungrouped individual finding (case null). */
export interface FindingCaseRow {
  case: FindingCase | null;
  finding_id: number;
  matched_ids: number[];
}

export interface FindingDistinctStats {
  total: number;
  reports: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  unassessed: number;
}

/** Pages findings grouped by case (folders) or individual finding, under the
 * shared filter. Mirrors db/finding_cases.go ListFindingCases. Case folders load
 * their member counts but omit the report body (folders are compact). */
export async function listFindingCases(
  pool: Pool,
  filter: FindingFilter,
  page: number,
  size: number,
): Promise<{ rows: FindingCaseRow[]; total: number }> {
  const pg = page <= 0 ? 1 : page;
  const sz = size <= 0 ? 20 : size;
  const { clause, params } = findingFilterWhere(filter);
  const base =
    `WITH matched AS (SELECT f.id,f.severity,f.created_at,COALESCE(m.case_id,0) cid ` +
    `FROM findings f LEFT JOIN tasks t ON t.id=f.task_id LEFT JOIN finding_case_members m ON m.finding_id=f.id` +
    clause +
    `), entities AS (SELECT CASE WHEN cid>0 THEN 'c:'||cid ELSE 'f:'||id END key,MAX(cid) cid,MIN(id) fid,` +
    `jsonb_agg(id ORDER BY id) matched_ids,MAX(created_at) created,` +
    `MAX(CASE severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END) severity_rank ` +
    `FROM matched GROUP BY key)`;
  const totalRow = await queryOne<{ c: string }>(pool, base + ` SELECT count(*) AS c FROM entities`, params);
  const total = toNum(totalRow?.c);
  const baseOrder = `e.created ` + (filter.timeDirection === "asc" ? "ASC" : "DESC") + `,e.fid DESC`;
  const order = filter.sort === "severity" ? `e.severity_rank DESC,` + baseOrder : baseOrder;
  const pageArgs = [...params, sz, (pg - 1) * sz];
  const rows = await query<{ cid: string; fid: string; matched_ids: number[] | null }>(
    pool,
    base +
      ` SELECT e.cid,e.fid,e.matched_ids FROM entities e ORDER BY ${order} LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
    pageArgs,
  );
  const out: FindingCaseRow[] = [];
  const caseIDs: number[] = [];
  for (const r of rows) {
    out.push({
      case: null,
      finding_id: toNum(r.fid),
      matched_ids: (r.matched_ids ?? []).map((x) => toNum(x)),
    });
    caseIDs.push(toNum(r.cid));
  }
  for (let i = 0; i < out.length; i++) {
    const cid = caseIDs[i] ?? 0;
    if (cid <= 0) continue;
    const c = await getFindingCase(pool, cid);
    const row = out[i];
    if (c && row) {
      delete c.report;
      row.case = c;
      row.finding_id = 0;
    }
  }
  return { rows: out, total };
}

export interface FindingCaseListContext {
  task_name: string;
  task_description: string;
  asset_ids: number[];
  asset_count: number;
  last_found_at: Date;
}

/** Bounded metadata for collapsed folder rows: task name/desc, last-found time,
 * up to 4 asset ids and the full distinct asset count. Mirrors
 * FindingCaseListContexts. */
export async function findingCaseListContexts(pool: Pool, ids: number[]): Promise<Map<number, FindingCaseListContext>> {
  const out = new Map<number, FindingCaseListContext>();
  if (ids.length === 0) return out;
  const rows = await query<{
    id: string;
    task_name: string;
    task_description: string;
    last_found_at: Date;
    asset_ids: unknown;
    asset_count: string;
  }>(
    pool,
    `SELECT c.id AS id,COALESCE(t.name,'') AS task_name,COALESCE(t.description,'') AS task_description,
       COALESCE((SELECT MAX(f.created_at) FROM finding_case_members m JOIN findings f ON f.id=m.finding_id WHERE m.case_id=c.id),c.created_at) AS last_found_at,
       COALESCE((SELECT jsonb_agg(v.id ORDER BY v.id) FROM (
          SELECT DISTINCT a.id FROM finding_case_members m JOIN findings f ON f.id=m.finding_id
          CROSS JOIN LATERAL jsonb_array_elements_text(f.asset_ids) e(v) JOIN assets a ON a.id=e.v::bigint
          WHERE m.case_id=c.id ORDER BY a.id LIMIT 4) v),'[]'::jsonb) AS asset_ids,
       (SELECT COUNT(DISTINCT a.id) FROM finding_case_members m JOIN findings f ON f.id=m.finding_id
          CROSS JOIN LATERAL jsonb_array_elements_text(f.asset_ids) e(v) JOIN assets a ON a.id=e.v::bigint WHERE m.case_id=c.id) AS asset_count
     FROM finding_cases c LEFT JOIN tasks t ON t.id=c.task_id
     WHERE c.id IN (SELECT jsonb_array_elements_text($1::jsonb)::bigint)`,
    [JSON.stringify(ids.map((n) => Number(n)))],
  );
  for (const r of rows) {
    out.set(toNum(r.id), {
      task_name: r.task_name,
      task_description: r.task_description,
      last_found_at: r.last_found_at,
      asset_ids: Array.isArray(r.asset_ids) ? r.asset_ids.map((x) => toNum(x as number)) : [],
      asset_count: toNum(r.asset_count),
    });
  }
  return out;
}

/** Loads a finding for the case list. Evidence is blanked unless originalRow
 * (mirrors FindingCaseSummary); reports are blanked by the route. */
export async function findingCaseSummary(pool: Pool, id: number, originalRow = false): Promise<Finding | null> {
  const f = await getFinding(pool, id);
  if (f && !originalRow) f.evidence = "";
  return f;
}

/** Distinct-defect stats: collapses each case into one defect, ungrouped
 * findings counted individually. Mirrors DistinctFindingStats. */
export async function distinctFindingStats(pool: Pool, taskId: string): Promise<FindingDistinctStats> {
  const { clause, params } = findingFilterWhere({ taskId });
  const row = await queryOne<{
    total: string;
    reports: string;
    critical: string;
    high: string;
    medium: string;
    low: string;
    unassessed: string;
  }>(
    pool,
    `WITH observations AS (SELECT f.id,f.severity,COALESCE(m.case_id,0) cid FROM findings f LEFT JOIN tasks t ON t.id=f.task_id LEFT JOIN finding_case_members m ON m.finding_id=f.id` +
      clause +
      `), defects AS (SELECT severity FROM observations WHERE cid=0 UNION ALL SELECT c.severity FROM finding_cases c WHERE c.id IN(SELECT cid FROM observations WHERE cid>0)) ` +
      `SELECT count(*) AS total,(SELECT count(*) FROM observations) AS reports,` +
      `count(*) FILTER(WHERE severity='critical') AS critical,count(*) FILTER(WHERE severity='high') AS high,` +
      `count(*) FILTER(WHERE severity='medium') AS medium,count(*) FILTER(WHERE severity='low') AS low,` +
      `count(*) FILTER(WHERE severity='') AS unassessed FROM defects`,
    params,
  );
  return {
    total: toNum(row?.total),
    reports: toNum(row?.reports),
    critical: toNum(row?.critical),
    high: toNum(row?.high),
    medium: toNum(row?.medium),
    low: toNum(row?.low),
    unassessed: toNum(row?.unassessed),
  };
}

/** Count of finding rows matching the shared filter (matches the export /
 * selection count). Mirrors MatchingFindingReportCount. */
export async function matchingFindingReportCount(pool: Pool, filter: FindingFilter): Promise<number> {
  const { clause, params } = findingFilterWhere(filter);
  const row = await queryOne<{ c: string }>(
    pool,
    `SELECT COUNT(*) AS c FROM findings f LEFT JOIN tasks t ON t.id=f.task_id` + clause,
    params,
  );
  return toNum(row?.c);
}
