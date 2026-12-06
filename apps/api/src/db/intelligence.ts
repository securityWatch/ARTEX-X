import type { QueryResultRow } from "pg";
import { exec, query, queryOne, toNum, type Queryable } from "./query.js";
import { getBool } from "./settings.js";

// Task/asset intelligence (credentials, leads, sensitive data) — read/update
// side mirrors db/intelligence.go: ListIntelligence / GetIntelligence /
// UpdateIntelligenceStatus. The write path (RecordIntelligence) is driven by the
// agent toolset, which lands with the tool catalog; the REST surface only reads
// and flips status.

export const SETTING_TASK_INTELLIGENCE = "task_intelligence_enabled";
export const SETTING_CREDENTIAL_AGENT = "credential_agent_enabled";
export const SETTING_CREDENTIAL_TRAFFIC = "credential_traffic_binding";

export type IntelligenceKind = "credential" | "lead" | "sensitive_data";

export interface IntelligenceInput {
  kind: string;
  title: string;
  content: string;
  evidence: string;
  confidence: string;
  status: string;
  asset_ids: number[];
}

export interface Intelligence extends IntelligenceInput {
  id: number;
  task_id: number;
  node_id?: number;
  worker: string;
  created_at: Date;
  updated_at: Date;
  inherited: boolean;
  source_session?: string;
  credentials?: unknown;
}

export interface IntelligenceFilter {
  taskId?: number;
  assetId?: number;
  kind?: string;
  status?: string;
  query?: string;
  limit?: number;
  offset?: number;
}

export interface IntelligencePage {
  items: Intelligence[];
  total: number;
  counts: Record<string, number>;
  enabled: boolean;
  credential_agent_enabled: boolean;
  credential_traffic_binding: boolean;
}

/** Per-kind status whitelist (mirrors ValidIntelligenceStatus). */
export function validIntelligenceStatus(kind: string, status: string): boolean {
  switch (kind) {
    case "credential":
      return status === "unverified" || status === "verified" || status === "invalid";
    case "lead":
      return status === "pending" || status === "in_progress" || status === "dismissed" || status === "converted";
    case "sensitive_data":
      return status === "suspected" || status === "confirmed" || status === "dismissed";
    default:
      return false;
  }
}

// Shared scope: direct task rows plus rows inherited via task_relations; asset
// scope filters on jsonb membership. $1 = task id (0 = any), $2 = asset id
// (0 = any).
const INTELLIGENCE_SCOPE = ` FROM task_intelligence i JOIN tasks t ON t.id=i.task_id AND t.deleted_at IS NULL WHERE
 ($1::bigint=0 OR i.task_id=$1 OR EXISTS(SELECT 1 FROM task_relations r WHERE r.task_id=$1 AND r.source_task_id=i.task_id))
 AND ($2::bigint=0 OR i.asset_ids @> jsonb_build_array($2::bigint))`;

// Resolve provenance from the graph, never from a worker's display number.
const INTELLIGENCE_SOURCE_SESSION = `, COALESCE(
 (SELECT 'intent:' || n.id::text FROM exploration_nodes n WHERE n.id=i.node_id AND n.exploration_id=t.exploration_id AND n.kind='intent'),
 (SELECT 'intent:' || min(n.id)::text FROM exploration_edges e JOIN exploration_nodes n ON n.id=e.src_id AND n.kind='intent'
  WHERE e.dst_id=i.node_id AND e.rel='yields' AND e.exploration_id=t.exploration_id AND n.exploration_id=t.exploration_id HAVING count(*)=1),
 CASE WHEN i.worker='planner' THEN 'plan' ELSE '' END) AS source_session`;

const INTELLIGENCE_COLS = `i.id,i.task_id,i.node_id,i.kind,i.title,i.content,i.evidence,i.confidence,i.status,i.asset_ids,i.worker,i.created_at,i.updated_at,i.credential_analysis`;

function jsonValue(v: unknown): unknown {
  if (v === null || v === undefined) return null;
  if (typeof v === "string") {
    try {
      return JSON.parse(v);
    } catch {
      return null;
    }
  }
  return v;
}

function assetIdList(v: unknown): number[] {
  const parsed = jsonValue(v);
  if (!Array.isArray(parsed)) return [];
  return parsed.map((x) => toNum(x));
}

/** Maps a raw row (already-parsed JSONB) to the Intelligence DTO. */
export function mapIntelligence(r: QueryResultRow): Intelligence {
  const item: Intelligence = {
    id: toNum(r.id),
    task_id: toNum(r.task_id),
    kind: String(r.kind),
    title: String(r.title),
    content: String(r.content),
    evidence: String(r.evidence),
    confidence: String(r.confidence),
    status: String(r.status),
    asset_ids: assetIdList(r.asset_ids),
    worker: String(r.worker),
    created_at: r.created_at as Date,
    updated_at: r.updated_at as Date,
    inherited: false,
  };
  if (r.node_id !== null && r.node_id !== undefined) item.node_id = toNum(r.node_id);
  const cred = jsonValue(r.credential_analysis);
  if (cred !== null) item.credentials = cred;
  if (typeof r.source_session === "string" && r.source_session !== "") item.source_session = r.source_session;
  return item;
}

/** Lists intelligence with counts, total, and feature flags (mirrors ListIntelligence). */
export async function listIntelligence(q: Queryable, f: IntelligenceFilter): Promise<IntelligencePage> {
  let limit = f.limit ?? 0;
  if (limit <= 0 || limit > 100) limit = 25;
  let offset = f.offset ?? 0;
  if (offset < 0) offset = 0;
  const taskId = f.taskId && f.taskId > 0 ? f.taskId : 0;
  const assetId = f.assetId && f.assetId > 0 ? f.assetId : 0;

  const enabled = await getBool(q, SETTING_TASK_INTELLIGENCE, false);
  const credAgent = await getBool(q, SETTING_CREDENTIAL_AGENT, false);
  const credTraffic = credAgent && (await getBool(q, SETTING_CREDENTIAL_TRAFFIC, false));
  const page: IntelligencePage = {
    items: [],
    total: 0,
    counts: { credential: 0, lead: 0, sensitive_data: 0 },
    enabled,
    credential_agent_enabled: credAgent,
    credential_traffic_binding: credTraffic,
  };

  const countRows = await query<{ kind: string; n: string }>(
    q,
    `SELECT kind,count(*) AS n` + INTELLIGENCE_SCOPE + ` GROUP BY kind`,
    [taskId, assetId],
  );
  for (const r of countRows) page.counts[String(r.kind)] = toNum(r.n);

  const where =
    INTELLIGENCE_SCOPE +
    ` AND ($3='' OR kind=$3) AND ($4='' OR i.status=$4) AND ($5='' OR i.title ILIKE '%'||$5||'%' OR i.content ILIKE '%'||$5||'%' OR i.evidence ILIKE '%'||$5||'%' OR i.worker ILIKE '%'||$5||'%')`;
  const args = [taskId, assetId, f.kind ?? "", f.status ?? "", f.query ?? ""];

  const totalRow = await queryOne<{ n: string }>(q, `SELECT count(*) AS n` + where, args);
  page.total = toNum(totalRow?.n);

  const rows = await query(
    q,
    `SELECT ` + INTELLIGENCE_COLS + INTELLIGENCE_SOURCE_SESSION + where + ` ORDER BY i.id DESC LIMIT $6 OFFSET $7`,
    [...args, limit, offset],
  );
  for (const r of rows) {
    const item = mapIntelligence(r);
    item.inherited = taskId > 0 && item.task_id !== taskId;
    page.items.push(item);
  }
  return page;
}

/** Returns one intelligence row, or null when it is missing/soft-deleted task. */
export async function getIntelligence(q: Queryable, id: number): Promise<Intelligence | null> {
  const row = await queryOne(
    q,
    `SELECT ` +
      INTELLIGENCE_COLS +
      INTELLIGENCE_SOURCE_SESSION +
      ` FROM task_intelligence i JOIN tasks t ON t.id=i.task_id AND t.deleted_at IS NULL WHERE i.id=$1`,
    [id],
  );
  return row ? mapIntelligence(row) : null;
}

export type RetryCredentialResult = "ok" | "notfound";

/**
 * Re-queues a credential analysis job (mirrors RetryCredentialJob): merges a
 * queued state + force_extract flag into credential_analysis, but only when the
 * row is an existing credential of a live task that is not mid-processing.
 */
export async function retryCredentialJob(q: Queryable, taskId: number, id: number): Promise<RetryCredentialResult> {
  const n = await exec(
    q,
    `UPDATE task_intelligence i
     SET credential_analysis=COALESCE(credential_analysis,'{}'::jsonb)||'{"state":"queued","error":"","force_extract":true}'::jsonb
     WHERE id=$1 AND task_id=$2 AND kind='credential'
       AND COALESCE(credential_analysis->>'state','')<>'processing'
       AND EXISTS(SELECT 1 FROM tasks t WHERE t.id=i.task_id AND t.deleted_at IS NULL AND t.archived_at IS NULL)`,
    [id, taskId],
  );
  return n === 0 ? "notfound" : "ok";
}

export type UpdateIntelligenceResult = "ok" | "notfound" | "invalid";

/** Flips an intelligence row's status within its owning task (mirrors UpdateIntelligenceStatus). */
export async function updateIntelligenceStatus(
  q: Queryable,
  taskId: number,
  id: number,
  status: string,
): Promise<UpdateIntelligenceResult> {
  const item = await getIntelligence(q, id);
  if (!item || item.task_id !== taskId) return "notfound";
  if (!validIntelligenceStatus(item.kind, status)) return "invalid";
  const n = await exec(
    q,
    `UPDATE task_intelligence SET status=$3,updated_at=now()
     WHERE id=$1 AND task_id=$2 AND EXISTS(SELECT 1 FROM tasks WHERE tasks.id=$2 AND deleted_at IS NULL)`,
    [id, taskId, status],
  );
  return n === 0 ? "notfound" : "ok";
}
