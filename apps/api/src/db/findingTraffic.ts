import { createHash } from "node:crypto";
import type { Pool, PoolClient } from "pg";
import { cleanText, exec, query, queryOne, toNum, withTx } from "./query.js";

// Finding-traffic evidence (mirrors db/finding_traffic.go). A finding binds one
// or more immutable traffic snapshots as evidence. Snapshots are content-
// addressed: their id is the sha256 of a canonical JSON form, and the request/
// response bodies live as blob files under <dataDir>/evidence. All evidence
// writes and reads that touch the filesystem are serialized through a single
// advisory lock so the SQL references and the blob files stay consistent across
// processes (export, GC, archive).

export const FINDING_EVIDENCE_LOCK_KEY = 7337741004;

export type EvidenceErrorKind =
  | "conflict"
  | "finding_not_found"
  | "evidence_not_found"
  | "archive_state"
  | "invalid";

/** Typed evidence error; the HTTP layer maps kind → status (409/404/422). */
export class EvidenceError extends Error {
  readonly kind: EvidenceErrorKind;
  constructor(kind: EvidenceErrorKind, message: string) {
    super(message);
    this.name = "EvidenceError";
    this.kind = kind;
  }
}

export function conflictError(): EvidenceError {
  return new EvidenceError("conflict", "流量证据已变更，请刷新后重试");
}
export function findingNotFoundError(): EvidenceError {
  return new EvidenceError("finding_not_found", "漏洞不存在");
}
export function evidenceNotFoundError(): EvidenceError {
  return new EvidenceError("evidence_not_found", "流量证据不存在");
}

export interface TrafficRef {
  traffic_id: string;
  role?: string;
  note?: string;
}

export const TRAFFIC_ROLES = ["baseline", "proof", "verification", "supporting"] as const;

export function validTrafficRole(role: string): boolean {
  return (TRAFFIC_ROLES as readonly string[]).includes(role);
}

export interface TrafficEvidenceSnapshot {
  id: string;
  source_traffic_id: string;
  captured_at: number;
  url: string;
  method: string;
  status: number;
  content_type: string;
  req_head: string;
  resp_head: string;
  req_hash: string;
  resp_hash: string;
  req_len: number;
  resp_len: number;
  created_at: Date;
}

export interface FindingTrafficBinding {
  id: string;
  finding_id: string;
  snapshot_id: string;
  role: string;
  note: string;
  position: number;
  created_at: Date;
  snapshot: TrafficEvidenceSnapshot;
}

export interface FindingTraffic {
  finding_id: string;
  version: number;
  report_version: number;
  bindings: FindingTrafficBinding[];
}

export interface PreparedTrafficEvidence {
  ref: TrafficRef;
  snapshot: TrafficEvidenceSnapshot;
}

/**
 * Trims ids, defaults role to "supporting" and dedupes by traffic id. Throws
 * EvidenceError("invalid") on empty ids or unknown roles.
 */
export function normalizeTrafficRefs(refs: readonly TrafficRef[]): TrafficRef[] {
  const out: TrafficRef[] = [];
  const seen = new Set<string>();
  for (const ref of refs) {
    const id = (ref.traffic_id ?? "").trim();
    if (id === "") throw new EvidenceError("invalid", "traffic_id 不能为空");
    const role = (ref.role ?? "") === "" ? "supporting" : ref.role!;
    if (!validTrafficRole(role)) throw new EvidenceError("invalid", `无效的流量用途 "${role}"`);
    if (!seen.has(id)) {
      out.push({ traffic_id: id, role, note: ref.note ?? "" });
      seen.add(id);
    }
  }
  return out;
}

/** Makes the snapshot's text columns safe for PostgreSQL (strip NUL / fix UTF-8). */
export function normalizeSnapshot(s: TrafficEvidenceSnapshot): TrafficEvidenceSnapshot {
  return {
    ...s,
    source_traffic_id: cleanText(s.source_traffic_id),
    url: cleanText(s.url),
    method: cleanText(s.method),
    content_type: cleanText(s.content_type),
    req_head: cleanText(s.req_head),
    resp_head: cleanText(s.resp_head),
  };
}

/** Content-addressed id: sha256 of the canonical normalized snapshot (no id/time). */
export function trafficSnapshotID(snapshot: TrafficEvidenceSnapshot): string {
  const n = normalizeSnapshot(snapshot);
  const canonical = {
    id: "",
    source_traffic_id: n.source_traffic_id,
    captured_at: n.captured_at,
    url: n.url,
    method: n.method,
    status: n.status,
    content_type: n.content_type,
    req_head: n.req_head,
    resp_head: n.resp_head,
    req_hash: n.req_hash,
    resp_hash: n.resp_hash,
    req_len: n.req_len,
    resp_len: n.resp_len,
    created_at: "",
  };
  return createHash("sha256").update(JSON.stringify(canonical)).digest("hex");
}

/** Serializes a transaction under the evidence advisory lock (mirrors WithEvidenceTx). */
export async function withEvidenceTx<T>(pool: Pool, fn: (tx: PoolClient) => Promise<T>): Promise<T> {
  return withTx(pool, async (tx) => {
    await query(tx, `SELECT pg_advisory_xact_lock($1)`, [FINDING_EVIDENCE_LOCK_KEY]);
    return fn(tx);
  });
}

/**
 * Serializes writes with archive queueing (which locks the same task row). Once
 * queued, the task's snapshots must not acquire new evidence.
 */
export async function lockTaskEvidenceTx(tx: PoolClient, taskId: number): Promise<void> {
  if (taskId === 0) return;
  const task = await queryOne<{ deleted_at: Date | null }>(
    tx,
    `SELECT deleted_at FROM tasks WHERE id = $1 FOR UPDATE`,
    [taskId],
  );
  if (!task) throw new EvidenceError("archive_state", "任务不存在");
  if (task.deleted_at !== null) throw new EvidenceError("archive_state", "task archive state does not allow this operation");
  const ar = await queryOne<{ state: string }>(tx, `SELECT state FROM task_archives WHERE task_id = $1`, [taskId]);
  if (ar && ar.state !== "archive_failed") {
    throw new EvidenceError("archive_state", "task archive state does not allow this operation");
  }
}

/** Locks the finding's task + evidence-version row; optional version is optimistic-checked. */
export async function lockFindingEvidenceTx(
  tx: PoolClient,
  findingId: number,
  version: number | null,
): Promise<void> {
  const f = await queryOne<{ task_id: string | null }>(tx, `SELECT task_id FROM findings WHERE id = $1`, [findingId]);
  if (!f) throw findingNotFoundError();
  if (f.task_id !== null) await lockTaskEvidenceTx(tx, toNum(f.task_id));
  const row = await queryOne<{ evidence_version: string }>(
    tx,
    `SELECT evidence_version FROM findings WHERE id = $1 FOR UPDATE`,
    [findingId],
  );
  if (!row) throw findingNotFoundError();
  const current = toNum(row.evidence_version);
  if (version !== null && version !== current) throw conflictError();
}

/** Inserts a snapshot row, asserting its id matches its canonical hash. */
export async function insertEvidenceSnapshotTx(tx: PoolClient, s: TrafficEvidenceSnapshot): Promise<void> {
  if (s.id !== trafficSnapshotID(s)) throw new Error("证据快照元数据哈希不匹配");
  const id = s.id;
  const n = normalizeSnapshot(s);
  const createdAt = s.created_at && s.created_at.getTime() !== 0 ? s.created_at : new Date();
  await exec(
    tx,
    `INSERT INTO traffic_evidence_snapshots
       (id,source_traffic_id,captured_at,url,method,status,content_type,req_head,resp_head,req_hash,resp_hash,req_len,resp_len,created_at)
     VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT(id) DO NOTHING`,
    [
      id,
      n.source_traffic_id,
      n.captured_at,
      n.url,
      n.method,
      n.status,
      n.content_type,
      n.req_head,
      n.resp_head,
      n.req_hash,
      n.resp_hash,
      n.req_len,
      n.resp_len,
      createdAt,
    ],
  );
}

/** Appends prepared evidence to a finding, bumping its evidence version when changed. */
export async function addFindingTrafficTx(
  tx: PoolClient,
  findingId: number,
  prepared: readonly PreparedTrafficEvidence[],
): Promise<void> {
  const posRow = await queryOne<{ position: number }>(
    tx,
    `SELECT COALESCE(MAX(position)+1,0) AS position FROM finding_traffic_bindings WHERE finding_id = $1`,
    [findingId],
  );
  let position = toNum(posRow?.position);
  let changed = false;
  for (const item of prepared) {
    await insertEvidenceSnapshotTx(tx, item.snapshot);
    await exec(tx, `UPDATE traffic_evidence_snapshots SET unreferenced_at=NULL WHERE id = $1`, [item.snapshot.id]);
    const n = await exec(
      tx,
      `INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,note,position)
       VALUES($1,$2,$3,$4,$5) ON CONFLICT(finding_id,snapshot_id) DO NOTHING`,
      [findingId, item.snapshot.id, item.ref.role ?? "supporting", item.ref.note ?? "", position],
    );
    if (n > 0) {
      changed = true;
      position++;
    }
  }
  if (changed) await bumpEvidenceVersionTx(tx, findingId);
}

export async function bumpEvidenceVersionTx(tx: PoolClient, findingId: number): Promise<void> {
  await exec(tx, `UPDATE findings SET evidence_version=evidence_version+1 WHERE id = $1`, [findingId]);
}

interface BindingRow {
  id: string;
  finding_id: string;
  snapshot_id: string;
  role: string;
  note: string;
  position: number;
  created_at: Date;
  s_source_traffic_id: string;
  s_captured_at: string;
  s_url: string;
  s_method: string;
  s_status: number;
  s_content_type: string;
  s_req_head: string;
  s_resp_head: string;
  s_req_hash: string;
  s_resp_hash: string;
  s_req_len: string;
  s_resp_len: string;
  s_created_at: Date;
}

/** Reads a finding's evidence version + ordered bindings with joined snapshots. */
export async function findingTrafficTx(tx: PoolClient, findingId: number): Promise<FindingTraffic> {
  const f = await queryOne<{ evidence_version: string; report_evidence_version: string }>(
    tx,
    `SELECT evidence_version,report_evidence_version FROM findings WHERE id = $1`,
    [findingId],
  );
  if (!f) throw findingNotFoundError();
  const rows = await query<BindingRow>(
    tx,
    `SELECT b.id,b.finding_id,b.snapshot_id,b.role,b.note,b.position,b.created_at,
            s.source_traffic_id AS s_source_traffic_id,s.captured_at AS s_captured_at,s.url AS s_url,
            s.method AS s_method,s.status AS s_status,s.content_type AS s_content_type,
            s.req_head AS s_req_head,s.resp_head AS s_resp_head,s.req_hash AS s_req_hash,
            s.resp_hash AS s_resp_hash,s.req_len AS s_req_len,s.resp_len AS s_resp_len,
            s.created_at AS s_created_at
     FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id
     WHERE b.finding_id=$1 ORDER BY b.position,b.id`,
    [findingId],
  );
  return {
    finding_id: String(findingId),
    version: toNum(f.evidence_version),
    report_version: toNum(f.report_evidence_version),
    bindings: rows.map(mapBinding),
  };
}

function mapBinding(r: BindingRow): FindingTrafficBinding {
  return {
    id: String(r.id),
    finding_id: String(r.finding_id),
    snapshot_id: r.snapshot_id,
    role: r.role,
    note: r.note,
    position: r.position,
    created_at: r.created_at,
    snapshot: {
      id: r.snapshot_id,
      source_traffic_id: r.s_source_traffic_id,
      captured_at: toNum(r.s_captured_at),
      url: r.s_url,
      method: r.s_method,
      status: r.s_status,
      content_type: r.s_content_type,
      req_head: r.s_req_head,
      resp_head: r.s_resp_head,
      req_hash: r.s_req_hash,
      resp_hash: r.s_resp_hash,
      req_len: toNum(r.s_req_len),
      resp_len: toNum(r.s_resp_len),
      created_at: r.s_created_at,
    },
  };
}

/** Reads a finding's traffic evidence (mirrors DB.GetFindingTraffic). */
export async function getFindingTraffic(pool: Pool, findingId: number): Promise<FindingTraffic> {
  return withEvidenceTx(pool, (tx) => findingTrafficTx(tx, findingId));
}

/**
 * Edits one binding (role/note), removes one, or reorders all of them. A version
 * mismatch raises conflictError; a missing binding raises evidenceNotFoundError.
 */
export async function editFindingTraffic(
  pool: Pool,
  findingId: number,
  bindingId: number,
  version: number,
  role: string | null,
  note: string | null,
  remove: boolean,
  order: number[] | null,
): Promise<void> {
  if (role !== null && !validTrafficRole(role)) throw new EvidenceError("invalid", "无效的流量用途");
  await withEvidenceTx(pool, async (tx) => {
    await lockFindingEvidenceTx(tx, findingId, version);
    if (order !== null) {
      const current = await findingTrafficTx(tx, findingId);
      if (order.length !== current.bindings.length) throw conflictError();
      const ids = new Set(current.bindings.map((b) => toNum(b.id)));
      for (let position = 0; position < order.length; position++) {
        const id = order[position]!;
        if (!ids.has(id)) throw conflictError();
        ids.delete(id);
        await exec(
          tx,
          `UPDATE finding_traffic_bindings SET position=$1 WHERE finding_id=$2 AND id=$3`,
          [position, findingId, id],
        );
      }
    } else {
      let n: number;
      if (remove) {
        n = await exec(tx, `DELETE FROM finding_traffic_bindings WHERE finding_id=$1 AND id=$2`, [findingId, bindingId]);
      } else {
        n = await exec(
          tx,
          `UPDATE finding_traffic_bindings SET role=COALESCE($3,role),note=COALESCE($4,note) WHERE finding_id=$1 AND id=$2`,
          [findingId, bindingId, role, note],
        );
      }
      if (n === 0) throw evidenceNotFoundError();
    }
    await bumpEvidenceVersionTx(tx, findingId);
  });
}

/** Sets a finding's report + freezes the evidence version it was written against. */
export async function setFindingReportVersionByNodeID(
  pool: Pool,
  nodeId: number,
  report: string,
  version: number | null,
): Promise<number> {
  return withEvidenceTx(pool, async (tx) => {
    const f = await queryOne<{ id: string }>(tx, `SELECT id FROM findings WHERE node_id = $1`, [nodeId]);
    if (!f) return 0;
    const id = toNum(f.id);
    await lockFindingEvidenceTx(tx, id, version);
    return exec(
      tx,
      `UPDATE findings SET report=$2,report_evidence_version=COALESCE($3::bigint,CASE WHEN evidence_version=0 THEN 0 ELSE -1 END) WHERE id=$1`,
      [id, cleanText(report), version],
    );
  });
}
