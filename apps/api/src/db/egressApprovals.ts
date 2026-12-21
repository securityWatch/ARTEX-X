import type { Pool } from "pg";
import { query, queryOne, toNum } from "./query.js";

export type EgressApprovalStatus = "pending" | "allowed" | "denied" | "expired";

export interface EgressApproval {
  id: number;
  rootTaskId: number;
  taskId: number;
  host: string;
  port: number;
  reason: string;
  status: EgressApprovalStatus;
  ttlSeconds: number;
  createdAt: Date;
  decidedAt: Date | null;
  expiresAt: Date | null;
  decidedBy: string;
}

interface Row extends Record<string, unknown> {
  id: string;
  root_task_id: string;
  task_id: string;
  host: string;
  port: string;
  reason: string;
  status: EgressApprovalStatus;
  ttl_seconds: string;
  created_at: Date;
  decided_at: Date | null;
  expires_at: Date | null;
  decided_by: string;
}

const COLS = `id, root_task_id, task_id, host, port, reason, status, ttl_seconds, created_at, decided_at, expires_at, decided_by`;

function mapApproval(r: Row): EgressApproval {
  return {
    id: toNum(r.id),
    rootTaskId: toNum(r.root_task_id),
    taskId: toNum(r.task_id),
    host: r.host,
    port: toNum(r.port),
    reason: r.reason,
    status: r.status,
    ttlSeconds: toNum(r.ttl_seconds),
    createdAt: r.created_at,
    decidedAt: r.decided_at,
    expiresAt: r.expires_at,
    decidedBy: r.decided_by,
  };
}

export interface EgressApprovalFilter {
  status?: string;
  taskId?: number;
  limit?: number;
}

export async function listEgressApprovals(pool: Pool, f: EgressApprovalFilter = {}): Promise<EgressApproval[]> {
  const where: string[] = [];
  const params: unknown[] = [];
  if (f.status) {
    params.push(f.status);
    where.push(`status=$${params.length}`);
  }
  if (f.taskId) {
    params.push(f.taskId);
    where.push(`task_id=$${params.length}`);
  }
  params.push(Math.min(500, Math.max(1, Math.trunc(f.limit ?? 100))));
  const rows = await query<Row>(
    pool,
    `SELECT ${COLS} FROM egress_approvals
      ${where.length ? "WHERE " + where.join(" AND ") : ""}
      ORDER BY id DESC LIMIT $${params.length}`,
    params,
  );
  return rows.map(mapApproval);
}

export async function decideEgressApproval(
  pool: Pool,
  id: number,
  action: "allow" | "deny",
  ttlSeconds = 1800,
  decidedBy = "admin",
): Promise<EgressApproval | null> {
  const ttl = Math.min(86400, Math.max(1, Math.trunc(ttlSeconds)));
  const row = await queryOne<Row>(
    pool,
    action === "allow"
      ? `UPDATE egress_approvals
            SET status='allowed', ttl_seconds=$2, decided_by=$3, decided_at=now(),
                expires_at=now() + ($2::int * interval '1 second')
          WHERE id=$1 AND status='pending' RETURNING ${COLS}`
      : `UPDATE egress_approvals
            SET status='denied', ttl_seconds=$2, decided_by=$3, decided_at=now(), expires_at=NULL
          WHERE id=$1 AND status='pending' RETURNING ${COLS}`,
    [id, ttl, decidedBy],
  );
  return row ? mapApproval(row) : null;
}

function approvalURL(u: URL): { host: string; port: number } {
  return { host: u.hostname.toLowerCase().replace(/\[|\]/g, ""), port: u.port ? Number(u.port) : u.protocol === "https:" ? 443 : 80 };
}

export interface EgressDecision {
  allowed: boolean;
  pendingIds: number[];
}

/**
 * Looks for active temporary approvals for all URLs. Any uncovered host:port
 * gets one pending approval row (deduped) so a human can allow it explicitly.
 */
export async function resolveEgressApproval(pool: Pool, taskId: number, urls: readonly URL[]): Promise<EgressDecision> {
  const task = await queryOne<{ id: string; root_task_id: string | null }>(
    pool,
    `SELECT id, root_task_id FROM tasks WHERE id=$1 AND deleted_at IS NULL`,
    [taskId],
  );
  if (!task) return { allowed: false, pendingIds: [] };
  const rootId = toNum(task.root_task_id ?? task.id);
  const pendingIds: number[] = [];
  for (const u of urls) {
    const { host, port } = approvalURL(u);
    if (!host) continue;
    const active = await queryOne<{ id: string }>(
      pool,
      `SELECT id FROM egress_approvals
        WHERE root_task_id=$1 AND host=$2 AND port=$3 AND status='allowed'
          AND (expires_at IS NULL OR expires_at > now()) LIMIT 1`,
      [rootId, host, port],
    );
    if (active) continue;
    const existing = await queryOne<{ id: string }>(
      pool,
      `SELECT id FROM egress_approvals
        WHERE root_task_id=$1 AND host=$2 AND port=$3 AND status='pending' LIMIT 1`,
      [rootId, host, port],
    );
    if (existing) {
      pendingIds.push(toNum(existing.id));
      continue;
    }
    const created = await queryOne<{ id: string }>(
      pool,
      `INSERT INTO egress_approvals(root_task_id, task_id, host, port, reason)
       VALUES ($1,$2,$3,$4,$5) RETURNING id`,
      [rootId, taskId, host, port, "request policy egress block"],
    );
    if (created) pendingIds.push(toNum(created.id));
  }
  return { allowed: pendingIds.length === 0, pendingIds };
}
