import { isIP } from "node:net";
import type { Pool, QueryResultRow } from "pg";
import { query, queryOne, toNum } from "./query.js";
import { addTaskScope } from "./scope.js";
import {
  createTaskWithExploration,
  getTask,
  inheritTaskContext,
  type Task,
} from "./tasks.js";
import type { AssetInput } from "./assets.js";

// Discovery -> task dispatch. Public subdomains/public IPs are reported upward to
// the root task and deduped through one row per (root, canonical key). Internal
// addresses discovered after exploitation are recorded as local pivots and never
// enter the root queue, because the root task cannot reach them.

export type DiscoveryStatus = "pending" | "accepted" | "duplicate" | "rejected" | "local";
export type DiscoveryKind = "subdomain" | "root_domain" | "ip" | "site" | "service";
export type Reachability = "public" | "internal" | "unknown";

export interface DiscoveryEvent {
  id: number;
  rootTaskId: number;
  reporterTaskId: number | null;
  target: string;
  canonicalKey: string;
  targetKind: DiscoveryKind;
  reachability: Reachability;
  scopeVerdict: "in_scope" | "out_of_scope" | "unknown";
  status: DiscoveryStatus;
  ownerTaskId: number | null;
  reason: string;
  evidence: string;
  source: string;
  createdAt: Date;
  updatedAt: Date;
}

interface DiscoveryRow extends QueryResultRow {
  id: string;
  root_task_id: string;
  reporter_task_id: string | null;
  target: string;
  canonical_key: string;
  target_kind: DiscoveryKind;
  reachability: Reachability;
  scope_verdict: "in_scope" | "out_of_scope" | "unknown";
  status: DiscoveryStatus;
  owner_task_id: string | null;
  reason: string;
  evidence: string;
  source: string;
  created_at: Date;
  updated_at: Date;
}

function mapEvent(r: DiscoveryRow): DiscoveryEvent {
  return {
    id: toNum(r.id),
    rootTaskId: toNum(r.root_task_id),
    reporterTaskId: r.reporter_task_id === null ? null : toNum(r.reporter_task_id),
    target: r.target,
    canonicalKey: r.canonical_key,
    targetKind: r.target_kind,
    reachability: r.reachability,
    scopeVerdict: r.scope_verdict,
    status: r.status,
    ownerTaskId: r.owner_task_id === null ? null : toNum(r.owner_task_id),
    reason: r.reason,
    evidence: r.evidence,
    source: r.source,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

function isPrivateIPv4(host: string): boolean {
  const parts = host.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const a = parts[0] ?? 0;
  const b = parts[1] ?? 0;
  return (
    a === 0 ||
    a === 10 ||
    a === 127 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 198 && (b === 18 || b === 19)) ||
    a >= 224
  );
}

function isPrivateIPv6(host: string): boolean {
  const h = host.toLowerCase();
  return h === "::1" || h.startsWith("fc") || h.startsWith("fd") || h.startsWith("fe80:");
}

function normalizeService(raw: string): string {
  let s = raw.trim();
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) s = "http://" + s;
  try {
    const u = new URL(s);
    const scheme = u.protocol.replace(/:$/, "").toLowerCase();
    const host = u.hostname.toLowerCase();
    const port = u.port || (scheme === "https" ? "443" : "80");
    const isDefault = (scheme === "http" && port === "80") || (scheme === "https" && port === "443");
    const hostText = host.includes(":") ? `[${host}]` : host;
    return `${scheme}://${hostText}${isDefault ? "" : `:${port}`}`;
  } catch {
    return s.replace(/\/+$/, "").toLowerCase();
  }
}

function normalizeTarget(raw: string, kind: DiscoveryKind = "subdomain"): string {
  if (kind === "service") return normalizeService(raw);
  let s = raw.trim().toLowerCase();
  const scheme = s.indexOf("://");
  if (scheme >= 0) s = s.slice(scheme + 3);
  const slash = s.indexOf("/");
  if (slash >= 0) s = s.slice(0, slash);
  const colon = s.lastIndexOf(":");
  if (colon > 0 && s.indexOf("]") < 0 && /^\d+$/.test(s.slice(colon + 1))) s = s.slice(0, colon);
  return s.replace(/\.+$/, "");
}

function classify(target: string, kind: DiscoveryKind): Reachability {
  const t = kind === "service" ? (() => {
    try {
      return new URL(target).hostname;
    } catch {
      return target;
    }
  })() : normalizeTarget(target);
  if (isIP(t) === 4) return isPrivateIPv4(t) ? "internal" : "public";
  if (isIP(t) === 6) return isPrivateIPv6(t) ? "internal" : "public";
  if (
    t === "localhost" ||
    !t.includes(".") ||
    t.endsWith(".local") ||
    t.endsWith(".internal") ||
    t.endsWith(".lan")
  ) {
    return "internal";
  }
  return kind === "ip" ? "unknown" : "public";
}

function canonicalKey(target: string, kind: DiscoveryKind): string {
  if (kind === "service") return `service:${target}`;
  const t = normalizeTarget(target);
  if (kind === "ip" || isIP(t) !== 0) return `ip:${t}`;
  return `host:${t}`;
}

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return ((parts[0]! << 24) >>> 0) + (parts[1]! << 16) + (parts[2]! << 8) + parts[3]!;
}

function inCidr(ip: string, cidr: string): boolean {
  const [net, prefixRaw] = cidr.split("/");
  const prefix = Number(prefixRaw);
  if (!net || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  const a = ipv4ToInt(ip);
  const b = ipv4ToInt(net);
  if (a === null || b === null) return false;
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  return (a & mask) === (b & mask);
}

async function scopeRows(pool: Pool, rootTaskId: number): Promise<
  Array<{ kind: string; domain: string | null; net: string | null; value: string | null }>
> {
  return query(
    pool,
    `SELECT kind, domain, net::text AS net, value FROM task_scope WHERE task_id = $1`,
    [rootTaskId],
  );
}

/** Scope decision against the root task's authorized scope only. */
export async function checkDiscoveryScope(
  pool: Pool,
  rootTaskId: number,
  target: string,
  kind: DiscoveryKind,
): Promise<"in_scope" | "out_of_scope" | "unknown"> {
  const rows = await scopeRows(pool, rootTaskId);
  if (rows.length === 0) return "unknown";
  const host =
    kind === "service"
      ? (() => {
          try {
            return new URL(target).hostname.toLowerCase();
          } catch {
            return normalizeTarget(target);
          }
        })()
      : normalizeTarget(target);
  for (const row of rows) {
    if (row.kind === "root_domain" && row.domain) {
      const d = row.domain.toLowerCase();
      if (host === d || host.endsWith(`.${d}`)) return "in_scope";
    } else if (row.kind === "subdomain" && row.domain) {
      if (host === row.domain.toLowerCase()) return "in_scope";
    } else if (row.kind === "ip" && row.net) {
      if (host === row.net.split("/")[0]?.toLowerCase()) return "in_scope";
    } else if (row.kind === "cidr" && row.net) {
      if (isIP(host) === 4 && inCidr(host, row.net)) return "in_scope";
    }
  }
  return kind === "ip" && isIP(host) === 0 ? "unknown" : "out_of_scope";
}

/**
 * True when `text` explicitly mentions the service target. This parses the
 * URL boundary instead of doing a raw prefix match, so `http://host` does not
 * accidentally match a different `http://host:8081` task; an omitted port only
 * matches its default port.
 */
export function serviceMentioned(text: string, target: string): boolean {
  let normalizedTarget: string;
  try {
    normalizedTarget = normalizeTarget(target, "service");
  } catch {
    return false;
  }
  const targetURL = new URL(normalizedTarget);
  const explicitPort = /:\d+$/.test(normalizedTarget);
  const defaultPort = targetURL.protocol === "https:" ? "443" : "80";
  const escaped = normalizedTarget.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const portPart = explicitPort ? "" : `(?::${defaultPort})?`;
  const re = new RegExp(`(^|[^a-z0-9.-])${escaped}${portPart}(?![0-9a-z.:-])`, "i");
  return re.test(text);
}

export interface ReportDiscoveryInput {
  target: string;
  targetKind: DiscoveryKind;
  source?: string;
  evidence?: string;
}

/** Records one discovery; public targets enter the root queue, internal stay local. */
export async function reportDiscovery(pool: Pool, task: Task, input: ReportDiscoveryInput): Promise<DiscoveryEvent> {
  const rootTaskId = task.rootTaskId ?? task.id;
  const kind = input.targetKind;
  const target = normalizeTarget(input.target, kind);
  const reachability = classify(target, kind);
  const key = canonicalKey(target, kind);
  const scope = await checkDiscoveryScope(pool, rootTaskId, target, kind);
  let status: DiscoveryStatus = "pending";
  if (reachability === "internal") status = "local";
  else if (scope === "out_of_scope") status = "rejected";
  const reporter = task.id;
  const row = await queryOne<DiscoveryRow>(
    pool,
    `INSERT INTO discovery_events(root_task_id, reporter_task_id, target, canonical_key, target_kind,
        reachability, scope_verdict, status, reason, evidence, source, owner_task_id)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
     ON CONFLICT (root_task_id, canonical_key) DO UPDATE
       SET reporter_task_id = CASE
             WHEN discovery_events.status IN ('accepted','duplicate','local') THEN discovery_events.reporter_task_id
             ELSE EXCLUDED.reporter_task_id END,
           target = EXCLUDED.target,
           target_kind = EXCLUDED.target_kind,
           reachability = EXCLUDED.reachability,
           scope_verdict = CASE
             WHEN discovery_events.status IN ('accepted','duplicate','local') THEN discovery_events.scope_verdict
             ELSE EXCLUDED.scope_verdict END,
           status = CASE
             WHEN discovery_events.status IN ('accepted','duplicate','local') THEN discovery_events.status
             ELSE EXCLUDED.status END,
           reason = CASE
             WHEN discovery_events.status IN ('accepted','duplicate','local') THEN discovery_events.reason
             ELSE EXCLUDED.reason END,
           evidence = CASE WHEN EXCLUDED.evidence <> '' THEN EXCLUDED.evidence ELSE discovery_events.evidence END,
           source = EXCLUDED.source,
           updated_at = now()
     RETURNING id, root_task_id, reporter_task_id, target, canonical_key, target_kind, reachability,
               scope_verdict, status, owner_task_id, reason, evidence, source, created_at, updated_at`,
    [
      rootTaskId,
      reporter,
      target,
      key,
      kind,
      reachability,
      scope,
      status,
      reachability === "internal" ? "内网目标仅由发现它的子任务处理" : scope === "out_of_scope" ? "不在主任务授权范围内" : "",
      input.evidence ?? "",
      input.source ?? "agent",
      status === "local" ? task.id : null,
    ],
  );
  return mapEvent(row!);
}

/** Reports subdomain/root-domain/IP assets created by an agent tool. */
export async function reportAssetDiscoveries(
  pool: Pool,
  taskId: number,
  assets: AssetInput[],
): Promise<void> {
  const task = await getTask(pool, taskId);
  if (!task) return;
  const seen = new Set<string>();
  for (const asset of assets) {
    let target = "";
    let targetKind: DiscoveryKind = "subdomain";
    if (asset.type === "ip") {
      target = asset.ip ?? "";
      targetKind = "ip";
    } else if (asset.type === "root_domain" || asset.type === "subdomain") {
      target = asset.domain ?? "";
      targetKind = asset.type === "root_domain" ? "root_domain" : "subdomain";
    } else if (asset.type === "service" && asset.service_type !== "other") {
      const host = asset.ip || asset.domain || "";
      const rawURL = asset.url || (host && asset.port ? `http://${host}:${asset.port}` : "");
      if (rawURL.trim() !== "") {
        target = normalizeService(rawURL);
        targetKind = "service";
      }
    } else if (asset.type === "endpoint" && asset.url) {
      target = normalizeService(asset.url);
      targetKind = "service";
    }
    if (target.trim() === "") continue;
    const key = `${targetKind}:${target}`;
    if (seen.has(key)) continue;
    seen.add(key);
    await reportDiscovery(pool, task, { target, targetKind, source: "insert_assets" });
  }
}

export async function listDiscoveries(
  pool: Pool,
  rootTaskId: number,
  status?: DiscoveryStatus,
): Promise<DiscoveryEvent[]> {
  const rows = await query<DiscoveryRow>(
    pool,
    `SELECT id, root_task_id, reporter_task_id, target, canonical_key, target_kind, reachability,
            scope_verdict, status, owner_task_id, reason, evidence, source, created_at, updated_at
       FROM discovery_events
      WHERE root_task_id = $1 ${status ? "AND status = $2" : ""}
      ORDER BY id DESC LIMIT 500`,
    status ? [rootTaskId, status] : [rootTaskId],
  );
  return rows.map(mapEvent);
}

/**
 * Finds an existing task that already owns this target. Root tasks are compared
 * by goal/description; siblings are compared by the same text plus exact scope
 * rows. This is what prevents two children from creating duplicate siblings.
 */
async function findExistingOwner(pool: Pool, rootTask: Task, event: DiscoveryEvent): Promise<number | null> {
  const target = event.targetKind === "service" ? event.target : normalizeTarget(event.target);
  const mentions = (text: string): boolean => {
    if (event.targetKind === "service") return serviceMentioned(text, target);
    const escaped = target.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return new RegExp(`(^|[^a-z0-9.-])${escaped}([^a-z0-9.-]|$)`, "i").test(text);
  };
  if (event.reporterTaskId === rootTask.id && mentions(`${rootTask.goal}\n${rootTask.description}`))
    return rootTask.id;
  if (event.reporterTaskId && event.reporterTaskId !== rootTask.id) {
    const reporter = await getTask(pool, event.reporterTaskId);
    if (reporter && mentions(`${reporter.goal}\n${reporter.description}`)) return reporter.id;
  }
  const candidates = await query<{ id: string; goal: string; description: string; status: string }>(
    pool,
    `SELECT id, goal, description, status FROM tasks
      WHERE deleted_at IS NULL AND id <> $2 AND root_task_id = $1
      ORDER BY id`,
    [rootTask.id, event.reporterTaskId ?? 0],
  );
  const byText = candidates.find(
    (candidate) =>
      candidate.status !== "failed" &&
      candidate.status !== "timeout" &&
      mentions(`${candidate.goal}\n${candidate.description}`),
  );
  if (byText) return toNum(byText.id);
  if (event.targetKind === "service") return null;
  const byScope = await queryOne<{ task_id: string }>(
    pool,
    `SELECT ts.task_id
       FROM task_scope ts
       JOIN tasks t ON t.id = ts.task_id AND t.deleted_at IS NULL AND t.root_task_id = $1
      WHERE t.status NOT IN ('failed','timeout')
        AND (
          (ts.kind IN ('subdomain','root_domain') AND lower(COALESCE(ts.domain,'')) = $2)
         OR (ts.kind = 'ip' AND (ts.net::text = $2 OR ts.net::text = $2 || '/32'))
        )
      LIMIT 1`,
    [rootTask.id, target],
  );
  return byScope ? toNum(byScope.task_id) : null;
}

/** True when the root task was created for an IP (rather than a URL/domain). */
function isIpRootTask(task: Task): boolean {
  const text = `${task.goal}\n${task.description}`;
  return /\b(?:\d{1,3}\.){3}\d{1,3}\b/.test(text) && !/https?:\/\//i.test(text);
}

/**
 * A non-IP root normally keeps HTTP services in the root task. But when the
 * root task was given an explicit subdomain in task_scope, its HTTP service is
 * an explicitly authorized target and should be allowed to become a child.
 * Root-domain scopes are deliberately not widened here: that would turn every
 * newly discovered service under a broad domain task into a child.
 */
export async function isExplicitSubdomainService(pool: Pool, rootTask: Task, event: DiscoveryEvent): Promise<boolean> {
  if (event.targetKind !== "service") return false;
  let host: string;
  try {
    host = new URL(event.target).hostname.toLowerCase();
  } catch {
    return false;
  }
  const row = await queryOne<{ domain: string | null }>(
    pool,
    `SELECT domain FROM task_scope
      WHERE task_id = $1 AND kind = 'subdomain' AND lower(COALESCE(domain, '')) = $2
      LIMIT 1`,
    [rootTask.id, host],
  );
  return !!row;
}

async function createChildFromDiscovery(
  pool: Pool,
  rootTask: Task,
  event: DiscoveryEvent,
  startTask?: (id: number) => Promise<boolean>,
): Promise<number> {
  if (rootTask.taskDepth >= 3) {
    await query(
      pool,
      `UPDATE discovery_events SET status='rejected', reason=$2, updated_at=now() WHERE id=$1 AND status='pending'`,
      [event.id, "任务层级最多 3 层，不再派发"],
    );
    return 0;
  }
  if (event.targetKind === "service" && !isIpRootTask(rootTask) && !(await isExplicitSubdomainService(pool, rootTask, event))) {
    await query(
      pool,
      `UPDATE discovery_events SET status='rejected', reason=$2, updated_at=now() WHERE id=$1 AND status='pending'`,
      [event.id, "非 IP 主任务不按 HTTP 端口拆分子任务"],
    );
    return 0;
  }
  const existing = await findExistingOwner(pool, rootTask, event);
  if (existing !== null) {
    await query(
      pool,
      `UPDATE discovery_events SET status='duplicate', owner_task_id=$2, reason=$3, updated_at=now()
        WHERE id=$1 AND status IN ('pending','local')`,
      [event.id, existing, `目标已由任务 #${existing} 覆盖`],
    );
    return 0;
  }
  const target = event.target;
  const goal = `完成授权目标 ${target} 的测试并产出可复现发现`;
  const description = `自动派发子任务：${target}（来自任务 #${event.reporterTaskId ?? "?"}）`;
  const child = await createTaskWithExploration(pool, {
    name: target,
    description,
    goal,
    parentTaskId: rootTask.id,
    rootTaskId: rootTask.id,
    taskKind: "child",
    taskDepth: rootTask.taskDepth + 1,
    timeoutSeconds: rootTask.timeoutSeconds,
    workerCount: rootTask.workerCount,
    llmProfileId: rootTask.llmProfileId,
    coverageEnabled: rootTask.coverageEnabled,
    shareGlobalAssets: rootTask.shareGlobalAssets,
  });
  await inheritTaskContext(pool, child.id, rootTask.id);
  const serviceHost =
    event.targetKind === "service"
      ? (() => {
          try {
            return new URL(target).hostname;
          } catch {
            return "";
          }
        })()
      : "";
  if (event.targetKind === "ip" || (event.targetKind === "service" && isIP(serviceHost) !== 0)) {
    await addTaskScope(pool, child.id, {
      kind: "ip",
      net: event.targetKind === "service" ? serviceHost : target,
      source: "auto",
      reason: `发现事件 #${event.id}`,
    });
  } else {
    await addTaskScope(pool, child.id, {
      kind: "subdomain",
      domain: event.targetKind === "service" ? serviceHost : target,
      source: "auto",
      reason: `发现事件 #${event.id}`,
    });
  }
  await query(
    pool,
    `UPDATE discovery_events SET status = 'accepted', owner_task_id = $2, reason = $3, updated_at = now()
      WHERE id = $1 AND status = 'pending'`,
    [event.id, child.id, "已创建子任务"],
  );
  await startTask?.(child.id).catch(() => false);
  return child.id;
}

/**
 * Root-side dispatcher: processes pending public discoveries for this root task.
 * Unknown/out-of-scope events stay pending or are rejected; they are never
 * silently dispatched.
 */
export async function processPendingDiscoveries(
  pool: Pool,
  rootTask: Task,
  startTask?: (id: number) => Promise<boolean>,
): Promise<number> {
  const events = await listDiscoveries(pool, rootTask.id, "pending");
  let created = 0;
  for (const event of events) {
    const scope = await checkDiscoveryScope(pool, rootTask.id, event.target, event.targetKind);
    if (scope === "out_of_scope") {
      await query(
        pool,
        `UPDATE discovery_events SET status='rejected', scope_verdict='out_of_scope', reason=$2, updated_at=now()
          WHERE id=$1 AND status='pending'`,
        [event.id, "不在主任务授权范围内"],
      );
      continue;
    }
    if (scope === "unknown") continue;
    const owner = await createChildFromDiscovery(pool, rootTask, event, startTask);
    if (owner > 0) created += 1;
  }
  return created;
}

/** Child/pivot-side dispatcher: turns local internal discoveries into pivot tasks. */
export async function processLocalDiscoveries(
  pool: Pool,
  task: Task,
  startTask?: (id: number) => Promise<boolean>,
): Promise<number> {
  const rootTaskId = task.rootTaskId ?? task.id;
  const events = await query<DiscoveryRow>(
    pool,
    `SELECT id, root_task_id, reporter_task_id, target, canonical_key, target_kind, reachability,
            scope_verdict, status, owner_task_id, reason, evidence, source, created_at, updated_at
       FROM discovery_events
      WHERE root_task_id = $1 AND status = 'local' AND owner_task_id = $2
      ORDER BY id LIMIT 20`,
    [rootTaskId, task.id],
  );
  let created = 0;
  for (const row of events.map(mapEvent)) {
    if (row.ownerTaskId !== task.id) continue;
    if (task.taskDepth >= 3) {
      await query(
        pool,
        `UPDATE discovery_events SET reason=$2, updated_at=now() WHERE id=$1`,
        [row.id, "任务层级最多 3 层，内网枢轴不再下沉"],
      );
      continue;
    }
    const target = row.target;
    const scope = await checkDiscoveryScope(pool, rootTaskId, target, row.targetKind);
    if (scope !== "in_scope") {
      await query(
        pool,
        `UPDATE discovery_events SET reason=$2, updated_at=now() WHERE id=$1`,
        [row.id, scope === "out_of_scope" ? "内网目标不在授权范围，等待人工确认" : "内网目标授权未知，等待人工确认"],
      );
      continue;
    }
    const child = await createTaskWithExploration(pool, {
      name: `枢轴 ${target}`,
      description: `内网枢轴：${target}（发现于任务 #${task.id}）`,
      goal: `通过任务 #${task.id} 的访问路径完成 ${target} 的内网测试`,
      parentTaskId: task.id,
      rootTaskId,
      taskKind: "pivot",
      taskDepth: task.taskDepth + 1,
      timeoutSeconds: task.timeoutSeconds,
      workerCount: task.workerCount,
      llmProfileId: task.llmProfileId,
      coverageEnabled: task.coverageEnabled,
      shareGlobalAssets: task.shareGlobalAssets,
    });
    await inheritTaskContext(pool, child.id, task.id);
    await addTaskScope(pool, child.id, {
      kind: row.targetKind === "ip" ? "ip" : "subdomain",
      ...(row.targetKind === "ip" ? { net: target } : { domain: target }),
      source: "auto",
      reason: `内网发现事件 #${row.id}`,
    });
    await query(
      pool,
      `UPDATE discovery_events SET owner_task_id=$2, reason=$3, updated_at=now() WHERE id=$1 AND owner_task_id=$4`,
      [row.id, child.id, "已创建内网枢轴任务", task.id],
    );
    await startTask?.(child.id).catch(() => false);
    created += 1;
  }
  return created;
}

/** Manual accept/reject for the discovery queue UI. */
export async function decideDiscovery(
  pool: Pool,
  rootTask: Task,
  eventId: number,
  action: "accept" | "reject",
  reason = "",
  startTask?: (id: number) => Promise<boolean>,
): Promise<number> {
  const row = await queryOne<DiscoveryRow>(
    pool,
    `SELECT id, root_task_id, reporter_task_id, target, canonical_key, target_kind, reachability,
            scope_verdict, status, owner_task_id, reason, evidence, source, created_at, updated_at
       FROM discovery_events WHERE id=$1 AND root_task_id=$2`,
    [eventId, rootTask.id],
  );
  if (!row) throw new Error("discovery not found");
  const event = mapEvent(row);
  if (event.status !== "pending") throw new Error("discovery already decided");
  if (action === "reject") {
    await query(
      pool,
      `UPDATE discovery_events SET status='rejected', reason=$2, updated_at=now() WHERE id=$1`,
      [event.id, reason || "人工拒绝"],
    );
    return 0;
  }
  return createChildFromDiscovery(pool, rootTask, { ...event, scopeVerdict: "in_scope" }, startTask);
}

/** Number of pending events for a root task (UI badge). */
export async function countPendingDiscoveries(pool: Pool, rootTaskId: number): Promise<number> {
  const row = await queryOne<{ c: string }>(
    pool,
    `SELECT count(*) AS c FROM discovery_events WHERE root_task_id=$1 AND status='pending'`,
    [rootTaskId],
  );
  return toNum(row?.c);
}
