import { isIP } from "node:net";
import type { Pool } from "pg";
import { listAssetsByTaskIds, type Asset } from "./assets.js";
import { listTasksByIds, taskDescendantIds, type Task, type TaskKind } from "./tasks.js";
import { query, toNum } from "./query.js";
import type { Traffic } from "../subsystems/traffic/store.js";

// Target attribution for the task hierarchy view. One target is a domain, an IP
// or a URL host; findings and recorded traffic are rolled up onto it so the UI
// can answer "which finding/traffic belongs to which domain/IP and task".

export type TargetKind = "root_domain" | "subdomain" | "ip" | "site" | "service" | "none";
export type TargetVisibility = "public" | "internal";

export interface TargetTaskRef {
  id: string;
  name: string;
  kind: TaskKind;
  status: string;
  parent_task_id: string | null;
}

export interface TaskTargetNode {
  key: string;
  parent?: string;
  kind: TargetKind;
  label: string;
  visibility: TargetVisibility;
  task_ids: string[];
  findings: {
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
  };
  traffic: number;
  services: number;
  endpoints: number;
  assets: number;
  last_seen: string;
}

export interface TaskTargetsResult {
  include_descendants: boolean;
  tasks: TargetTaskRef[];
  targets: TaskTargetNode[];
  /** Exact recorded host -> owning target, used by the traffic table. */
  host_targets: Record<string, { key: string; label: string; task_ids: string[] }>;
  totals: {
    findings: number;
    traffic: number;
    targets: number;
  };
}

interface MutableNode {
  key: string;
  parent?: string;
  kind: TargetKind;
  label: string;
  visibility: TargetVisibility;
  taskIds: Set<number>;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  traffic: number;
  services: number;
  endpoints: number;
  assets: number;
  lastSeen: Date;
}

function asDate(v: unknown): Date {
  return v instanceof Date ? v : new Date(String(v ?? 0));
}

function isPrivateIPv4(host: string): boolean {
  const parts = host.split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const a = parts[0] ?? 0;
  const b = parts[1] ?? 0;
  return a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || a === 127;
}

function isPrivateHost(host: string): boolean {
  if (isIP(host) === 4) return isPrivateIPv4(host);
  if (isIP(host) === 6) {
    const h = host.toLowerCase();
    return h === "::1" || h.startsWith("fc") || h.startsWith("fd") || h.startsWith("fe80:");
  }
  return false;
}

function guessRootDomain(host: string): string {
  const labels = host.toLowerCase().replace(/\.+$/, "").split(".").filter(Boolean);
  if (labels.length <= 2) return labels.join(".");
  const lastTwo = labels.slice(-2).join(".");
  const secondLevel = new Set([
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "com.hk", "com.tw", "com.au", "net.au", "org.au", "co.jp", "co.kr",
  ]);
  if (secondLevel.has(lastTwo) && labels.length >= 3) return labels.slice(-3).join(".");
  return lastTwo;
}

function hostFromURL(raw: string): string {
  try {
    return new URL(raw).hostname.toLowerCase();
  } catch {
    return "";
  }
}

function hostOfAsset(a: Asset): string {
  if (a.url) {
    const h = hostFromURL(a.url);
    if (h !== "") return h;
  }
  if (a.domain && a.domain.trim() !== "") return a.domain.trim().toLowerCase();
  if (a.ip && a.ip.trim() !== "") return a.ip.trim().toLowerCase();
  return "";
}

/** Canonical HTTP(S) service URL for a service/endpoint asset, or "". */
function serviceURLOf(a: Asset): string {
  let raw = a.url ?? "";
  if (raw === "" && (a.ip || a.domain) && a.port) {
    raw = `http://${a.ip || a.domain}:${a.port}`;
  }
  if (raw === "") return "";
  try {
    const u = new URL(raw);
    const scheme = u.protocol.replace(/:$/, "").toLowerCase();
    if (scheme !== "http" && scheme !== "https") return "";
    const host = u.hostname.toLowerCase();
    const port = u.port || (scheme === "https" ? "443" : "80");
    const isDefault = (scheme === "http" && port === "80") || (scheme === "https" && port === "443");
    const hostText = host.includes(":") ? `[${host}]` : host;
    return `${scheme}://${hostText}${isDefault ? "" : `:${port}`}`;
  } catch {
    return "";
  }
}

function nodeKeyForHost(host: string): string {
  return isIP(host) !== 0 ? `i:${host}` : `h:${host}`;
}

function emptyNode(key: string, kind: TargetKind, label: string): MutableNode {
  return {
    key,
    kind,
    label,
    visibility: isPrivateHost(label) ? "internal" : "public",
    taskIds: new Set<number>(),
    total: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    traffic: 0,
    services: 0,
    endpoints: 0,
    assets: 0,
    lastSeen: new Date(0),
  };
}

function addFinding(n: MutableNode, severity: string, ts: Date): void {
  n.total += 1;
  switch (severity) {
    case "critical":
      n.critical += 1;
      break;
    case "high":
      n.high += 1;
      break;
    case "medium":
      n.medium += 1;
      break;
    case "low":
      n.low += 1;
      break;
    default:
      break;
  }
  if (ts.getTime() > n.lastSeen.getTime()) n.lastSeen = ts;
}

function addTaskIds(n: MutableNode, ids: readonly number[]): void {
  for (const id of ids) if (id > 0) n.taskIds.add(id);
}

/**
 * Builds the target tree for a task (optionally including descendants), with
 * finding/traffic rollups and the owning task ids on every node.
 */
export async function buildTaskTargets(
  pool: Pool,
  task: Task,
  traffic: Traffic | null,
  includeDescendants: boolean,
): Promise<TaskTargetsResult> {
  const taskIds = includeDescendants ? await taskDescendantIds(pool, task.id) : [task.id];
  const [assets, tasks] = await Promise.all([
    listAssetsByTaskIds(pool, taskIds, 5000),
    listTasksByIds(pool, taskIds),
  ]);
  const taskById = new Map(tasks.map((t) => [t.id, t]));

  const nodes = new Map<string, MutableNode>();
  const assetNode = new Map<number, string>();

  function ensureNode(key: string, kind: TargetKind, label: string): MutableNode {
    let node = nodes.get(key);
    if (!node) {
      node = emptyNode(key, kind, label);
      nodes.set(key, node);
    }
    return node;
  }

  function ensureRoot(domain: string): string {
    const root = domain.trim().toLowerCase();
    if (root === "") return "";
    const key = `d:${root}`;
    ensureNode(key, "root_domain", root);
    return key;
  }

  function ensureHost(host: string, preferredKind?: TargetKind): MutableNode | null {
    const h = host.trim().toLowerCase();
    if (h === "") return null;
    const key = nodeKeyForHost(h);
    const existing = nodes.get(key);
    if (existing) return existing;
    const kind: TargetKind = isIP(h) !== 0 ? "ip" : (preferredKind ?? "site");
    const node = ensureNode(key, kind, h);
    if (kind !== "ip") {
      const rootKey = ensureRoot(guessRootDomain(h));
      if (rootKey !== "" && rootKey !== key) node.parent = rootKey;
    }
    return node;
  }

  // Pass 1: register the stable domain / IP nodes.
  for (const a of assets) {
    const seenAt = asDate(a.lastSeen);
    if (a.type === "root_domain" && a.domain) {
      const key = ensureRoot(a.domain);
      const n = nodes.get(key);
      if (!n) continue;
      n.assets += 1;
      addTaskIds(n, a.taskIds);
      if (seenAt > n.lastSeen) n.lastSeen = seenAt;
      assetNode.set(a.id, key);
    } else if (a.type === "subdomain" && a.domain) {
      const host = a.domain.trim().toLowerCase();
      const key = `h:${host}`;
      const n = ensureNode(key, "subdomain", host);
      n.parent = ensureRoot((a.rootDomain || guessRootDomain(host)).trim().toLowerCase());
      n.assets += 1;
      addTaskIds(n, a.taskIds);
      if (seenAt > n.lastSeen) n.lastSeen = seenAt;
      assetNode.set(a.id, key);
    } else if (a.type === "ip" && a.ip) {
      const ip = a.ip.trim().toLowerCase();
      const key = `i:${ip}`;
      const n = ensureNode(key, "ip", ip);
      n.assets += 1;
      addTaskIds(n, a.taskIds);
      if (seenAt > n.lastSeen) n.lastSeen = seenAt;
      assetNode.set(a.id, key);
    }
  }

  // Pass 2: attach services / endpoints to a host node, and create a service node
  // per HTTP(S) port so port-level child tasks have a target row in the tree.
  for (const a of assets) {
    if (a.type !== "service" && a.type !== "endpoint" && a.type !== "app") continue;
    const host = hostOfAsset(a);
    if (host === "") continue;
    const hostNode = ensureHost(host);
    if (!hostNode) continue;
    const serviceURL = serviceURLOf(a);
    let n = hostNode;
    if (serviceURL !== "") {
      const key = `svc:${serviceURL}`;
      const serviceNode = ensureNode(key, "service", serviceURL);
      serviceNode.parent = hostNode.key;
      serviceNode.visibility = hostNode.visibility;
      serviceNode.assets += 1;
      if (a.type === "service") serviceNode.services += 1;
      if (a.type === "endpoint") serviceNode.endpoints += 1;
      addTaskIds(serviceNode, a.taskIds);
      const serviceSeenAt = asDate(a.lastSeen);
      if (serviceSeenAt > serviceNode.lastSeen) serviceNode.lastSeen = serviceSeenAt;
      n = serviceNode;
    } else {
      if (a.type === "service") hostNode.services += 1;
      else if (a.type === "endpoint") hostNode.endpoints += 1;
      hostNode.assets += 1;
    }
    addTaskIds(hostNode, a.taskIds);
    const seenAt = asDate(a.lastSeen);
    if (seenAt > hostNode.lastSeen) hostNode.lastSeen = seenAt;
    assetNode.set(a.id, n.key);
  }

  const parentOf = (n: MutableNode): MutableNode | undefined => (n.parent ? nodes.get(n.parent) : undefined);

  function rollup(n: MutableNode, apply: (node: MutableNode) => void): void {
    const seen = new Set<string>();
    let cur: MutableNode | undefined = n;
    while (cur && !seen.has(cur.key)) {
      seen.add(cur.key);
      apply(cur);
      cur = parentOf(cur);
    }
  }

  // Pass 3: findings. Each finding is counted once, on the most specific asset
  // node it touches, then rolled up through domain/IP ancestors.
  const findingRows = await query<{
    id: string;
    task_id: string | null;
    severity: string;
    asset_ids: string;
    created_at: Date;
  }>(
    pool,
    `SELECT id, task_id, COALESCE(severity,'') AS severity,
            COALESCE(asset_ids::text,'[]') AS asset_ids, created_at
       FROM findings
      WHERE task_id = ANY($1::bigint[])
      ORDER BY created_at DESC
      LIMIT 10000`,
    [taskIds],
  );
  let findingTotal = 0;
  const kindRank: Record<TargetKind, number> = {
    service: 0,
    site: 1,
    subdomain: 2,
    ip: 3,
    root_domain: 4,
    none: 5,
  };

  for (const row of findingRows) {
    let ids: unknown[] = [];
    try {
      const v = JSON.parse(row.asset_ids);
      if (Array.isArray(v)) ids = v;
    } catch {
      ids = [];
    }
    const keys = new Set<string>();
    for (const raw of ids) {
      const key = assetNode.get(toNum(raw));
      if (key) keys.add(key);
    }
    if (keys.size === 0) continue;
    findingTotal += 1;
    const ts = asDate(row.created_at);
    const primary = [...keys]
      .map((k) => nodes.get(k))
      .filter((n): n is MutableNode => !!n)
      .sort((a, b) => kindRank[a.kind] - kindRank[b.kind])[0];
    if (!primary) continue;
    rollup(primary, (n) => {
      addFinding(n, row.severity, ts);
      if (row.task_id) addTaskIds(n, [toNum(row.task_id)]);
    });
  }

  // Pass 4: recorded traffic. The traffic store indexes exact hosts, so map each
  // host onto its target and roll the count up.
  const hostSet = new Set<string>();
  for (const a of assets) {
    const host = hostOfAsset(a);
    if (host !== "") hostSet.add(host);
  }
  const hostTargets: Record<string, { key: string; label: string; task_ids: string[] }> = {};
  let trafficTotal = 0;
  if (traffic && hostSet.size > 0) {
    const hosts = [...hostSet];
    for (const row of traffic.hostsForScope(hosts)) {
      const host = (row.host ?? "").trim().toLowerCase();
      if (host === "") continue;
      const hostNoPort = host.replace(/:\d+$/, "");
      let node =
        nodes.get(`svc:http://${host}`) ??
        nodes.get(`svc:https://${host}`) ??
        nodes.get(`svc:http://${hostNoPort}`) ??
        nodes.get(`svc:https://${hostNoPort}`) ??
        nodes.get(nodeKeyForHost(hostNoPort)) ??
        nodes.get(`h:${host}`) ??
        nodes.get(`i:${host}`);
      if (!node) {
        node = ensureHost(hostNoPort) ?? undefined;
      }
      if (!node) continue;
      trafficTotal += row.count;
      rollup(node, (n) => {
        n.traffic += row.count;
      });
      const ref = {
        key: node.key,
        label: node.label,
        task_ids: [...node.taskIds].map(String),
      };
      hostTargets[host] = ref;
      hostTargets[hostNoPort] = ref;
    }
  }

  // Drop synthesized roots that carry no data (only created as a parent shell).
  for (const [key, n] of [...nodes.entries()]) {
    if (key.startsWith("d:") && n.assets === 0 && n.total === 0 && n.traffic === 0 && n.services === 0 && n.endpoints === 0) {
      const hasChild = [...nodes.values()].some((c) => c.parent === key);
      if (!hasChild) nodes.delete(key);
    }
  }

  // Ownership rolls up too: a root-domain node should expose the child tasks
  // that actually own its subdomains/sites, even when no finding is attached.
  for (const node of nodes.values()) {
    let parent = parentOf(node);
    const seen = new Set<string>();
    while (parent && !seen.has(parent.key)) {
      seen.add(parent.key);
      for (const id of node.taskIds) parent.taskIds.add(id);
      parent = parentOf(parent);
    }
  }
  const allowedTaskIds = new Set(taskIds);
  for (const node of nodes.values()) {
    for (const id of node.taskIds) if (!allowedTaskIds.has(id)) node.taskIds.delete(id);
  }

  const taskRef = (t: Task): TargetTaskRef => ({
    id: String(t.id),
    name: t.name,
    kind: t.taskKind,
    status: t.status,
    parent_task_id: t.parentTaskId === null ? null : String(t.parentTaskId),
  });

  // The root task may see that an internal pivot exists, but not its address,
  // owning task ids or host-level traffic attribution.
  const redactInternal = task.parentTaskId === null;
  const redactedKeys = new Map<string, string>();
  let internalSeq = 0;
  for (const node of nodes.values()) {
    if (redactInternal && node.visibility === "internal") {
      redactedKeys.set(node.key, `internal:${++internalSeq}`);
    }
  }
  const targets: TaskTargetNode[] = [...nodes.values()].map((n) => {
    const redacted = redactedKeys.get(n.key);
    const internal = redactInternal && n.visibility === "internal";
    return {
      key: redacted ?? n.key,
      parent: n.parent ? (redactedKeys.get(n.parent) ?? n.parent) : undefined,
      kind: n.kind,
      label: internal ? "内网目标（仅子任务可见）" : n.label,
      visibility: n.visibility,
      task_ids: internal ? [] : [...n.taskIds].map(String),
      findings: { total: n.total, critical: n.critical, high: n.high, medium: n.medium, low: n.low },
      traffic: n.traffic,
      services: n.services,
      endpoints: n.endpoints,
      assets: n.assets,
      last_seen: (n.lastSeen.getTime() > 0 ? n.lastSeen : new Date()).toISOString(),
    };
  });
  targets.sort((a, b) => {
    if (a.parent !== b.parent) return (a.parent ?? "") < (b.parent ?? "") ? -1 : 1;
    if (a.findings.total !== b.findings.total) return b.findings.total - a.findings.total;
    if (a.traffic !== b.traffic) return b.traffic - a.traffic;
    return a.label < b.label ? -1 : a.label > b.label ? 1 : 0;
  });

  return {
    include_descendants: includeDescendants,
    tasks: tasks
      .filter((t) => taskById.has(t.id) && (task.parentTaskId !== null || t.taskKind !== "pivot"))
      .sort((a, b) => a.id - b.id)
      .map(taskRef),
    targets,
    host_targets: Object.fromEntries(
      Object.entries(hostTargets)
        .filter(([, ref]) => !redactedKeys.has(ref.key))
        .map(([host, ref]) => [host, { ...ref, task_ids: ref.task_ids }]),
    ),
    totals: {
      findings: findingTotal,
      traffic: trafficTotal,
      targets: targets.length,
    },
  };
}
