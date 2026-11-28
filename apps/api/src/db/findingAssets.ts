import type { Pool } from "pg";
import { query, toNum } from "./query.js";
import { findingFilterWhere, type FindingFilter } from "./findings.js";

// Finding asset tree — the「按资产」view of the global findings list (mirrors
// db/finding_assets.go). Hierarchy shares its parent/child priority rules with
// the coverage graph (company → root_domain/ip/app → subdomain → service →
// endpoint) but only includes assets that carry a finding plus the ancestors
// needed to place them. Nodes carry subtree-aggregated counts (a finding that
// touches several assets is counted once at their common ancestor).

/** Node key for the「未关联资产」bucket, also the list-filter sentinel for
 * findings whose asset_ids are empty or point at deleted assets. */
export const FINDING_UNASSIGNED_ASSET = "__none__";

/** Max nodes returned to the client. When exceeded, whole layers are dropped
 * bottom-up (endpoint first, then service); their counts are already rolled up
 * into parents, so dropping nodes loses detail, not numbers. */
const FINDING_ASSET_TREE_MAX_NODES = 3000;

/** One asset-tree node. Key mirrors the coverage graph: asset rows are
 * `a:<id>`, companies `c:<id>`, synthesized roots `r:<domain>`, the unassigned
 * bucket `__none__`. */
export interface FindingAssetNode {
  key: string;
  parent?: string;
  kind: string; // company|root_domain|subdomain|ip|service|app|endpoint|none
  label: string;
  asset_id?: number;
  company_id?: number;
  /** self = findings directly on this asset; total = all descendants, deduped
   * by finding (a finding on multiple assets counts once at their common
   * ancestor). */
  self: number;
  total: number;
  critical: number;
  high: number;
  medium: number;
  low: number;
  last_found_at: Date;
}

export interface FindingAssetTree {
  nodes: FindingAssetNode[];
  finding_total: number;
  truncated: boolean;
  dropped_kinds?: string[];
}

interface FindingAssetHit {
  severity: string;
  ts: Date;
  assetIDs: number[];
}

// --- coverage-graph helpers (mirrors task_scope.go) -------------------------

function assetKey(id: number): string {
  return "a:" + id;
}

function companyKey(id: number): string {
  return "c:" + id;
}

function defaultPort(scheme: string, p: string): number {
  if (p !== "") {
    const n = Number.parseInt(p, 10);
    if (Number.isFinite(n)) return n;
  }
  if (scheme === "https") return 443;
  if (scheme === "http") return 80;
  return 0;
}

/** Lowercases scheme/host and strips a trailing slash on bare roots. */
function normalizeURL(raw: string): string {
  try {
    const u = new URL(raw);
    u.protocol = u.protocol.toLowerCase();
    const s = u.toString();
    if (s.endsWith("/") && u.pathname === "/" && u.search === "") return s.slice(0, -1);
    return s;
  } catch {
    return raw;
  }
}

/** Extracts (host, port) from a URL; ("",0) on parse failure. */
function parseURL(raw: string): [string, number] {
  try {
    const u = new URL(raw);
    return [u.hostname.toLowerCase(), defaultPort(u.protocol.replace(/:$/, "").toLowerCase(), u.port)];
  } catch {
    return ["", 0];
  }
}

interface CoverageNode {
  key: string;
  kind: string;
  domain: string;
  rootDomain: string;
  ip: string;
  url: string;
  port: number;
  serviceType: string;
  appName: string;
}

/** (host, port) a service/endpoint hangs off: domain, else URL host, else IP. */
function hostPortOf(n: CoverageNode): [string, number] {
  let host = n.domain;
  let port = n.port;
  if (host === "" && n.url !== "") {
    const [h, p] = parseURL(normalizeURL(n.url));
    host = h;
    if (port === 0) port = p;
  }
  if (host === "") host = n.ip;
  return [host, port];
}

/** Human label for a coverage-graph node (URL > domain > ip > app_name >
 * root_domain, else the key). */
function coverageNodeLabel(n: CoverageNode): string {
  switch (n.kind) {
    case "endpoint":
    case "service":
      if (n.url !== "") return n.url;
      break;
    case "app":
      if (n.appName !== "") return n.appName;
      break;
  }
  for (const v of [n.url, n.domain, n.ip, n.appName, n.rootDomain]) {
    if (v !== "") return v;
  }
  return n.key;
}

/** Rough IP-literal check (decides whether to look in the ip or subdomain table). */
function isIPLiteral(host: string): boolean {
  if (host.includes(":")) return true; // IPv6
  if (host === "") return false;
  for (const part of host.split(".")) {
    if (part === "") return false;
    if (!/^\d+$/.test(part)) return false;
  }
  return (host.match(/\./g)?.length ?? 0) === 3;
}

// --- asset rows -------------------------------------------------------------

interface AssetRow {
  id: number;
  kind: string;
  companyID: number;
  domain: string;
  rootDomain: string;
  ip: string;
  url: string;
  port: number;
  serviceType: string;
  appName: string;
}

function assetRowCov(a: AssetRow): CoverageNode {
  return {
    key: "",
    kind: a.kind,
    domain: a.domain,
    rootDomain: a.rootDomain,
    ip: a.ip,
    url: a.url,
    port: a.port,
    serviceType: a.serviceType,
    appName: a.appName,
  };
}

function assetRowLabel(a: AssetRow): string {
  if (a.kind === "service" && a.url === "") {
    const [host, port] = hostPortOf(assetRowCov(a));
    if (host !== "" && port > 0) return host + ":" + port;
  }
  const n = assetRowCov(a);
  n.key = assetKey(a.id);
  return coverageNodeLabel(n);
}

const FINDING_ASSET_SELECT_COLS = `a.id, a.type, COALESCE(a.company_id,0) AS company_id,
       COALESCE(a.domain,'') AS domain, COALESCE(a.root_domain,'') AS root_domain, COALESCE(a.ip,'') AS ip,
       COALESCE(a.url,'') AS url, COALESCE(a.port,0) AS port, COALESCE(a.service_type,'') AS service_type,
       COALESCE(a.app_name,'') AS app_name`;

interface AssetDbRow {
  id: string;
  type: string;
  company_id: string;
  domain: string;
  root_domain: string;
  ip: string;
  url: string;
  port: string | number;
  service_type: string;
  app_name: string;
}

function mapAssetRow(r: AssetDbRow): AssetRow {
  return {
    id: toNum(r.id),
    kind: r.type,
    companyID: toNum(r.company_id),
    domain: r.domain,
    rootDomain: r.root_domain,
    ip: r.ip,
    url: r.url,
    port: toNum(r.port),
    serviceType: r.service_type,
    appName: r.app_name,
  };
}

// --- tree assembly ----------------------------------------------------------

interface MissingHosts {
  services: string[];
  domains: string[];
  ips: string[];
  roots: string[];
}

function missingHostsEmpty(m: MissingHosts): boolean {
  return m.services.length === 0 && m.domains.length === 0 && m.ips.length === 0 && m.roots.length === 0;
}

function missingParents(byID: Map<number, AssetRow>): MissingHosts {
  const haveService = new Set<string>();
  const haveDomain = new Set<string>();
  const haveIP = new Set<string>();
  const haveRoot = new Set<string>();
  for (const a of byID.values()) {
    switch (a.kind) {
      case "service": {
        const [host] = hostPortOf(assetRowCov(a));
        if (host !== "") haveService.add(host);
        break;
      }
      case "subdomain":
        haveDomain.add(a.domain);
        break;
      case "ip":
        haveIP.add(a.ip);
        break;
      case "root_domain":
        haveRoot.add(a.domain);
        break;
    }
  }
  const wantService = new Set<string>();
  const wantDomain = new Set<string>();
  const wantIP = new Set<string>();
  const wantRoot = new Set<string>();
  for (const a of byID.values()) {
    switch (a.kind) {
      case "service":
      case "endpoint": {
        const [host] = hostPortOf(assetRowCov(a));
        if (a.kind === "endpoint" && host !== "" && !haveService.has(host)) wantService.add(host);
        if (host !== "" && !haveDomain.has(host) && !haveIP.has(host) && !haveRoot.has(host)) {
          if (isIPLiteral(host)) wantIP.add(host);
          else wantDomain.add(host);
        }
        if (a.ip !== "" && !haveIP.has(a.ip)) wantIP.add(a.ip);
        break;
      }
      case "subdomain":
        if (a.rootDomain !== "" && !haveRoot.has(a.rootDomain)) wantRoot.add(a.rootDomain);
        break;
    }
  }
  return {
    services: [...wantService],
    domains: [...wantDomain],
    ips: [...wantIP],
    roots: [...wantRoot],
  };
}

async function loadAssetsByHost(pool: Pool, want: MissingHosts, byID: Map<number, AssetRow>): Promise<number> {
  let added = 0;
  const load = async (q: string, arg: string[]): Promise<void> => {
    if (arg.length === 0) return;
    const rows = await query<AssetDbRow>(pool, q, [arg]);
    for (const raw of rows) {
      const a = mapAssetRow(raw);
      if (byID.has(a.id)) continue;
      byID.set(a.id, a);
      added++;
    }
  };
  await load(
    `SELECT ${FINDING_ASSET_SELECT_COLS} FROM assets a WHERE a.type='service' AND (a.domain = ANY($1::text[]) OR a.ip = ANY($1::text[]))`,
    want.services,
  );
  await load(
    `SELECT ${FINDING_ASSET_SELECT_COLS} FROM assets a WHERE a.type='subdomain' AND a.domain = ANY($1::text[])`,
    want.domains,
  );
  await load(
    `SELECT ${FINDING_ASSET_SELECT_COLS} FROM assets a WHERE a.type='ip' AND a.ip = ANY($1::text[])`,
    want.ips,
  );
  await load(
    `SELECT ${FINDING_ASSET_SELECT_COLS} FROM assets a WHERE a.type='root_domain' AND a.domain = ANY($1::text[])`,
    want.roots,
  );
  return added;
}

/** Loads the hit asset rows and fills in ancestors layer by layer (service
 * host, subdomain root). The chain endpoint→service→subdomain/ip→root is fixed,
 * so 4 rounds converge. */
async function loadFindingAssetRows(pool: Pool, ids: Set<number>): Promise<Map<number, AssetRow>> {
  const byID = new Map<number, AssetRow>();
  if (ids.size === 0) return byID;
  const rows = await query<AssetDbRow>(
    pool,
    `SELECT ${FINDING_ASSET_SELECT_COLS} FROM assets a WHERE a.id = ANY($1::bigint[])`,
    [[...ids]],
  );
  for (const raw of rows) {
    const a = mapAssetRow(raw);
    byID.set(a.id, a);
  }
  for (let round = 0; round < 4; round++) {
    const want = missingParents(byID);
    if (missingHostsEmpty(want)) break;
    const added = await loadAssetsByHost(pool, want, byID);
    if (added === 0) break;
  }
  return byID;
}

function emptyNode(key: string, kind: string, label: string): FindingAssetNode {
  return { key, kind, label, self: 0, total: 0, critical: 0, high: 0, medium: 0, low: 0, last_found_at: new Date(0) };
}

function assembleFindingAssetNodes(byID: Map<number, AssetRow>): {
  nodes: Map<string, FindingAssetNode>;
  parentOf: Map<string, string>;
} {
  const nodes = new Map<string, FindingAssetNode>();
  const parentOf = new Map<string, string>();
  const rootByDomain = new Map<string, string>();
  const subByDomain = new Map<string, string>();
  const ipByAddr = new Map<string, string>();
  const svcByHost = new Map<string, string>();
  const svcByHostPort = new Map<string, string>();

  for (const a of byID.values()) {
    const key = assetKey(a.id);
    const node = emptyNode(key, a.kind, assetRowLabel(a));
    if (a.id > 0) node.asset_id = a.id;
    if (a.companyID > 0) node.company_id = a.companyID;
    nodes.set(key, node);
    switch (a.kind) {
      case "root_domain":
        if (a.domain !== "") rootByDomain.set(a.domain, key);
        break;
      case "subdomain":
        if (a.domain !== "") subByDomain.set(a.domain, key);
        break;
      case "ip":
        if (a.ip !== "") ipByAddr.set(a.ip, key);
        break;
      case "service": {
        const [host, port] = hostPortOf(assetRowCov(a));
        if (host !== "") {
          svcByHost.set(host, key);
          svcByHostPort.set(host + "|" + port, key);
        }
        break;
      }
    }
  }

  // Synthesize a placeholder root when a subdomain's root has no asset row.
  for (const a of byID.values()) {
    if (a.kind !== "subdomain" || a.rootDomain === "") continue;
    if (rootByDomain.has(a.rootDomain)) continue;
    const key = "r:" + a.rootDomain;
    nodes.set(key, emptyNode(key, "root_domain", a.rootDomain));
    rootByDomain.set(a.rootDomain, key);
  }

  const firstOf = (...keys: Array<string | undefined>): string => {
    for (const k of keys) {
      if (k !== undefined && k !== "" && nodes.has(k)) return k;
    }
    return "";
  };
  for (const a of byID.values()) {
    const key = assetKey(a.id);
    let parent = "";
    switch (a.kind) {
      case "subdomain":
        parent = firstOf(rootByDomain.get(a.rootDomain));
        break;
      case "service": {
        const [host] = hostPortOf(assetRowCov(a));
        parent = firstOf(
          subByDomain.get(a.domain),
          subByDomain.get(host),
          ipByAddr.get(a.ip),
          ipByAddr.get(host),
          rootByDomain.get(a.rootDomain),
          rootByDomain.get(host),
        );
        break;
      }
      case "endpoint": {
        const [host, port] = hostPortOf(assetRowCov(a));
        parent = firstOf(
          svcByHostPort.get(host + "|" + port),
          svcByHost.get(host),
          subByDomain.get(host),
          subByDomain.get(a.domain),
          ipByAddr.get(host),
          ipByAddr.get(a.ip),
          rootByDomain.get(a.rootDomain),
          rootByDomain.get(host),
        );
        break;
      }
    }
    if (parent !== "" && parent !== key) {
      parentOf.set(key, parent);
      const node = nodes.get(key);
      if (node) node.parent = parent;
    }
  }
  return { nodes, parentOf };
}

/** Adds company parents to top-level assets (root_domain/ip/app) that have a
 * company; unassigned assets stay top-level. */
async function attachCompanyNodes(
  pool: Pool,
  nodes: Map<string, FindingAssetNode>,
  parentOf: Map<string, string>,
): Promise<void> {
  const want = new Set<number>();
  for (const n of nodes.values()) {
    if (n.parent !== undefined && n.parent !== "") continue;
    if (!n.company_id) continue;
    if (n.kind === "root_domain" || n.kind === "ip" || n.kind === "app") want.add(n.company_id);
  }
  if (want.size === 0) return;
  const rows = await query<{ id: string; name: string }>(
    pool,
    `SELECT id, COALESCE(name,'') AS name FROM companies WHERE id = ANY($1::bigint[])`,
    [[...want]],
  );
  const names = new Map<number, string>();
  for (const r of rows) names.set(toNum(r.id), r.name);
  for (const [id, name] of names) {
    const key = companyKey(id);
    if (nodes.has(key)) continue;
    const node = emptyNode(key, "company", name === "" ? "企业 #" + id : name);
    node.company_id = id;
    nodes.set(key, node);
  }
  for (const n of nodes.values()) {
    if (n.parent !== undefined && n.parent !== "") continue;
    if (!n.company_id || n.kind === "company") continue;
    if (n.kind === "root_domain" || n.kind === "ip" || n.kind === "app") {
      const key = companyKey(n.company_id);
      if (!nodes.has(key)) continue;
      n.parent = key;
      parentOf.set(n.key, key);
    }
  }
}

function countFinding(n: FindingAssetNode | undefined, h: FindingAssetHit): void {
  if (!n) return;
  n.total++;
  switch (h.severity) {
    case "critical":
      n.critical++;
      break;
    case "high":
      n.high++;
      break;
    case "medium":
      n.medium++;
      break;
    case "low":
      n.low++;
      break;
  }
  if (h.ts.getTime() > n.last_found_at.getTime()) n.last_found_at = h.ts;
}

/** Sorts: more findings first, then by label; the unassigned bucket always last. */
function sortFindingAssetNodes(nodes: FindingAssetNode[]): void {
  nodes.sort((a, b) => {
    const an = a.kind === "none";
    const bn = b.kind === "none";
    if (an !== bn) return bn ? -1 : 1;
    if (a.total !== b.total) return b.total - a.total;
    return a.label < b.label ? -1 : a.label > b.label ? 1 : 0;
  });
}

/** Drops whole layers bottom-up (endpoint, then service) when over maxNodes. */
function truncateFindingAssetTree(tree: FindingAssetTree, maxNodes: number): void {
  if (maxNodes <= 0 || tree.nodes.length <= maxNodes) return;
  for (const kind of ["endpoint", "service"]) {
    tree.nodes = tree.nodes.filter((n) => n.kind !== kind);
    tree.truncated = true;
    (tree.dropped_kinds ??= []).push(kind);
    if (tree.nodes.length <= maxNodes) return;
  }
}

async function buildFindingAssetTreeWithLimit(
  pool: Pool,
  filter: FindingFilter,
  maxNodes: number,
): Promise<FindingAssetTree> {
  const { clause, params } = findingFilterWhere(filter);
  const rows = await query<{ severity: string; created_at: Date; asset_ids: string }>(
    pool,
    `SELECT COALESCE(f.severity,'') AS severity, f.created_at, COALESCE(f.asset_ids::text,'[]') AS asset_ids
     FROM findings f LEFT JOIN tasks t ON f.task_id = t.id` + clause,
    params,
  );
  const hits: FindingAssetHit[] = [];
  const assetIDs = new Set<number>();
  for (const r of rows) {
    let parsed: unknown[] = [];
    try {
      const v = JSON.parse(r.asset_ids);
      if (Array.isArray(v)) parsed = v;
    } catch {
      parsed = [];
    }
    const ids = parsed.map((x) => toNum(x));
    for (const id of ids) if (id > 0) assetIDs.add(id);
    hits.push({ severity: r.severity, ts: r.created_at, assetIDs: ids });
  }

  const tree: FindingAssetTree = { nodes: [], finding_total: hits.length, truncated: false };
  const byID = await loadFindingAssetRows(pool, assetIDs);
  const { nodes, parentOf } = assembleFindingAssetNodes(byID);
  await attachCompanyNodes(pool, nodes, parentOf);

  const unassigned = emptyNode(FINDING_UNASSIGNED_ASSET, "none", "未关联资产");
  const touched = new Set<string>();
  for (const h of hits) {
    touched.clear();
    const direct: FindingAssetNode[] = [];
    for (const id of h.assetIDs) {
      const node = nodes.get(assetKey(id));
      if (!node) continue;
      direct.push(node);
      let key: string = node.key;
      while (key !== "") {
        touched.add(key);
        key = parentOf.get(key) ?? "";
      }
    }
    if (direct.length === 0) {
      countFinding(unassigned, h);
      unassigned.self++;
      continue;
    }
    for (const node of direct) node.self++;
    for (const key of touched) countFinding(nodes.get(key), h);
  }

  for (const node of nodes.values()) {
    if (node.total > 0) tree.nodes.push(node);
  }
  if (unassigned.total > 0) tree.nodes.push(unassigned);
  sortFindingAssetNodes(tree.nodes);
  truncateFindingAssetTree(tree, maxNodes);
  return tree;
}

/** Builds the asset tree for the current filter (AssetScope does not participate). */
export async function buildFindingAssetTree(pool: Pool, filter: FindingFilter): Promise<FindingAssetTree> {
  return buildFindingAssetTreeWithLimit(pool, filter, FINDING_ASSET_TREE_MAX_NODES);
}
