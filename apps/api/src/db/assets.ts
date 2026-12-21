import { isIP } from "node:net";
import type { Pool, PoolClient, QueryResultRow } from "pg";
import { cleanJson, cleanText, exec, query, queryOne, toNum, withTx } from "./query.js";
import { listTaskScope, type ScopeKind } from "./scope.js";

// Global asset graph (mirrors db/assets.go). Assets are shared across tasks; the
// assets.task_ids array is the compatibility association, deduplicated per task.
// Upserts resolve an existing row by each type's natural key (matching the unique
// partial indexes in schema.sql) and merge mutable fields.

export type AssetType = "root_domain" | "ip" | "subdomain" | "app" | "service" | "endpoint";

export interface Asset {
  id: number;
  type: AssetType;
  companyId: number | null;
  taskIds: number[];
  domain: string | null;
  rootDomain: string | null;
  ip: string | null;
  port: number | null;
  url: string | null;
  method: string | null;
  serviceType: string | null;
  serviceName: string | null;
  appName: string | null;
  bundleId: string | null;
  statusCode: number | null;
  pageTitle: string | null;
  contentLength: number | null;
  technologies: string[];
  extra: Record<string, unknown>;
  lastSeen: Date;
  createdAt: Date;
}

export interface AssetInput {
  type: AssetType;
  domain?: string | null;
  root_domain?: string | null;
  ip?: string | null;
  port?: number | null;
  url?: string | null;
  method?: string | null;
  service_type?: "http" | "other" | null;
  service_name?: string | null;
  app_name?: string | null;
  bundle_id?: string | null;
  category?: string | null;
  status_code?: number | null;
  page_title?: string | null;
  content_length?: number | null;
  favicon_mmh3?: string | null;
  technologies?: string[];
  open_ports?: unknown[];
  record_type?: string | null;
  record_value?: string[] | null;
  bound_domains?: string[];
  extra?: Record<string, unknown>;
}

interface AssetRow extends QueryResultRow {
  id: string;
  type: AssetType;
  company_id: string | null;
  task_ids: string[];
  domain: string | null;
  root_domain: string | null;
  ip: string | null;
  port: number | null;
  url: string | null;
  method: string | null;
  service_type: string | null;
  service_name: string | null;
  app_name: string | null;
  bundle_id: string | null;
  status_code: number | null;
  page_title: string | null;
  content_length: string | null;
  technologies: string[] | null;
  extra: Record<string, unknown> | null;
  last_seen: Date;
  created_at: Date;
}

const ASSET_COLS = `id, type, company_id, task_ids, domain, root_domain, ip, port, url, method,
  service_type, service_name, app_name, bundle_id, status_code, page_title, content_length,
  technologies, extra, last_seen, created_at`;

function mapAsset(r: AssetRow): Asset {
  return {
    id: toNum(r.id),
    type: r.type,
    companyId: r.company_id === null ? null : toNum(r.company_id),
    taskIds: (r.task_ids ?? []).map((t) => toNum(t)),
    domain: r.domain,
    rootDomain: r.root_domain,
    ip: r.ip,
    port: r.port,
    url: r.url,
    method: r.method,
    serviceType: r.service_type,
    serviceName: r.service_name,
    appName: r.app_name,
    bundleId: r.bundle_id,
    statusCode: r.status_code,
    pageTitle: r.page_title,
    contentLength: r.content_length === null ? null : toNum(r.content_length),
    technologies: r.technologies ?? [],
    extra: r.extra ?? {},
    lastSeen: r.last_seen,
    createdAt: r.created_at,
  };
}

/** Returns the WHERE clause + params identifying an asset's natural key. */
function naturalKeyWhere(a: AssetInput): { clause: string; params: unknown[] } | null {
  switch (a.type) {
    case "root_domain":
      if (!a.domain) return null;
      return { clause: `type='root_domain' AND domain=$1`, params: [a.domain] };
    case "ip":
      if (!a.ip) return null;
      return { clause: `type='ip' AND ip=$1`, params: [a.ip] };
    case "subdomain":
      if (!a.domain) return null;
      return { clause: `type='subdomain' AND domain=$1 AND COALESCE(record_type,'')=COALESCE($2,'')`, params: [a.domain, a.record_type ?? null] };
    case "app":
      if (a.bundle_id) return { clause: `type='app' AND bundle_id=$1`, params: [a.bundle_id] };
      if (a.app_name) return { clause: `type='app' AND app_name=$1 AND bundle_id IS NULL`, params: [a.app_name] };
      return null;
    case "service":
      if (a.service_type === "http") {
        if (!a.url) return null;
        return { clause: `type='service' AND service_type='http' AND url=$1`, params: [a.url] };
      }
      if (!a.service_name || a.port === undefined || a.port === null) return null;
      return {
        clause: `type='service' AND service_type='other' AND COALESCE(domain,'')=$1 AND COALESCE(ip,'')=$2 AND port=$3 AND service_name=$4`,
        params: [a.domain ?? "", a.ip ?? "", a.port, a.service_name],
      };
    case "endpoint":
      if (!a.url || !a.method) return null;
      return { clause: `type='endpoint' AND url=$1 AND method=$2`, params: [a.url, a.method] };
    default:
      return null;
  }
}

/** Inserts or updates one asset within a transaction and associates the task. */
export async function upsertAsset(tx: PoolClient, taskId: number | null, a: AssetInput): Promise<number> {
  const key = naturalKeyWhere(a);
  const existing = key
    ? await queryOne<{ id: string; task_ids: string[] }>(
        tx,
        `SELECT id, task_ids FROM assets WHERE ${key.clause} LIMIT 1`,
        key.params,
      )
    : null;

  const extra = JSON.stringify(cleanJson(a.extra ?? {}));

  if (existing) {
    const id = toNum(existing.id);
    // Append the task id if missing (idempotent task association).
    const taskIds = new Set((existing.task_ids ?? []).map((t) => toNum(t)));
    if (taskId !== null) taskIds.add(taskId);
    await tx.query(
      `UPDATE assets SET
         task_ids = $2::bigint[],
         last_seen = now(),
         status_code = COALESCE($3, status_code),
         page_title = COALESCE($4, page_title),
         content_length = COALESCE($5, content_length),
         technologies = CASE WHEN $6::text[] IS NULL OR cardinality($6::text[]) = 0 THEN technologies ELSE
           (SELECT array(SELECT DISTINCT unnest(technologies || $6::text[]))) END,
         extra = extra || $7::jsonb
       WHERE id = $1`,
      [
        id,
        [...taskIds],
        a.status_code ?? null,
        a.page_title ?? null,
        a.content_length ?? null,
        a.technologies ?? null,
        extra,
      ],
    );
    return id;
  }

  const taskIds = taskId !== null ? [taskId] : [];
  const row = await queryOne<{ id: string }>(
    tx,
    `INSERT INTO assets(type, task_ids, domain, root_domain, ip, port, url, method, service_type,
        service_name, app_name, bundle_id, category, status_code, page_title, content_length,
        favicon_mmh3, technologies, open_ports, record_type, record_value, bound_domains, extra)
     VALUES ($1,$2::bigint[],$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19::jsonb[],$20,$21::text[],$22::text[],$23::jsonb)
     RETURNING id`,
    [
      a.type,
      taskIds,
      a.domain ?? null,
      a.root_domain ?? null,
      a.ip ?? null,
      a.port ?? null,
      a.url ?? null,
      a.method ?? null,
      a.service_type ?? null,
      a.service_name ?? null,
      a.app_name ?? null,
      a.bundle_id ?? null,
      a.category ?? null,
      a.status_code ?? null,
      a.page_title ?? null,
      a.content_length ?? null,
      a.favicon_mmh3 ?? null,
      a.technologies ?? [],
      (a.open_ports ?? []).map((p) => JSON.stringify(cleanJson(p))),
      a.record_type ?? null,
      a.record_value ?? null,
      a.bound_domains ?? [],
      extra,
    ],
  );
  return toNum(row?.id);
}

/** Upserts many assets (all in one transaction) toward a task. Returns ids in order. */
export async function insertAssets(pool: Pool, taskId: number | null, assets: AssetInput[]): Promise<number[]> {
  return withTx(pool, async (tx) => {
    const ids: number[] = [];
    for (const a of assets) ids.push(await upsertAsset(tx, taskId, a));
    return ids;
  });
}

export async function getAsset(pool: Pool, id: number): Promise<Asset | null> {
  const row = await queryOne<AssetRow>(pool, `SELECT ${ASSET_COLS} FROM assets WHERE id = $1`, [id]);
  return row ? mapAsset(row) : null;
}

export interface ListAssetsFilter {
  taskId?: number;
  type?: AssetType;
  companyId?: number;
  limit?: number;
  offset?: number;
}

/** Lists assets, optionally scoped to a task (task_ids contains) or type. */
export async function listAssets(pool: Pool, filter: ListAssetsFilter = {}): Promise<Asset[]> {
  const where: string[] = [];
  const params: unknown[] = [];
  if (filter.taskId !== undefined) {
    params.push(filter.taskId);
    where.push(`task_ids @> ARRAY[$${params.length}]::bigint[]`);
  }
  if (filter.type) {
    params.push(filter.type);
    where.push(`type = $${params.length}`);
  }
  if (filter.companyId !== undefined) {
    params.push(filter.companyId);
    where.push(`company_id = $${params.length}`);
  }
  params.push(filter.limit ?? 500);
  const limitIdx = params.length;
  params.push(filter.offset ?? 0);
  const offsetIdx = params.length;
  const sql = `SELECT ${ASSET_COLS} FROM assets ${where.length ? "WHERE " + where.join(" AND ") : ""}
    ORDER BY last_seen DESC LIMIT $${limitIdx} OFFSET $${offsetIdx}`;
  const rows = await query<AssetRow>(pool, sql, params);
  return rows.map(mapAsset);
}

/** Lists assets associated with any of the given tasks (task_ids overlap). */
export async function listAssetsByTaskIds(pool: Pool, taskIds: number[], limit = 5000): Promise<Asset[]> {
  if (taskIds.length === 0) return [];
  const rows = await query<AssetRow>(
    pool,
    `SELECT ${ASSET_COLS} FROM assets
      WHERE task_ids && $1::bigint[]
      ORDER BY last_seen DESC LIMIT $2`,
    [taskIds, limit],
  );
  return rows.map(mapAsset);
}

/** Counts assets (optionally scoped to a task or type). */
export async function countAssets(pool: Pool, filter: ListAssetsFilter = {}): Promise<number> {
  const where: string[] = [];
  const params: unknown[] = [];
  if (filter.taskId !== undefined) {
    params.push(filter.taskId);
    where.push(`task_ids @> ARRAY[$${params.length}]::bigint[]`);
  }
  if (filter.type) {
    params.push(filter.type);
    where.push(`type = $${params.length}`);
  }
  if (filter.companyId !== undefined) {
    params.push(filter.companyId);
    where.push(`company_id = $${params.length}`);
  }
  const row = await queryOne<{ c: string }>(
    pool,
    `SELECT count(*) AS c FROM assets ${where.length ? "WHERE " + where.join(" AND ") : ""}`,
    params,
  );
  return toNum(row?.c);
}

/** Fetches many assets by id (order not preserved). */
export async function assetsByIds(pool: Pool, ids: number[]): Promise<Asset[]> {
  if (ids.length === 0) return [];
  const rows = await query<AssetRow>(pool, `SELECT ${ASSET_COLS} FROM assets WHERE id = ANY($1::bigint[])`, [ids]);
  return rows.map(mapAsset);
}

/** Per-type asset counts (optionally scoped to a task). */
export async function countsByType(pool: Pool, taskId?: number): Promise<Record<string, number>> {
  const where = taskId !== undefined ? `WHERE task_ids @> ARRAY[$1]::bigint[]` : "";
  const params = taskId !== undefined ? [taskId] : [];
  const rows = await query<{ type: string; c: string }>(pool, `SELECT type, count(*) AS c FROM assets ${where} GROUP BY type`, params);
  const out: Record<string, number> = {};
  for (const r of rows) out[r.type] = toNum(r.c);
  return out;
}

/** Deletes assets by id, returning the affected row count. */
export async function deleteAssetsByIds(pool: Pool, ids: number[]): Promise<number> {
  if (ids.length === 0) return 0;
  return exec(pool, `DELETE FROM assets WHERE id = ANY($1::bigint[])`, [ids]);
}

/**
 * Resolves exact HTTP host candidates for a task's traffic history (mirrors
 * AssetStore.HostsByTaskWithSources). Collects hosts from the task's assets
 * (domain / ip / url hostname) plus the declared test scope (root_domain,
 * subdomain, ip, cidr). A root domain with no materialized children contributes
 * a `*.domain` wildcard so recorded subdomain traffic still matches.
 */
export async function hostsByTaskScope(pool: Pool, taskId: number): Promise<string[]> {
  const rows = await query<{ domain: string; ip: string; url: string }>(
    pool,
    `SELECT COALESCE(domain,'') AS domain, COALESCE(ip,'') AS ip, COALESCE(url,'') AS url
       FROM assets WHERE task_ids @> ARRAY[$1]::bigint[]`,
    [taskId],
  );
  const hosts = new Set<string>();
  const add = (h: string): void => {
    const v = (h ?? "").trim().toLowerCase();
    if (v !== "") hosts.add(v);
  };
  for (const r of rows) {
    add(r.domain);
    add(r.ip);
    if (r.url) {
      try {
        add(new URL(r.url).hostname);
      } catch {
        // ignore unparseable urls
      }
    }
  }

  const scopes = await listTaskScope(pool, taskId);
  const rootDomains = new Map<string, boolean>();
  for (const s of scopes) {
    const domain = (s.domain ?? "").trim().toLowerCase();
    if (s.kind === "root_domain") {
      if (domain !== "") {
        add(domain);
        rootDomains.set(domain, false);
      }
    } else if (s.kind === "subdomain") {
      if (domain !== "") add(domain);
    } else if (s.kind === "ip" || s.kind === "cidr") {
      add((s.value ?? "").trim().toLowerCase());
      const net = (s.net ?? "").trim().toLowerCase();
      add(net);
      const slash = net.indexOf("/");
      if (slash > 0) add(net.slice(0, slash));
    }
  }
  for (const s of scopes) {
    if (s.kind !== "subdomain") continue;
    const domain = (s.domain ?? "").trim().toLowerCase();
    for (const root of rootDomains.keys()) {
      if (domain === root || domain.endsWith(`.${root}`)) rootDomains.set(root, true);
    }
  }
  for (const [root, hasChildren] of rootDomains) {
    if (!hasChildren) add(`*.${root}`);
  }
  return [...hosts].sort();
}

// --- task / asset association (mirrors db/task_assets.go) -------------------

const MAX_TASK_ASSET_MUTATION = 100;
const MAX_TASK_ASSET_SUMMARY_RUNES = 500;
const MAX_SCOPE_RAW_RUNES = 1024;
const MANUAL_TASK_SCOPE_SUMMARY = "用户在测试资产页手工新增";
// Same advisory key as the company-scope mutations so task asset scope writes
// serialize with any concurrent company attribution rebuild.
const COMPANY_SCOPE_MUTATION_LOCK = 7337741003;

export type TaskAssetErrorKind = "invalid" | "task_not_found" | "asset_not_found";

/** Typed error so the route layer can map to 400 / 404 without string matching. */
export class TaskAssetError extends Error {
  constructor(
    public kind: TaskAssetErrorKind,
    message: string,
  ) {
    super(message);
    this.name = "TaskAssetError";
  }
}

export interface TaskAssetMutation {
  requested: number;
  attached: number;
  existing: number;
}

export interface TaskAssetScopeMutation {
  requested: number;
  assets_linked: number;
  assets_existing: number;
  scopes_added: number;
  scopes_existing: number;
}

/** Structured (or legacy string) scope entry accepted by the attach endpoint. */
export interface TaskAssetScopeInput {
  kind?: string;
  value: string;
}

interface ParsedScopeEntry {
  kind: ScopeKind;
  domain?: string;
  net?: string;
  ip?: string;
  value?: string;
  raw: string;
}

// Two-level public suffixes worth special-casing in the registrable-domain
// reduction. Not exhaustive (no publicsuffix list dependency), but covers the
// common regional suffixes an operator is likely to paste.
const SECOND_LEVEL_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk",
  "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
  "com.hk", "com.tw", "com.au", "net.au", "org.au", "co.jp", "co.kr",
  "co.nz", "co.in", "com.br", "com.sg",
]);

function normalizeHost(v: string): string {
  let s = v.trim().toLowerCase();
  const schemeAt = s.indexOf("://");
  if (schemeAt >= 0) s = s.slice(schemeAt + 3);
  const slash = s.indexOf("/");
  if (slash >= 0) s = s.slice(0, slash);
  const colon = s.indexOf(":");
  if (colon >= 0) s = s.slice(0, colon); // drop an explicit port
  return s.replace(/\.+$/, "");
}

/** Reduces a hostname to its registrable root using a light suffix heuristic. */
function registrableDomain(host: string): string {
  const labels = host.split(".").filter((l) => l !== "");
  if (labels.length <= 2) return labels.join(".");
  const lastTwo = labels.slice(-2).join(".");
  if (SECOND_LEVEL_SUFFIXES.has(lastTwo) && labels.length >= 3) return labels.slice(-3).join(".");
  return labels.slice(-2).join(".");
}

function looksLikeDomain(v: string): boolean {
  const host = normalizeHost(v);
  return host.includes(".") && /^[a-z0-9.-]+$/.test(host) && !host.startsWith("-") && !host.endsWith("-");
}

function looksLikeIp(v: string): boolean {
  return isIP(v) !== 0;
}

function looksLikeCidr(v: string): boolean {
  const slash = v.lastIndexOf("/");
  if (slash <= 0) return false;
  const prefix = v.slice(slash + 1);
  if (!/^\d{1,3}$/.test(prefix)) return false;
  return isIP(v.slice(0, slash)) !== 0;
}

function keywordValue(v: string): string {
  return v.toLowerCase().replace(/\s+/g, " ").trim();
}

function parseScopeEntry(kindRaw: string | undefined, valueRaw: string, idx: number): ParsedScopeEntry {
  const raw = valueRaw.trim();
  if (raw === "") throw new TaskAssetError("invalid", `第 ${idx + 1} 条范围无效: 空行`);
  const kind = (kindRaw ?? "").trim().toLowerCase();
  if (kind === "") {
    // Automatic classification mirrors the single-textarea UI.
    if (looksLikeCidr(raw)) return { kind: "cidr", net: raw, raw };
    if (looksLikeIp(raw)) return { kind: "ip", ip: raw, net: raw, raw };
    if (looksLikeDomain(raw)) return { kind: "root_domain", domain: registrableDomain(normalizeHost(raw)), raw };
    return { kind: "keyword", value: keywordValue(raw), raw };
  }
  switch (kind) {
    case "domain":
      if (!looksLikeDomain(raw)) throw new TaskAssetError("invalid", `第 ${idx + 1} 条范围无效: "${raw}" 不是有效的 domain 范围`);
      return { kind: "root_domain", domain: registrableDomain(normalizeHost(raw)), raw };
    case "ip":
      if (!looksLikeIp(raw)) throw new TaskAssetError("invalid", `第 ${idx + 1} 条范围无效: "${raw}" 不是有效的 IP 范围`);
      return { kind: "ip", ip: raw, net: raw, raw };
    case "cidr":
      if (!looksLikeCidr(raw)) throw new TaskAssetError("invalid", `第 ${idx + 1} 条范围无效: "${raw}" 不是有效的 CIDR 范围`);
      return { kind: "cidr", net: raw, raw };
    case "icp":
      return { kind: "icp", value: raw.replace(/\s+/g, "").toLowerCase(), raw };
    case "keyword":
      return { kind: "keyword", value: keywordValue(raw), raw };
    default:
      throw new TaskAssetError("invalid", `第 ${idx + 1} 条范围无效: 不支持的范围类型 ${kind}`);
  }
}

/**
 * Associates existing global assets with one live task and records an
 * operator-authored source summary. Global asset rows are retained.
 */
export async function attachAssetsToTask(
  pool: Pool,
  taskId: number,
  assetIds: readonly unknown[],
  sourceSummary: string,
): Promise<TaskAssetMutation> {
  if (!Array.isArray(assetIds) || assetIds.length === 0) {
    throw new TaskAssetError("invalid", "invalid task asset association: asset_ids is required");
  }
  const seen = new Set<number>();
  const ids: number[] = [];
  for (const raw of assetIds) {
    const id = Number(raw);
    if (!Number.isInteger(id) || id <= 0) {
      throw new TaskAssetError("invalid", "invalid task asset association: asset id must be positive");
    }
    if (seen.has(id)) continue;
    seen.add(id);
    ids.push(id);
    if (ids.length > MAX_TASK_ASSET_MUTATION) {
      throw new TaskAssetError("invalid", `invalid task asset association: at most ${MAX_TASK_ASSET_MUTATION} assets per request`);
    }
  }
  const summary = (sourceSummary ?? "").trim();
  if ([...summary].length > MAX_TASK_ASSET_SUMMARY_RUNES) {
    throw new TaskAssetError("invalid", `invalid task asset association: source summary exceeds ${MAX_TASK_ASSET_SUMMARY_RUNES} characters`);
  }
  if (summary === "") throw new TaskAssetError("invalid", "invalid task asset association: source_summary is required");

  const mutation: TaskAssetMutation = { requested: ids.length, attached: 0, existing: 0 };
  return withTx(pool, async (tx) => {
    const exists = await queryOne<{ ok: boolean }>(
      tx,
      `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL) AS ok`,
      [taskId],
    );
    if (!exists?.ok) throw new TaskAssetError("task_not_found", "task not found");
    const counts = await queryOne<{ found: string; existing: string }>(
      tx,
      `SELECT count(*) AS found, count(*) FILTER (WHERE $1::bigint = ANY(task_ids)) AS existing
         FROM assets WHERE id = ANY($2::bigint[])`,
      [taskId, ids],
    );
    const found = toNum(counts?.found);
    const existing = toNum(counts?.existing);
    if (found !== ids.length) throw new TaskAssetError("asset_not_found", "asset not found");
    // Order matters: this UPDATE fires trg_assets_task_links (source='system');
    // the INSERT below must stay after it so the operator 'manual' provenance
    // wins instead of silently degrading every manual attach back to 'system'.
    await tx.query(
      `UPDATE assets
         SET task_ids = CASE WHEN $1::bigint = ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1::bigint) END
       WHERE id = ANY($2::bigint[])`,
      [taskId, ids],
    );
    await tx.query(
      `INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
       SELECT $1, id, 'manual', $3 FROM assets WHERE id = ANY($2::bigint[])
       ON CONFLICT (task_id, asset_id) DO UPDATE
       SET source='manual', source_summary=EXCLUDED.source_summary, source_node_id=NULL`,
      [taskId, ids, summary],
    );
    mutation.existing = existing;
    mutation.attached = ids.length - existing;
    return mutation;
  });
}

/** Removes only the task association; the global asset row survives. */
export async function detachAssetFromTask(pool: Pool, taskId: number, assetId: number): Promise<boolean> {
  if (taskId <= 0 || assetId <= 0) throw new TaskAssetError("invalid", "task and asset ids must be positive");
  const row = await queryOne<{ id: string }>(
    pool,
    `UPDATE assets SET task_ids = array_remove(task_ids,$1::bigint)
     WHERE id=$2 AND $1::bigint = ANY(task_ids) RETURNING id`,
    [taskId, assetId],
  );
  return row !== null && toNum(row.id) === assetId;
}

/** Rewrites the provenance summary for one existing task/asset association. */
async function setTaskAssetSourceTx(
  tx: PoolClient,
  taskId: number,
  assetId: number,
  source: string,
  summary: string,
): Promise<void> {
  await tx.query(
    `INSERT INTO task_asset_links(task_id, asset_id, source, source_summary, source_node_id)
     SELECT task.id, asset.id, $3, $4, NULL
     FROM tasks task JOIN assets asset ON asset.id=$2 AND task.id = ANY(asset.task_ids)
     WHERE task.id=$1 AND task.deleted_at IS NULL
     ON CONFLICT (task_id, asset_id) DO UPDATE
     SET source=EXCLUDED.source, source_summary=EXCLUDED.source_summary,
         source_node_id=COALESCE(EXCLUDED.source_node_id, task_asset_links.source_node_id)`,
    [taskId, assetId, source, summary],
  );
}

/** Inserts one task_scope row idempotently; returns whether it was new. */
async function insertTaskScopeTx(tx: PoolClient, taskId: number, r: ParsedScopeEntry): Promise<boolean> {
  const row = await queryOne<{ id: string }>(
    tx,
    `INSERT INTO task_scope(task_id, kind, domain, net, value, source, reason)
     VALUES ($1,$2,$3,$4::cidr,$5,'manual',$6)
     ON CONFLICT DO NOTHING RETURNING id`,
    [taskId, r.kind, r.domain ?? null, r.net ?? null, r.value ?? null, MANUAL_TASK_SCOPE_SUMMARY],
  );
  return row !== null;
}

/**
 * Registers free-form scope rules for a task. Domain / IP entries create or
 * reuse global assets (counted as linked/existing) and every entry becomes an
 * idempotent task_scope row. The whole request is atomic.
 */
export async function registerTaskAssetScopes(
  pool: Pool,
  taskId: number,
  inputs: TaskAssetScopeInput[],
): Promise<TaskAssetScopeMutation> {
  const mutation: TaskAssetScopeMutation = {
    requested: Array.isArray(inputs) ? inputs.length : 0,
    assets_linked: 0,
    assets_existing: 0,
    scopes_added: 0,
    scopes_existing: 0,
  };
  if (taskId <= 0) throw new TaskAssetError("invalid", "invalid task asset association: task id must be positive");
  if (!Array.isArray(inputs) || inputs.length === 0) {
    throw new TaskAssetError("invalid", "invalid task asset association: scope is required");
  }
  const parsed: ParsedScopeEntry[] = inputs.map((it, i) => {
    const value = typeof it?.value === "string" ? it.value : "";
    if ([...value].length > MAX_SCOPE_RAW_RUNES) {
      throw new TaskAssetError("invalid", `invalid task asset association: 企业范围第 ${i + 1} 条原始值过长: 最多 ${MAX_SCOPE_RAW_RUNES} 个字符`);
    }
    return parseScopeEntry(it?.kind, value, i);
  });

  return withTx(pool, async (tx) => {
    await tx.query(`SELECT pg_advisory_xact_lock($1)`, [COMPANY_SCOPE_MUTATION_LOCK]);
    const exists = await queryOne<{ ok: boolean }>(
      tx,
      `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL) AS ok`,
      [taskId],
    );
    if (!exists?.ok) throw new TaskAssetError("task_not_found", "task not found");
    for (const r of parsed) {
      let assetId = 0;
      if (r.kind === "root_domain" && r.domain) {
        const pre = await queryOne<{ id: string; linked: boolean }>(
          tx,
          `SELECT id, $2::bigint = ANY(task_ids) AS linked FROM assets WHERE type='root_domain' AND domain=$1`,
          [r.domain, taskId],
        );
        assetId = await upsertAsset(tx, taskId, { type: "root_domain", domain: r.domain });
        if (pre?.linked) mutation.assets_existing += 1;
        else mutation.assets_linked += 1;
      } else if (r.kind === "ip" && r.ip) {
        const pre = await queryOne<{ id: string; linked: boolean }>(
          tx,
          `SELECT id, $2::bigint = ANY(task_ids) AS linked FROM assets WHERE type='ip' AND ip=$1`,
          [r.ip, taskId],
        );
        assetId = await upsertAsset(tx, taskId, { type: "ip", ip: r.ip });
        if (pre?.linked) mutation.assets_existing += 1;
        else mutation.assets_linked += 1;
      }
      if (assetId > 0) await setTaskAssetSourceTx(tx, taskId, assetId, "manual", MANUAL_TASK_SCOPE_SUMMARY);
      const inserted = await insertTaskScopeTx(tx, taskId, r);
      if (inserted) mutation.scopes_added += 1;
      else mutation.scopes_existing += 1;
    }
    return mutation;
  });
}
