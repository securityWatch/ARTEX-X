import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import {
  deleteAssetsByIds,
  insertAssets,
  listAssets,
  countAssets,
  countsByType,
  type Asset,
  type AssetInput,
  type AssetType,
  type ListAssetsFilter,
} from "../db/assets.js";
import { assetDTOs } from "../dto/asset.js";
import { queryInt, queryStr, writeErr, writeJSON } from "../http.js";

// Global asset graph REST surface (mirrors server/assets.go): list with
// type/task/company scoping, per-type counts, batch insert (per-item error
// isolation), and delete-by-ids.

export interface AssetRoutesDeps {
  pool: Db;
}

const VALID_TYPES = new Set<AssetType>(["root_domain", "ip", "subdomain", "app", "service", "endpoint"]);

function posInt(raw: string): number | undefined {
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n > 0 ? n : undefined;
}

function strv(v: unknown): string | null {
  return typeof v === "string" && v !== "" ? v : null;
}
function strArr(v: unknown): string[] {
  return Array.isArray(v) ? v.map(String) : [];
}
function numOrNull(v: unknown): number | null {
  const n = typeof v === "number" ? v : Number(v);
  return Number.isFinite(n) ? n : null;
}

/** Maps one Go asset-upsert request object to a db AssetInput. */
function toAssetInput(type: AssetType, r: Record<string, unknown>): AssetInput {
  const input: AssetInput = { type };
  switch (type) {
    case "root_domain":
      input.domain = strv(r.domain);
      input.extra = { icp: strv(r.icp) ?? "" };
      break;
    case "subdomain":
      input.domain = strv(r.domain);
      input.record_type = strv(r.record_type);
      input.record_value = Array.isArray(r.record_value) ? r.record_value.map(String) : null;
      input.extra = { icp: strv(r.icp) ?? "" };
      break;
    case "ip":
      input.ip = strv(r.ip);
      input.bound_domains = strArr(r.bound_domains);
      input.open_ports = Array.isArray(r.open_ports) ? r.open_ports : [];
      break;
    case "app":
      input.app_name = strv(r.app_name);
      input.bundle_id = strv(r.bundle_id);
      input.category = strv(r.category);
      input.extra = { description: strv(r.description) ?? "", app_icp: strv(r.app_icp) ?? "" };
      break;
    case "service":
      if (strv(r.url)) {
        input.service_type = "http";
        input.url = strv(r.url);
        input.ip = strv(r.service_ip) ?? strv(r.ip);
        input.technologies = strArr(r.technologies);
        input.status_code = numOrNull(r.status_code);
        input.content_length = numOrNull(r.content_length);
        input.page_title = strv(r.page_title);
        input.favicon_mmh3 = strv(r.favicon_mmh3);
        input.extra = { auth: Array.isArray(r.auth) ? r.auth : [] };
      } else {
        input.service_type = "other";
        input.domain = strv(r.domain);
        input.ip = strv(r.ip);
        input.port = numOrNull(r.port);
        input.service_name = strv(r.service_name);
        input.extra = { auth: Array.isArray(r.auth) ? r.auth : [] };
      }
      break;
    case "endpoint":
      input.url = strv(r.url);
      input.method = strv(r.method);
      input.ip = strv(r.service_ip) ?? strv(r.ip);
      input.extra = { params: Array.isArray(r.params) ? r.params : [] };
      break;
  }
  return input;
}

export function assetRoutes(app: FastifyInstance, deps: AssetRoutesDeps): void {
  const { pool } = deps;

  app.get("/api/assets", async (req: FastifyRequest, reply: FastifyReply) => {
    let type = (queryStr(req, "type") || undefined) as AssetType | undefined;
    const taskId = posInt(queryStr(req, "task_id"));
    const companyId = posInt(queryStr(req, "company_id"));
    let limit = queryInt(req, "limit", 50);
    if (limit <= 0) limit = 50;
    else if (limit > 200) limit = 200;
    let offset = queryInt(req, "offset", 0);
    if (offset < 0) offset = 0;

    const scope: ListAssetsFilter = {};

    // company / task scope take precedence; with neither, default to root_domain.
    if (companyId !== undefined) {
      scope.companyId = companyId;
    } else if (taskId !== undefined) {
      scope.taskId = taskId;
    } else {
      if (!type) type = "root_domain";
      scope.type = type;
    }
    if (type !== undefined) scope.type = type;

    const total = await countAssets(pool, scope);
    let assets: Asset[] = [];
    if (offset < total) assets = await listAssets(pool, { ...scope, limit, offset });
    return writeJSON(reply, 200, { count: assets.length, total, assets: assetDTOs(assets) });
  });

  app.get("/api/assets/counts", async (req: FastifyRequest, reply: FastifyReply) => {
    const taskId = posInt(queryStr(req, "task_id"));
    const counts = await countsByType(pool, taskId);
    return writeJSON(reply, 200, counts);
  });

  app.post("/api/assets", async (req: FastifyRequest, reply: FastifyReply) => {
    const body = (req.body ?? {}) as { task_id?: number; assets?: unknown[] };
    const taskId = typeof body.task_id === "number" && body.task_id > 0 ? body.task_id : null;
    const items = Array.isArray(body.assets) ? body.assets : [];
    const results: { index: number; id: number; type: string }[] = [];
    const errors: { index: number; error: string }[] = [];
    for (let i = 0; i < items.length; i += 1) {
      const raw = (items[i] ?? {}) as Record<string, unknown>;
      const type = String(raw.type ?? "") as AssetType;
      if (!VALID_TYPES.has(type)) {
        errors.push({ index: i, error: "unknown type: " + type });
        continue;
      }
      try {
        const ids = await insertAssets(pool, taskId, [toAssetInput(type, raw)]);
        results.push({ index: i, id: ids[0] ?? 0, type });
      } catch (e) {
        errors.push({ index: i, error: e instanceof Error ? e.message : String(e) });
      }
    }
    return writeJSON(reply, 200, { results, errors });
  });

  app.delete("/api/assets", async (req: FastifyRequest, reply: FastifyReply) => {
    const body = (req.body ?? {}) as { ids?: unknown[] };
    if (!Array.isArray(body.ids) || body.ids.length === 0) return writeErr(reply, 400, "ids required");
    const ids = body.ids
      .map((v) => (typeof v === "number" ? v : Number.parseInt(String(v), 10)))
      .filter((n) => Number.isFinite(n) && n > 0);
    if (ids.length === 0) return writeErr(reply, 400, "ids required");
    const deleted = await deleteAssetsByIds(pool, ids);
    return writeJSON(reply, 200, { deleted });
  });
}
