import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import {
  addCompanyScope,
  clearCompanyScope,
  companyNkey,
  createCompany,
  deleteCompanyWithAssets,
  findCompanyByNkey,
  getCompany,
  getCompanyScope,
  listCompanies,
  recomputeAttribution,
  type Company,
  type CompanyScopeItem,
  type ScopeInput,
} from "../db/companies.js";
import { writeErr, writeJSON } from "../http.js";

// Company attribution + scope REST surface (mirrors server/assets.go companies
// handlers). Companies group assets; company_scope holds the domain/IP/CIDR/
// keyword rules that derive attribution.

export interface CompanyRoutesDeps {
  pool: Db;
}

function idParam(req: FastifyRequest): number | null {
  const p = req.params as { id?: string };
  const n = Number.parseInt(p.id ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function companyDTO(c: Company): Record<string, unknown> {
  return {
    id: c.id,
    name: c.name,
    nkey: c.nkey,
    logo: c.logo,
    created_at: c.createdAt.toISOString(),
    updated_at: c.updatedAt.toISOString(),
  };
}

function scopeDTO(s: CompanyScopeItem): Record<string, unknown> {
  return {
    id: s.id,
    company_id: s.companyId,
    kind: s.kind,
    domain: s.domain,
    net: s.net,
    value: s.value,
    raw: s.raw,
    reason: s.reason,
  };
}

/** Normalizes a scope payload: accepts strings and {kind,value,reason} objects. */
function normalizeScope(raw: unknown): ScopeInput[] {
  if (!Array.isArray(raw)) return [];
  const out: ScopeInput[] = [];
  for (const item of raw) {
    if (typeof item === "string") {
      out.push({ value: item });
    } else if (item && typeof item === "object") {
      const o = item as Record<string, unknown>;
      out.push({
        kind: typeof o.kind === "string" ? o.kind : undefined,
        value: String(o.value ?? ""),
        reason: typeof o.reason === "string" ? o.reason : undefined,
      });
    }
  }
  return out;
}

export function companyRoutes(app: FastifyInstance, deps: CompanyRoutesDeps): void {
  const { pool } = deps;

  app.get("/api/companies", async (_req: FastifyRequest, reply: FastifyReply) => {
    const companies = await listCompanies(pool);
    return writeJSON(reply, 200, companies.map(companyDTO));
  });

  app.post("/api/companies", async (req: FastifyRequest, reply: FastifyReply) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const name = String(body.name ?? "").trim();
    if (name === "") return writeErr(reply, 400, "name required");
    if (await findCompanyByNkey(pool, companyNkey(name))) return writeErr(reply, 409, "企业名称已存在");
    const logo = typeof body.logo === "string" && body.logo !== "" ? body.logo : null;
    const company = await createCompany(pool, name, logo);
    const scope = normalizeScope(body.scope);
    let result = { added: 0, skipped: 0, invalid: 0, errors: [] as string[] };
    if (scope.length > 0) result = await addCompanyScope(pool, company.id, scope);
    const out: Record<string, unknown> = {
      id: company.id,
      created: true,
      scope_added: result.added,
      scope_skipped: result.skipped,
      scope_invalid: result.invalid,
    };
    if (result.errors.length > 0) out.scope_errors = result.errors;
    return writeJSON(reply, 201, out);
  });

  // Registered before the parametric :id routes (both static, but explicit).
  app.post("/api/companies/reattribute", async (_req: FastifyRequest, reply: FastifyReply) => {
    await recomputeAttribution(pool);
    return writeJSON(reply, 200, { ok: true });
  });

  app.get("/api/companies/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const c = await getCompany(pool, id);
    if (!c) return writeErr(reply, 404, "company not found");
    const scope = await getCompanyScope(pool, id);
    return writeJSON(reply, 200, { company: companyDTO(c), scope: scope.map(scopeDTO) });
  });

  app.delete("/api/companies/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const body = (req.body ?? {}) as Record<string, unknown>;
    const deleteAssets = !!body.delete_assets;
    const res = await deleteCompanyWithAssets(pool, id, deleteAssets);
    if (!res.deleted) return writeErr(reply, 404, "company not found");
    return writeJSON(reply, 200, { deleted: 1, assets_deleted: res.assetsDeleted });
  });

  app.post("/api/companies/:id/scope", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "invalid company id");
    const c = await getCompany(pool, id);
    if (!c) return writeErr(reply, 404, "company not found");
    const body = (req.body ?? {}) as Record<string, unknown>;
    const reason = typeof body.reason === "string" ? body.reason : "";
    const scope = normalizeScope(body.scope).map((s) => ({ ...s, reason: s.reason ?? reason }));
    if (body.reset) await clearCompanyScope(pool, id);
    const result = await addCompanyScope(pool, id, scope);
    const out: Record<string, unknown> = {
      added: result.added,
      skipped: result.skipped,
      invalid: result.invalid,
    };
    if (result.errors.length > 0) out.errors = result.errors;
    return writeJSON(reply, 200, out);
  });
}
