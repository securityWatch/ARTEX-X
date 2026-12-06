import type { Pool, QueryResultRow } from "pg";
import { cleanText, exec, query, queryOne, toNum, withTx } from "./query.js";

// Company attribution + scope repository (mirrors db/companies*.go). A company
// groups assets under an org; company_scope holds the domains/IPs/CIDRs/keywords
// that derive asset→company attribution. Distinct from per-task task_scope.

export interface Company {
  id: number;
  name: string;
  nkey: string;
  logo: string | null;
  createdAt: Date;
  updatedAt: Date;
}

export interface CompanyScopeItem {
  id: number;
  companyId: number;
  kind: string;
  domain: string | null;
  net: string | null;
  value: string | null;
  raw: string;
  reason: string | null;
}

interface CompanyRow extends QueryResultRow {
  id: string;
  name: string;
  nkey: string;
  logo: string | null;
  created_at: Date;
  updated_at: Date;
}

interface ScopeRow extends QueryResultRow {
  id: string;
  company_id: string;
  kind: string;
  domain: string | null;
  net: string | null;
  value: string | null;
  raw: string;
  reason: string | null;
}

const COMPANY_COLS = `id, name, nkey, logo, created_at, updated_at`;
const SCOPE_COLS = `id, company_id, kind, domain, net::text AS net, value, raw, reason`;

function mapCompany(r: CompanyRow): Company {
  return {
    id: toNum(r.id),
    name: r.name,
    nkey: r.nkey,
    logo: r.logo,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

function mapScope(r: ScopeRow): CompanyScopeItem {
  return {
    id: toNum(r.id),
    companyId: toNum(r.company_id),
    kind: r.kind,
    domain: r.domain,
    net: r.net,
    value: r.value,
    raw: r.raw,
    reason: r.reason,
  };
}

/** Stable natural key for a company name (lowercased, trimmed). */
export function companyNkey(name: string): string {
  return name.trim().toLowerCase();
}

export async function listCompanies(pool: Pool): Promise<Company[]> {
  const rows = await query<CompanyRow>(pool, `SELECT ${COMPANY_COLS} FROM companies ORDER BY id`);
  return rows.map(mapCompany);
}

export async function getCompany(pool: Pool, id: number): Promise<Company | null> {
  const row = await queryOne<CompanyRow>(pool, `SELECT ${COMPANY_COLS} FROM companies WHERE id = $1`, [id]);
  return row ? mapCompany(row) : null;
}

/** Creates or reuses a company by natural key; updates the name/logo on conflict. */
export async function createCompany(pool: Pool, name: string, logo?: string | null): Promise<Company> {
  const row = await queryOne<CompanyRow>(
    pool,
    `INSERT INTO companies(name, nkey, logo) VALUES ($1,$2,$3)
     ON CONFLICT (nkey) DO UPDATE SET name = EXCLUDED.name, logo = COALESCE(EXCLUDED.logo, companies.logo)
     RETURNING ${COMPANY_COLS}`,
    [cleanText(name), companyNkey(name), logo ?? null],
  );
  return mapCompany(row!);
}

/** Looks up a company by natural key. */
export async function findCompanyByNkey(pool: Pool, nkey: string): Promise<Company | null> {
  const row = await queryOne<CompanyRow>(pool, `SELECT ${COMPANY_COLS} FROM companies WHERE nkey = $1`, [nkey]);
  return row ? mapCompany(row) : null;
}

/** Deletes a company; returns the affected row count (assets keep company_id NULL via FK). */
export async function deleteCompany(pool: Pool, id: number): Promise<number> {
  return exec(pool, `DELETE FROM companies WHERE id = $1`, [id]);
}

/**
 * Deletes a company, optionally deleting its assets first. When deleteAssets is
 * false the assets.company_id FK (ON DELETE SET NULL) detaches them. Returns the
 * deleted flag and how many assets were removed.
 */
export async function deleteCompanyWithAssets(
  pool: Pool,
  id: number,
  deleteAssets: boolean,
): Promise<{ deleted: boolean; assetsDeleted: number }> {
  return withTx(pool, async (tx) => {
    const exists = await queryOne<{ id: string }>(tx, `SELECT id FROM companies WHERE id = $1`, [id]);
    if (!exists) return { deleted: false, assetsDeleted: 0 };
    let assetsDeleted = 0;
    if (deleteAssets) assetsDeleted = await exec(tx, `DELETE FROM assets WHERE company_id = $1`, [id]);
    await exec(tx, `DELETE FROM companies WHERE id = $1`, [id]);
    return { deleted: true, assetsDeleted };
  });
}

export async function getCompanyScope(pool: Pool, companyId: number): Promise<CompanyScopeItem[]> {
  const rows = await query<ScopeRow>(pool, `SELECT ${SCOPE_COLS} FROM company_scope WHERE company_id = $1 ORDER BY id`, [
    companyId,
  ]);
  return rows.map(mapScope);
}

export interface ScopeInput {
  kind?: string;
  value: string;
  reason?: string;
}

export interface ScopeAddResult {
  added: number;
  skipped: number;
  invalid: number;
  errors: string[];
}

/** Classifies a raw scope value into the company_scope payload columns. */
function classify(value: string): { kind: string; domain: string | null; net: string | null; val: string | null } {
  const v = value.trim();
  if (v === "") return { kind: "keyword", domain: null, net: null, val: null };
  if (v.includes("/")) return { kind: "cidr", domain: null, net: v, val: null };
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(v)) return { kind: "ip", domain: null, net: v, val: null };
  if (/[a-zA-Z]/.test(v) && !/\s/.test(v)) return { kind: "domain", domain: v, net: null, val: null };
  return { kind: "keyword", domain: null, net: null, val: v };
}

/** Adds scope items (idempotent; ON CONFLICT DO NOTHING handles dupes). */
export async function addCompanyScope(pool: Pool, companyId: number, items: ScopeInput[]): Promise<ScopeAddResult> {
  return withTx(pool, async (tx) => {
    let added = 0;
    let skipped = 0;
    let invalid = 0;
    const errors: string[] = [];
    for (const it of items) {
      const raw = (it.value ?? "").trim();
      if (raw === "") {
        invalid += 1;
        continue;
      }
      const c = classify(raw);
      if (!c.domain && !c.net && !c.val) {
        invalid += 1;
        continue;
      }
      try {
        const row = await queryOne<{ id: string }>(
          tx,
          `INSERT INTO company_scope(company_id, kind, domain, net, value, raw, reason)
           VALUES ($1,$2,$3,$4,$5,$6,$7)
           ON CONFLICT DO NOTHING RETURNING id`,
          [companyId, c.kind, c.domain, c.net, c.val, raw, cleanText(it.reason ?? "")],
        );
        if (row) added += 1;
        else skipped += 1;
      } catch (e) {
        invalid += 1;
        errors.push(e instanceof Error ? e.message : String(e));
      }
    }
    return { added, skipped, invalid, errors };
  });
}

/** Clears all scope items for a company (used by reset updates). */
export async function clearCompanyScope(pool: Pool, companyId: number): Promise<void> {
  await exec(pool, `DELETE FROM company_scope WHERE company_id = $1`, [companyId]);
}

/**
 * Recomputes asset→company attribution from scope rules. The full domain/IP/CIDR
 * matcher lands with the enrich subsystem (M8); for now this is a no-op so the
 * reattribute endpoint keeps its contract shape.
 */
export async function recomputeAttribution(_pool: Pool): Promise<void> {
  void _pool;
}
