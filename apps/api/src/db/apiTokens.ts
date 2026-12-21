import { createHash, randomBytes } from "node:crypto";
import { exec, query, toNum, type Queryable } from "./query.js";

// Long-lived, revocable API tokens for external MCP clients + their call audit
// log (mirrors db/api_tokens.go). The plaintext is shown exactly once at creation
// and never stored — only its SHA-256 hex hash is persisted. Runtime auth
// (APITokenByHash / Touch / task quota) is a serving concern deferred with the
// /mcp endpoint; this layer covers the admin surface (create/list/revoke/delete)
// and audit reads.

export const SETTING_MCP_SERVER_ENABLED = "mcp_server_enabled";
export const SETTING_MCP_SERVER_ACCESS = "mcp_server_access";

export const API_SCOPE_READ = "read";
export const API_SCOPE_TASK_CREATE = "task:create";
export const API_SCOPE_TASK_CONTROL = "task:control";

/** Makes a leaked token recognisable to secret scanners. */
export const API_TOKEN_PREFIX = "artex-x_mcp_";
const MAX_NAME_RUNES = 80;
const MAX_COMPANIES = 50;
const MAX_LIMIT = 10000;
const MCP_AUDIT_KEEP = 20000;

export interface APIToken {
  id: number;
  name: string;
  token_prefix: string;
  scopes: string[];
  company_ids: number[];
  max_active_tasks: number;
  max_tasks_per_hour: number;
  expires_at: string | null;
  last_used_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface APITokenInput {
  name: string;
  scopes: string[];
  companyIds: number[];
  maxActiveTasks: number;
  maxTasksPerHour: number;
  expiresAt: Date | null;
}

export interface MCPAuditEntry {
  id: number;
  token_id: number;
  token_name: string;
  tool: string;
  args: string;
  ok: boolean;
  result: string;
  remote_addr: string;
  duration_ms: number;
  created_at: string;
}

const TOKEN_COLS = `id, name, token_prefix, scopes, company_ids, max_active_tasks,
       max_tasks_per_hour, expires_at, last_used_at, revoked_at, created_at`;

function asStrArr(v: unknown): string[] {
  return Array.isArray(v) ? v.map((x) => String(x)) : [];
}

function asNumArr(v: unknown): number[] {
  return Array.isArray(v) ? v.map((x) => toNum(x)) : [];
}

function toIso(v: unknown): string | null {
  if (v === null || v === undefined) return null;
  if (v instanceof Date) return v.toISOString();
  const d = new Date(String(v));
  return Number.isNaN(d.getTime()) ? null : d.toISOString();
}

function mapToken(r: Record<string, unknown>): APIToken {
  return {
    id: toNum(r.id),
    name: String(r.name ?? ""),
    token_prefix: String(r.token_prefix ?? ""),
    scopes: asStrArr(r.scopes),
    company_ids: asNumArr(r.company_ids),
    max_active_tasks: toNum(r.max_active_tasks),
    max_tasks_per_hour: toNum(r.max_tasks_per_hour),
    expires_at: toIso(r.expires_at),
    last_used_at: toIso(r.last_used_at),
    revoked_at: toIso(r.revoked_at),
    created_at: toIso(r.created_at) ?? "",
  };
}

/** Validates and canonicalises a token definition; throws with a Chinese message. */
export function normalizeAPITokenInput(inp: APITokenInput): APITokenInput {
  const name = inp.name.replace(/\s+/g, " ").trim();
  if (name === "") throw new Error("名称不能为空");
  if ([...name].length > MAX_NAME_RUNES) throw new Error(`名称最多 ${MAX_NAME_RUNES} 个字符`);

  const seenScope = new Set<string>();
  const scopes: string[] = [];
  for (const raw of inp.scopes) {
    const s = raw.trim();
    if (s !== API_SCOPE_READ && s !== API_SCOPE_TASK_CREATE && s !== API_SCOPE_TASK_CONTROL) {
      throw new Error(`未知的权限范围 "${s}"`);
    }
    if (!seenScope.has(s)) {
      seenScope.add(s);
      scopes.push(s);
    }
  }
  if (scopes.length === 0) throw new Error("至少选择一个权限范围");
  scopes.sort();

  const seenCompany = new Set<number>();
  const companies: number[] = [];
  for (const id of inp.companyIds) {
    if (id <= 0) throw new Error("企业 id 无效");
    if (!seenCompany.has(id)) {
      seenCompany.add(id);
      companies.push(id);
    }
  }
  if (companies.length > MAX_COMPANIES) throw new Error(`最多限定 ${MAX_COMPANIES} 个企业`);
  companies.sort((a, b) => a - b);

  const mat = inp.maxActiveTasks;
  const mth = inp.maxTasksPerHour;
  if (mat < 0 || mat > MAX_LIMIT || mth < 0 || mth > MAX_LIMIT) {
    throw new Error(`限额必须在 0 到 ${MAX_LIMIT} 之间`);
  }
  if (inp.expiresAt !== null && inp.expiresAt.getTime() <= Date.now()) {
    throw new Error("过期时间必须晚于当前时间");
  }

  return { name, scopes, companyIds: companies, maxActiveTasks: mat, maxTasksPerHour: mth, expiresAt: inp.expiresAt };
}

/** Storage hash of a plaintext token (SHA-256 hex). */
export function hashAPIToken(plaintext: string): string {
  return createHash("sha256").update(plaintext, "utf8").digest("hex");
}

/** Generates a fresh random token plaintext. */
export function newAPITokenPlaintext(): string {
  return API_TOKEN_PREFIX + randomBytes(32).toString("hex");
}

/** Stores a new token and returns it with its one-time plaintext. */
export async function createAPIToken(pool: Queryable, inp: APITokenInput): Promise<{ token: APIToken; plaintext: string }> {
  const inNorm = normalizeAPITokenInput(inp);
  const plaintext = newAPITokenPlaintext();
  const prefix = plaintext.slice(0, API_TOKEN_PREFIX.length + 6);
  const rows = await query<Record<string, unknown>>(
    pool,
    `INSERT INTO api_tokens(name, token_hash, token_prefix, scopes, company_ids, max_active_tasks, max_tasks_per_hour, expires_at)
     VALUES ($1,$2,$3,$4::jsonb,$5::jsonb,$6,$7,$8)
     RETURNING ${TOKEN_COLS}`,
    [
      inNorm.name,
      hashAPIToken(plaintext),
      prefix,
      JSON.stringify(inNorm.scopes),
      JSON.stringify(inNorm.companyIds),
      inNorm.maxActiveTasks,
      inNorm.maxTasksPerHour,
      inNorm.expiresAt,
    ],
  );
  return { token: mapToken(rows[0] ?? {}), plaintext };
}

/** Every token, newest first. */
export async function listAPITokens(pool: Queryable): Promise<APIToken[]> {
  const rows = await query<Record<string, unknown>>(pool, `SELECT ${TOKEN_COLS} FROM api_tokens ORDER BY id DESC`);
  return rows.map(mapToken);
}

/** Resolves a plaintext MCP API token. Rejects revoked/expired tokens and
 *  refreshes last_used_at. Returns null for any unknown token. */
export async function authenticateAPIToken(pool: Queryable, plaintext: string): Promise<APIToken | null> {
  if (!plaintext.startsWith(API_TOKEN_PREFIX)) return null;
  const rows = await query<Record<string, unknown>>(
    pool,
    `SELECT ${TOKEN_COLS} FROM api_tokens WHERE token_hash=$1`,
    [hashAPIToken(plaintext)],
  );
  const token = rows[0] ? mapToken(rows[0]) : null;
  if (!token || token.revoked_at) return null;
  if (token.expires_at && new Date(token.expires_at).getTime() <= Date.now()) return null;
  await exec(pool, `UPDATE api_tokens SET last_used_at=now() WHERE id=$1`, [token.id]);
  token.last_used_at = new Date().toISOString();
  return token;
}

/** Revokes a token immediately (idempotent). Returns false when absent. */
export async function revokeAPIToken(pool: Queryable, id: number): Promise<boolean> {
  const n = await exec(pool, `UPDATE api_tokens SET revoked_at = COALESCE(revoked_at, now()) WHERE id=$1`, [id]);
  return n > 0;
}

/** Deletes a token (audit rows are kept). Returns false when absent. */
export async function deleteAPIToken(pool: Queryable, id: number): Promise<boolean> {
  const n = await exec(pool, `DELETE FROM api_tokens WHERE id=$1`, [id]);
  return n > 0;
}

/** Appends an audit row and trims rows beyond the retention bound. */
export async function insertMCPAudit(
  pool: Queryable,
  e: Omit<MCPAuditEntry, "id" | "created_at">,
): Promise<void> {
  const rows = await query<{ id: string }>(
    pool,
    `INSERT INTO mcp_audit_log(token_id, token_name, tool, args, ok, result, remote_addr, duration_ms)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING id`,
    [e.token_id, e.token_name, e.tool, e.args, e.ok, e.result, e.remote_addr, e.duration_ms],
  );
  const id = toNum(rows[0]?.id);
  await exec(pool, `DELETE FROM mcp_audit_log WHERE id <= $1`, [id - MCP_AUDIT_KEEP]);
}

/** Newest audit rows, optionally for one token (tokenID 0 = all). */
export async function listMCPAudit(pool: Queryable, tokenID: number, limit: number): Promise<MCPAuditEntry[]> {
  if (limit <= 0 || limit > 500) limit = 100;
  const rows = await query<Record<string, unknown>>(
    pool,
    `SELECT id, token_id, token_name, tool, args, ok, result, remote_addr, duration_ms, created_at
     FROM mcp_audit_log WHERE ($1 = 0 OR token_id = $1) ORDER BY id DESC LIMIT $2`,
    [tokenID, limit],
  );
  return rows.map((r) => ({
    id: toNum(r.id),
    token_id: toNum(r.token_id),
    token_name: String(r.token_name ?? ""),
    tool: String(r.tool ?? ""),
    args: String(r.args ?? ""),
    ok: r.ok === true,
    result: String(r.result ?? ""),
    remote_addr: String(r.remote_addr ?? ""),
    duration_ms: toNum(r.duration_ms),
    created_at: toIso(r.created_at) ?? "",
  }));
}
