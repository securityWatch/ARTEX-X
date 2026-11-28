import type { Pool, PoolClient, QueryResultRow } from "pg";

// Thin typed helpers over the pg driver. The reference (db/*.go) uses raw SQL;
// keeping raw parameterized SQL here preserves window functions / CTEs / JSONB
// semantics 1:1 while adding compile-time row types.

export type Queryable = Pool | PoolClient;

/** Runs a parameterized query and returns typed rows. */
export async function query<T extends QueryResultRow = QueryResultRow>(
  q: Queryable,
  text: string,
  params: unknown[] = [],
): Promise<T[]> {
  const res = await q.query<T>(text, params);
  return res.rows;
}

/** Returns the first row, or null when there are none. */
export async function queryOne<T extends QueryResultRow = QueryResultRow>(
  q: Queryable,
  text: string,
  params: unknown[] = [],
): Promise<T | null> {
  const rows = await query<T>(q, text, params);
  return rows[0] ?? null;
}

/** Returns the first row, throwing if the query produced none. */
export async function one<T extends QueryResultRow = QueryResultRow>(
  q: Queryable,
  text: string,
  params: unknown[] = [],
): Promise<T> {
  const row = await queryOne<T>(q, text, params);
  if (!row) throw new Error("expected one row, got none");
  return row;
}

/** Executes a statement and returns affected row count. */
export async function exec(q: Queryable, text: string, params: unknown[] = []): Promise<number> {
  const res = await q.query(text, params);
  return res.rowCount ?? 0;
}

/** Runs fn inside a transaction on the given pool, committing on success. */
export async function withTx<T>(pool: Pool, fn: (tx: PoolClient) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const out = await fn(client);
    await client.query("COMMIT");
    return out;
  } catch (err) {
    try {
      await client.query("ROLLBACK");
    } catch {
      // ignore rollback failure; surface the original error
    }
    throw err;
  } finally {
    client.release();
  }
}

// --- sanitizers (mirror db.utf8Clean / jsonbClean) --------------------------

/** Makes a string safe for a PostgreSQL text column: strip NUL, replace invalid UTF-8. */
export function cleanText(s: string): string {
  if (s.indexOf("\x00") >= 0) s = s.replaceAll("\x00", "");
  // Buffer round-trip drops/replaces lone surrogates and invalid sequences.
  return Buffer.from(s, "utf8").toString("utf8");
}

/** Makes a value safe for a jsonb column by stripping NUL from its JSON text. */
export function cleanJson(value: unknown): unknown {
  // JSON.stringify of a string containing NUL produces the \u0000 escape which
  // jsonb rejects (22P05). Recursively drop NUL characters from strings.
  if (typeof value === "string") return value.replaceAll("\x00", "");
  if (Array.isArray(value)) return value.map(cleanJson);
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) out[k] = cleanJson(v);
    return out;
  }
  return value;
}

// --- numeric id helpers (BIGSERIAL comes back as string via pg) --------------

export function toNum(v: unknown): number {
  if (typeof v === "number") return v;
  if (typeof v === "string") return Number.parseInt(v, 10);
  if (typeof v === "bigint") return Number(v);
  return 0;
}

// --- pg error mapping -------------------------------------------------------

export interface PgError {
  code?: string;
  constraint?: string;
  detail?: string;
  message: string;
}

export function pgError(err: unknown): PgError | null {
  if (err && typeof err === "object" && "code" in err) {
    const e = err as { code?: string; constraint?: string; detail?: string; message?: string };
    return { code: e.code, constraint: e.constraint, detail: e.detail, message: e.message ?? "" };
  }
  return null;
}

export function isPgCode(err: unknown, code: string): boolean {
  return pgError(err)?.code === code;
}

/** True for unique-violation (23505). */
export function isUniqueViolation(err: unknown): boolean {
  return isPgCode(err, "23505");
}

/** True for foreign-key violation (23503). */
export function isForeignKeyViolation(err: unknown): boolean {
  return isPgCode(err, "23503");
}

/** True for check-constraint violation (23514). */
export function isCheckViolation(err: unknown): boolean {
  return isPgCode(err, "23514");
}
