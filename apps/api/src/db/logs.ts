import type { QueryResultRow } from "pg";
import { query, queryOne, toNum, type Queryable } from "./query.js";

// Persisted backend log rows (mirrors db/logs.go). The in-memory ring in
// logsink.ts is the live source; these rows back history pagination.

export interface DBLog {
  id: number;
  createdAt: Date;
  level: string;
  tag: string;
  text: string;
}

interface DBLogRow extends QueryResultRow {
  id: string;
  created_at: Date;
  level: string;
  tag: string;
  text: string;
}

function mapLog(r: DBLogRow): DBLog {
  return { id: toNum(r.id), createdAt: r.created_at, level: r.level, tag: r.tag, text: r.text };
}

/** Appends one log line and returns its auto-assigned id. */
export async function insertLog(q: Queryable, level: string, tag: string, text: string): Promise<number> {
  const row = await queryOne<{ id: string }>(
    q,
    `INSERT INTO server_logs(level, tag, text) VALUES ($1,$2,$3) RETURNING id`,
    [level, tag, text],
  );
  return toNum(row?.id);
}

/** Returns the most recent `limit` rows, oldest-first. */
export async function recentLogs(q: Queryable, limit: number): Promise<DBLog[]> {
  const rows = await query<DBLogRow>(
    q,
    `SELECT id, created_at, level, tag, text FROM server_logs ORDER BY id DESC LIMIT $1`,
    [limit],
  );
  return rows.map(mapLog).reverse();
}

/** Returns up to `limit` rows with id < beforeID, oldest-first. */
export async function listLogsBefore(q: Queryable, beforeId: number, limit: number): Promise<DBLog[]> {
  const rows = await query<DBLogRow>(
    q,
    `SELECT id, created_at, level, tag, text FROM server_logs WHERE id < $1 ORDER BY id DESC LIMIT $2`,
    [beforeId, limit],
  );
  return rows.map(mapLog).reverse();
}
