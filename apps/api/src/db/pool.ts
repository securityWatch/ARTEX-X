import pg from "pg";
import { logger } from "../logger.js";

const { Pool, Client } = pg;

export type Db = pg.Pool;

function withDatabase(dsn: string, dbName: string): string {
  const u = new URL(dsn);
  u.pathname = "/" + dbName;
  return u.toString();
}

export function dsnDatabase(dsn: string): string {
  const u = new URL(dsn);
  return decodeURIComponent(u.pathname.replace(/^\//, "")) || "postgres";
}

// ensureDatabase connects to the 'postgres' maintenance database and creates
// the target database if missing (mirrors db.ensureDatabase in the reference).
export async function ensureDatabase(dsn: string): Promise<void> {
  const target = dsnDatabase(dsn);
  if (!target || target === "postgres") return;
  const admin = new Client({ connectionString: withDatabase(dsn, "postgres") });
  await admin.connect();
  try {
    const res = await admin.query("SELECT 1 FROM pg_database WHERE datname = $1", [target]);
    if (res.rowCount === 0) {
      // Database identifiers cannot be parameterized; quote defensively.
      const ident = '"' + target.replace(/"/g, '""') + '"';
      await admin.query(`CREATE DATABASE ${ident}`);
      logger.info({ database: target }, "created database");
    }
  } finally {
    await admin.end();
  }
}

// createPool opens the runtime connection pool and verifies connectivity.
// max=32 mirrors the reference maxOpenConns (well under PG's default 100).
export async function createPool(dsn: string): Promise<Db> {
  const pool = new Pool({ connectionString: dsn, max: 32 });
  const c = await pool.connect();
  c.release();
  return pool;
}
