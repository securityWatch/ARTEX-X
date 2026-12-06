import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import type { Db } from "./pool.js";

// Advisory lock that serializes schema DDL across concurrent boots. Same value
// as the reference so a shared database tolerates mixed deployments safely.
const SCHEMA_LOCK_KEY = 7337741001;

// Resolves apps/api/db/schema.sql from both src/db (dev) and dist/db (build).
function schemaPath(): string {
  return fileURLToPath(new URL("../../db/schema.sql", import.meta.url));
}

// applySchema runs the idempotent schema (CREATE TABLE IF NOT EXISTS …) under a
// session-level advisory lock pinned to a single connection, matching the
// reference applySchemaWithRetry semantics.
export async function applySchema(pool: Db): Promise<void> {
  const sql = readFileSync(schemaPath(), "utf8");
  const client = await pool.connect();
  try {
    await client.query("SELECT pg_advisory_lock($1)", [SCHEMA_LOCK_KEY]);
    try {
      await client.query(sql);
    } finally {
      await client.query("SELECT pg_advisory_unlock($1)", [SCHEMA_LOCK_KEY]);
    }
  } finally {
    client.release();
  }
}
