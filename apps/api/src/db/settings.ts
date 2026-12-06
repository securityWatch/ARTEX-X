import { query, queryOne, type Queryable } from "./query.js";

// Global key/value app config toggled at runtime (mirrors db/settings.go).

export interface SettingRow {
  key: string;
  value: string;
  updated_at: Date;
}

/** Returns the stored value, or null when unset. */
export async function getSetting(q: Queryable, key: string): Promise<string | null> {
  const row = await queryOne<{ value: string }>(q, `SELECT value FROM settings WHERE key = $1`, [key]);
  return row ? row.value : null;
}

/** Upserts a setting value. */
export async function setSetting(q: Queryable, key: string, value: string): Promise<void> {
  await query(
    q,
    `INSERT INTO settings(key, value) VALUES ($1, $2)
     ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`,
    [key, value],
  );
}

/** Inserts only when the key is absent; returns whether a row was inserted. */
export async function insertSettingIfAbsent(q: Queryable, key: string, value: string): Promise<boolean> {
  const rows = await query(
    q,
    `INSERT INTO settings(key, value) VALUES ($1, $2)
     ON CONFLICT (key) DO NOTHING RETURNING key`,
    [key, value],
  );
  return rows.length > 0;
}

/** Returns the boolean setting, or `def` when unset/unparseable. */
export async function getBool(q: Queryable, key: string, def: boolean): Promise<boolean> {
  const v = await getSetting(q, key);
  if (v === null) return def;
  return v === "true" || v === "1";
}

/** Stores a boolean setting as "true"/"false". */
export async function setBool(q: Queryable, key: string, val: boolean): Promise<void> {
  await setSetting(q, key, val ? "true" : "false");
}

/** Returns all settings as a plain key→value map. */
export async function allSettings(q: Queryable): Promise<Record<string, string>> {
  const rows = await query<{ key: string; value: string }>(q, `SELECT key, value FROM settings`);
  const out: Record<string, string> = {};
  for (const r of rows) out[r.key] = r.value;
  return out;
}
