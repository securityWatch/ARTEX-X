import type { Pool, QueryResultRow } from "pg";
import { cleanText, exec, query, queryOne, toNum } from "./query.js";

// Task category repository (mirrors db/task_categories.go). Categories are a
// flat, ordered set; tasks reference them via tasks.category_id (ON DELETE SET
// NULL). nkey is the normalized case-insensitive identity used to reject
// visually duplicate names.

export interface Category {
  id: number;
  name: string;
  nkey: string;
  createdAt: Date;
  updatedAt: Date;
  taskCount: number;
}

interface CategoryRow extends QueryResultRow {
  id: string;
  name: string;
  nkey: string;
  created_at: Date;
  updated_at: Date;
  task_count?: string;
}

function mapCategory(r: CategoryRow): Category {
  return {
    id: toNum(r.id),
    name: r.name,
    nkey: r.nkey,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
    taskCount: toNum(r.task_count ?? "0"),
  };
}

/** Normalized case-insensitive identity for a category/template name. */
export function nameNkey(name: string): string {
  return name.trim().replace(/\s+/g, " ").toLowerCase();
}

export async function listCategories(pool: Pool): Promise<Category[]> {
  const rows = await query<CategoryRow>(
    pool,
    `SELECT c.id, c.name, c.nkey, c.created_at, c.updated_at,
            COALESCE(count(t.id), 0) AS task_count
     FROM task_categories c
     LEFT JOIN tasks t ON t.category_id = c.id AND t.deleted_at IS NULL
     GROUP BY c.id
     ORDER BY c.name, c.id`,
  );
  return rows.map(mapCategory);
}

const CATEGORY_COLS = `id, name, nkey, created_at, updated_at`;

export async function getCategory(pool: Pool, id: number): Promise<Category | null> {
  const row = await queryOne<CategoryRow>(pool, `SELECT ${CATEGORY_COLS} FROM task_categories WHERE id = $1`, [id]);
  return row ? mapCategory(row) : null;
}

/** Creates a category. Throws a unique-violation error (23505) on duplicate nkey. */
export async function createCategory(pool: Pool, name: string): Promise<Category> {
  const trimmed = cleanText(name);
  const row = await queryOne<CategoryRow>(
    pool,
    `INSERT INTO task_categories(name, nkey) VALUES ($1, $2) RETURNING ${CATEGORY_COLS}`,
    [trimmed, nameNkey(trimmed)],
  );
  return mapCategory(row!);
}

/** Renames a category. Returns null when missing; throws on duplicate nkey. */
export async function renameCategory(pool: Pool, id: number, name: string): Promise<Category | null> {
  const trimmed = cleanText(name);
  const row = await queryOne<CategoryRow>(
    pool,
    `UPDATE task_categories SET name = $2, nkey = $3 WHERE id = $1 RETURNING ${CATEGORY_COLS}`,
    [id, trimmed, nameNkey(trimmed)],
  );
  return row ? mapCategory(row) : null;
}

/** Deletes a category (tasks.category_id becomes NULL via FK). Returns whether a row existed. */
export async function deleteCategory(pool: Pool, id: number): Promise<boolean> {
  return (await exec(pool, `DELETE FROM task_categories WHERE id = $1`, [id])) > 0;
}
