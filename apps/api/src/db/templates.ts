import type { Pool, QueryResultRow } from "pg";
import { cleanJson, cleanText, exec, query, queryOne, toNum } from "./query.js";
import { nameNkey } from "./categories.js";

// Reusable task description/goal presets (mirrors db/task_templates.go). nkey is
// the normalized identity. interceptRules is a JSONB snapshot of per-task
// intercept rules applied to new tasks created from the template.

export interface Template {
  id: number;
  name: string;
  nkey: string;
  description: string;
  goal: string;
  remark: string;
  categoryId: number | null;
  interceptRules: unknown[];
  workerCount: number;
  createdAt: Date;
  updatedAt: Date;
}

interface TemplateRow extends QueryResultRow {
  id: string;
  name: string;
  nkey: string;
  description: string;
  goal: string;
  remark: string;
  category_id: string | null;
  intercept_rules: unknown[] | null;
  worker_count: number;
  created_at: Date;
  updated_at: Date;
}

const TEMPLATE_COLS = `id, name, nkey, description, goal, remark, category_id, intercept_rules, worker_count, created_at, updated_at`;

function mapTemplate(r: TemplateRow): Template {
  return {
    id: toNum(r.id),
    name: r.name,
    nkey: r.nkey,
    description: r.description,
    goal: r.goal,
    remark: r.remark,
    categoryId: r.category_id === null ? null : toNum(r.category_id),
    interceptRules: Array.isArray(r.intercept_rules) ? r.intercept_rules : [],
    workerCount: r.worker_count,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

export interface TemplateInput {
  name: string;
  description: string;
  goal: string;
  remark?: string;
  categoryId?: number | null;
  interceptRules?: unknown[];
  workerCount?: number;
}

export async function listTemplates(pool: Pool): Promise<Template[]> {
  const rows = await query<TemplateRow>(
    pool,
    `SELECT ${TEMPLATE_COLS} FROM task_templates ORDER BY updated_at DESC, id DESC`,
  );
  return rows.map(mapTemplate);
}

export async function getTemplate(pool: Pool, id: number): Promise<Template | null> {
  const row = await queryOne<TemplateRow>(pool, `SELECT ${TEMPLATE_COLS} FROM task_templates WHERE id = $1`, [id]);
  return row ? mapTemplate(row) : null;
}

/** Creates a template. Throws unique-violation (23505) on duplicate nkey. */
export async function createTemplate(pool: Pool, input: TemplateInput): Promise<Template> {
  const name = cleanText(input.name);
  const row = await queryOne<TemplateRow>(
    pool,
    `INSERT INTO task_templates(name, nkey, description, goal, remark, category_id, intercept_rules, worker_count)
     VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8)
     RETURNING ${TEMPLATE_COLS}`,
    [
      name,
      nameNkey(name),
      cleanText(input.description),
      cleanText(input.goal),
      cleanText(input.remark ?? ""),
      input.categoryId ?? null,
      JSON.stringify(cleanJson(input.interceptRules ?? [])),
      input.workerCount ?? 0,
    ],
  );
  return mapTemplate(row!);
}

/** Full replacement update. Returns null when missing; throws on duplicate nkey. */
export async function updateTemplate(pool: Pool, id: number, input: TemplateInput): Promise<Template | null> {
  const name = cleanText(input.name);
  const row = await queryOne<TemplateRow>(
    pool,
    `UPDATE task_templates SET name=$2, nkey=$3, description=$4, goal=$5, remark=$6,
        category_id=$7, intercept_rules=$8::jsonb, worker_count=$9
     WHERE id = $1 RETURNING ${TEMPLATE_COLS}`,
    [
      id,
      name,
      nameNkey(name),
      cleanText(input.description),
      cleanText(input.goal),
      cleanText(input.remark ?? ""),
      input.categoryId ?? null,
      JSON.stringify(cleanJson(input.interceptRules ?? [])),
      input.workerCount ?? 0,
    ],
  );
  return row ? mapTemplate(row) : null;
}

export interface TemplatePatch {
  name?: string;
  description?: string;
  goal?: string;
  remark?: string;
  categoryId?: number | null;
  interceptRules?: unknown[];
  workerCount?: number;
}

/** Field-level patch; only provided fields change. Returns null when missing. */
export async function patchTemplate(pool: Pool, id: number, patch: TemplatePatch): Promise<Template | null> {
  const sets: string[] = [];
  const params: unknown[] = [id];
  const push = (col: string, value: unknown, cast = "") => {
    params.push(value);
    sets.push(`${col} = $${params.length}${cast}`);
  };
  if (patch.name !== undefined) {
    const name = cleanText(patch.name);
    push("name", name);
    push("nkey", nameNkey(name));
  }
  if (patch.description !== undefined) push("description", cleanText(patch.description));
  if (patch.goal !== undefined) push("goal", cleanText(patch.goal));
  if (patch.remark !== undefined) push("remark", cleanText(patch.remark));
  if (patch.categoryId !== undefined) push("category_id", patch.categoryId);
  if (patch.interceptRules !== undefined) push("intercept_rules", JSON.stringify(cleanJson(patch.interceptRules)), "::jsonb");
  if (patch.workerCount !== undefined) push("worker_count", patch.workerCount);
  if (sets.length === 0) return getTemplate(pool, id);
  const row = await queryOne<TemplateRow>(
    pool,
    `UPDATE task_templates SET ${sets.join(", ")} WHERE id = $1 RETURNING ${TEMPLATE_COLS}`,
    params,
  );
  return row ? mapTemplate(row) : null;
}

export async function deleteTemplate(pool: Pool, id: number): Promise<boolean> {
  return (await exec(pool, `DELETE FROM task_templates WHERE id = $1`, [id])) > 0;
}
