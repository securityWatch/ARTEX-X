import type { Pool } from "pg";
import { cleanJson, cleanText, query, queryOne, toNum } from "./query.js";
import type { Task } from "./tasks.js";

export type MemoryScope = "task" | "company" | "global";

export interface AgentMemory {
  id: number;
  scope: MemoryScope;
  rootTaskId: number | null;
  companyId: number | null;
  key: string;
  content: string;
  tags: string[];
  createdAt: Date;
  updatedAt: Date;
}

export interface SaveMemoryInput {
  scope?: string;
  key: string;
  content: string;
  tags?: string[];
}

export interface NormalizedMemoryInput {
  scope: MemoryScope;
  rootTaskId: number | null;
  companyId: number | null;
  key: string;
  content: string;
  tags: string[];
}

/** Validates the memory scope and binds task/company ids server-side (never
 *  trusts a caller-provided company/task id). */
export function normalizeMemoryInput(task: Task, input: SaveMemoryInput): NormalizedMemoryInput {
  const scope = input.scope === "global" || input.scope === "company" ? input.scope : "task";
  const key = cleanText(input.key ?? "").trim();
  const content = cleanText(input.content ?? "").trim();
  if (!key) throw new Error("key 必填");
  if (!content) throw new Error("content 必填");
  if (key.length > 200) throw new Error("key 最多 200 个字符");
  if (content.length > 100000) throw new Error("content 过长");
  if (scope === "company" && !task.companyId) throw new Error("当前任务没有关联企业，不能保存 company 记忆");
  const tags = Array.isArray(input.tags) ? input.tags.map((t) => String(t).trim()).filter(Boolean).slice(0, 20) : [];
  return {
    scope,
    rootTaskId: scope === "task" ? (task.rootTaskId ?? task.id) : null,
    companyId: scope === "company" ? task.companyId : null,
    key,
    content,
    tags,
  };
}

interface MemoryRow extends Record<string, unknown> {
  id: string;
  scope: MemoryScope;
  root_task_id: string | null;
  company_id: string | null;
  key: string;
  content: string;
  tags: unknown;
  created_at: Date;
  updated_at: Date;
}

function mapMemory(r: MemoryRow): AgentMemory {
  return {
    id: toNum(r.id),
    scope: r.scope,
    rootTaskId: r.root_task_id === null ? null : toNum(r.root_task_id),
    companyId: r.company_id === null ? null : toNum(r.company_id),
    key: r.key,
    content: r.content,
    tags: Array.isArray(r.tags) ? r.tags.map(String) : [],
    createdAt: r.created_at,
    updatedAt: r.updated_at,
  };
}

const MEMORY_COLS = `id, scope, root_task_id, company_id, key, content, tags, created_at, updated_at`;

export async function saveMemory(pool: Pool, task: Task, input: SaveMemoryInput): Promise<AgentMemory> {
  const m = normalizeMemoryInput(task, input);
  const existing = await queryOne<{ id: string }>(
    pool,
    `SELECT id FROM agent_memories
      WHERE scope=$1 AND root_task_id IS NOT DISTINCT FROM $2
        AND company_id IS NOT DISTINCT FROM $3 AND key=$4 LIMIT 1`,
    [m.scope, m.rootTaskId, m.companyId, m.key],
  );
  if (existing) {
    const row = await queryOne<MemoryRow>(
      pool,
      `UPDATE agent_memories SET content=$1, tags=$2::jsonb, updated_at=now() WHERE id=$3 RETURNING ${MEMORY_COLS}`,
      [m.content, JSON.stringify(cleanJson(m.tags)), existing.id],
    );
    return mapMemory(row!);
  }
  const row = await queryOne<MemoryRow>(
    pool,
    `INSERT INTO agent_memories(scope, root_task_id, company_id, key, content, tags)
     VALUES ($1,$2,$3,$4,$5,$6::jsonb) RETURNING ${MEMORY_COLS}`,
    [m.scope, m.rootTaskId, m.companyId, m.key, m.content, JSON.stringify(cleanJson(m.tags))],
  );
  return mapMemory(row!);
}

export interface RecallMemoryInput {
  query?: string;
  scope?: string;
  limit?: number;
}

export async function recallMemories(pool: Pool, task: Task, input: RecallMemoryInput): Promise<AgentMemory[]> {
  const limit = Math.min(50, Math.max(1, Math.trunc(input.limit ?? 10)));
  const rootId = task.rootTaskId ?? task.id;
  const params: unknown[] = [];
  const visible: string[] = ["scope='global'"];
  if (task.companyId) {
    params.push(task.companyId);
    visible.push(`(scope='company' AND company_id=$${params.length})`);
  }
  params.push(rootId);
  visible.push(`(scope='task' AND root_task_id=$${params.length})`);
  const where = [`(${visible.join(" OR ")})`];
  if (input.scope === "task" || input.scope === "company" || input.scope === "global") {
    params.push(input.scope);
    where.push(`scope=$${params.length}`);
  }
  if (input.query && input.query.trim() !== "") {
    params.push(`%${input.query.trim()}%`);
    where.push(`(key ILIKE $${params.length} OR content ILIKE $${params.length} OR tags::text ILIKE $${params.length})`);
  }
  params.push(limit);
  const rows = await query<MemoryRow>(
    pool,
    `SELECT ${MEMORY_COLS} FROM agent_memories
      WHERE ${where.join(" AND ")}
      ORDER BY updated_at DESC, id DESC LIMIT $${params.length}`,
    params,
  );
  return rows.map(mapMemory);
}
