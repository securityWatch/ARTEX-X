import type { Pool, QueryResultRow } from "pg";
import { cleanText, exec, query, toNum } from "./query.js";

// Operator-authored operation constraints (allow/deny) for a task's exploration
// (mirrors db/constraints.go). Extracted at round 0 and injected into the
// planner/worker system prompt to keep exploration within the operator boundary.

export type ConstraintKind = "allow" | "deny";

export interface Constraint {
  id: number;
  explorationId: number;
  kind: ConstraintKind;
  text: string;
  origin: string | null;
  createdAt: Date;
}

interface ConstraintRow extends QueryResultRow {
  id: string;
  exploration_id: string;
  kind: ConstraintKind;
  text: string;
  origin: string | null;
  created_at: Date;
}

function mapConstraint(r: ConstraintRow): Constraint {
  return {
    id: toNum(r.id),
    explorationId: toNum(r.exploration_id),
    kind: r.kind,
    text: r.text,
    origin: r.origin,
    createdAt: r.created_at,
  };
}

export async function addConstraint(
  pool: Pool,
  explorationId: number,
  kind: ConstraintKind,
  text: string,
  origin = "goals",
): Promise<number> {
  const rows = await query<{ id: string }>(
    pool,
    `INSERT INTO task_constraints(exploration_id, kind, text, origin) VALUES ($1,$2,$3,$4) RETURNING id`,
    [explorationId, kind, cleanText(text), cleanText(origin)],
  );
  return toNum(rows[0]?.id);
}

export async function listConstraints(pool: Pool, explorationId: number): Promise<Constraint[]> {
  const rows = await query<ConstraintRow>(
    pool,
    `SELECT id, exploration_id, kind, text, origin, created_at FROM task_constraints
     WHERE exploration_id = $1 ORDER BY id`,
    [explorationId],
  );
  return rows.map(mapConstraint);
}

export async function deleteConstraint(pool: Pool, id: number): Promise<void> {
  await exec(pool, `DELETE FROM task_constraints WHERE id = $1`, [id]);
}

/** Updates a constraint's kind + text atomically. */
export async function updateConstraint(pool: Pool, id: number, kind: ConstraintKind, text: string): Promise<void> {
  await exec(pool, `UPDATE task_constraints SET kind = $2, text = $3 WHERE id = $1`, [id, kind, cleanText(text)]);
}
