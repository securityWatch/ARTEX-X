import type { Pool } from "pg";
import { query, queryOne, toNum } from "./query.js";

// Tool-execution history from the activity table (mirrors db/commands.go). A
// "command" pairs a kind='tool_use' row (the tool input) with its kind='tool_result'
// row (the output) via tool_use_id. Covers every tool, not just Bash.

export interface CommandRecord {
  id: number;
  explorationId: number;
  worker: string;
  tool: string;
  command: string;
  output: string;
  isError: boolean;
  createdAt: Date;
}

export interface ToolStat {
  tool: string;
  total: number;
  errors: number;
}

/** Builds the shared WHERE clause + args for the list and its per-tool tally. */
function commandFilter(expId: number | null, q: string): { where: string; args: unknown[]; argN: number } {
  let where = `WHERE u.kind = 'tool_use'`;
  const args: unknown[] = [];
  let argN = 1;
  if (expId !== null) {
    where += ` AND u.exploration_id = $${argN}`;
    args.push(expId);
    argN++;
  }
  if (q !== "") {
    where += ` AND (u.tool ILIKE $${argN} OR u.detail ILIKE $${argN})`;
    args.push("%" + q + "%");
    argN++;
  }
  return { where, args, argN };
}

/** Counts executions grouped by tool under the same filters listCommands takes. */
export async function toolStats(pool: Pool, expId: number | null, q: string): Promise<ToolStat[]> {
  const { where, args } = commandFilter(expId, q);
  const rows = await query<{ tool: string; total: string; errors: string }>(
    pool,
    `SELECT COALESCE(NULLIF(u.tool,''),'-') AS tool, COUNT(*) AS total,
            COUNT(*) FILTER (WHERE COALESCE(r.is_error,false)) AS errors
     FROM activity u
     LEFT JOIN activity r ON r.tool_use_id = u.tool_use_id AND r.kind = 'tool_result'
     ${where}
     GROUP BY 1 ORDER BY total DESC, tool ASC`,
    args,
  );
  return rows.map((r) => ({ tool: r.tool, total: toNum(r.total), errors: toNum(r.errors) }));
}

/** Returns tool executions (tool_use + paired tool_result) with optional filter + pagination. */
export async function listCommands(
  pool: Pool,
  expId: number | null,
  q: string,
  page: number,
  size: number,
): Promise<{ commands: CommandRecord[]; total: number }> {
  const sz = size > 0 ? size : 50;
  const pg = page < 0 ? 0 : page;
  const offset = pg * sz;

  const { where, args, argN } = commandFilter(expId, q);

  const totalRow = await queryOne<{ c: string }>(pool, `SELECT COUNT(*) AS c FROM activity u ${where}`, args);
  const total = toNum(totalRow?.c);

  const rows = await query<{
    id: string;
    exploration_id: string | null;
    worker: string | null;
    tool: string | null;
    command: string | null;
    output: string | null;
    is_error: boolean | null;
    created_at: Date;
  }>(
    pool,
    `SELECT u.id, u.exploration_id, u.worker, u.tool, u.detail AS command,
            r.detail AS output, r.is_error, u.created_at
     FROM activity u
     LEFT JOIN activity r ON r.tool_use_id = u.tool_use_id AND r.kind = 'tool_result'
     ${where}
     ORDER BY u.id DESC
     LIMIT $${argN} OFFSET $${argN + 1}`,
    [...args, sz, offset],
  );
  return {
    commands: rows.map((r) => ({
      id: toNum(r.id),
      explorationId: r.exploration_id === null ? 0 : toNum(r.exploration_id),
      worker: r.worker ?? "",
      tool: r.tool ?? "",
      command: r.command ?? "",
      output: r.output ?? "",
      isError: r.is_error ?? false,
      createdAt: r.created_at,
    })),
    total,
  };
}
