import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import { listCommands, toolStats, type CommandRecord } from "../db/commands.js";
import { queryInt, queryStr, writeJSON } from "../http.js";

// Tool-execution history REST (mirrors server/commands.go pgListCommands /
// pgToolStats). Reads the activity table: tool_use rows paired with their
// tool_result via tool_use_id, covering every tool. ?task= is an exploration id
// (absent/unparsable → no filter), matching the reference's lenient filter.

export interface CommandRoutesDeps {
  pool: Db;
}

/** Parses ?task= as an exploration id; absent or unparsable → null (no filter). */
function commandTaskFilter(v: string): number | null {
  if (v === "") return null;
  const n = Number.parseInt(v, 10);
  return Number.isFinite(n) ? n : null;
}

function commandDTO(r: CommandRecord): Record<string, unknown> {
  return {
    id: r.id,
    exploration_id: r.explorationId,
    worker: r.worker,
    tool: r.tool,
    command: r.command,
    output: r.output,
    is_error: r.isError,
    created_at: r.createdAt.toISOString(),
  };
}

export function commandRoutes(app: FastifyInstance, deps: CommandRoutesDeps): void {
  const { pool } = deps;

  app.get("/api/commands", async (req: FastifyRequest, reply: FastifyReply) => {
    const page = queryInt(req, "page", 0);
    const size = queryInt(req, "size", 50);
    const keyword = queryStr(req, "q");
    const expId = commandTaskFilter(queryStr(req, "task"));
    const { commands, total } = await listCommands(pool, expId, keyword, page, size);
    writeJSON(reply, 200, { commands: commands.map(commandDTO), total });
  });

  app.get("/api/commands/stats", async (req: FastifyRequest, reply: FastifyReply) => {
    const keyword = queryStr(req, "q");
    const expId = commandTaskFilter(queryStr(req, "task"));
    const stats = await toolStats(pool, expId, keyword);
    writeJSON(reply, 200, { stats });
  });
}
