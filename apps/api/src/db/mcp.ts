import type { Db } from "./pool.js";
import { exec, query, toNum, withTx, type Queryable } from "./query.js";

// MCP client-server store + tool cache (mirrors db/config.go ListMCP/SaveMCP/
// DeleteMCP/MCPToolNames/MCPToolsDetailed/SaveMCPTools). An MCP server is an
// external tools provider artex-x connects out to; its discovered tool list is
// cached in mcp_tools_cache. Actual discovery/spawn is a runtime concern owned
// by the agent/mcp client (deferred), so the routes here only persist config and
// read the cache.

export interface MCPServer {
  id: number;
  name: string;
  transport: string; // stdio | http | sse
  command?: string;
  args: unknown; // jsonb array
  env: unknown; // jsonb object
  url?: string;
  enabled: boolean;
  insecure: boolean;
  tools?: string[];
}

export interface MCPTool {
  name: string;
  description: string;
}

export interface SaveMCPInput {
  id: number; // 0 = insert
  name: string;
  transport: string;
  command?: string;
  args?: unknown;
  env?: unknown;
  url?: string;
  enabled: boolean;
  insecure?: boolean;
}

function mapServer(r: Record<string, unknown>): MCPServer {
  const out: MCPServer = {
    id: toNum(r.id),
    name: String(r.name ?? ""),
    transport: String(r.transport ?? ""),
    args: r.args ?? [],
    env: r.env ?? {},
    enabled: r.enabled !== false,
    insecure: r.insecure === true,
  };
  const cmd = String(r.command ?? "");
  if (cmd !== "") out.command = cmd;
  const url = String(r.url ?? "");
  if (url !== "") out.url = url;
  return out;
}

/** Cached tool names for a server (empty until discovered). */
export async function mcpToolNames(pool: Queryable, serverID: number): Promise<string[]> {
  const rows = await query<{ tool_name: string }>(
    pool,
    `SELECT tool_name FROM mcp_tools_cache WHERE server_id=$1 ORDER BY tool_name`,
    [serverID],
  );
  return rows.map((r) => r.tool_name);
}

/** Lists servers, attaching each one's cached tool names (best-effort per row). */
export async function listMCP(pool: Queryable): Promise<MCPServer[]> {
  const rows = await query<Record<string, unknown>>(
    pool,
    `SELECT id,name,transport,COALESCE(command,'') AS command,args,env,COALESCE(url,'') AS url,enabled,insecure
     FROM mcp_servers ORDER BY id`,
  );
  const out = rows.map(mapServer);
  for (const m of out) {
    try {
      const names = await mcpToolNames(pool, m.id);
      if (names.length > 0) m.tools = names;
    } catch {
      /* leave tools absent; the list itself must not fail */
    }
  }
  return out;
}

/** Cached tools (name + description) for a server. */
export async function mcpToolsDetailed(pool: Queryable, serverID: number): Promise<MCPTool[]> {
  const rows = await query<Record<string, unknown>>(
    pool,
    `SELECT tool_name, COALESCE(description,'') AS description FROM mcp_tools_cache WHERE server_id=$1 ORDER BY tool_name`,
    [serverID],
  );
  return rows.map((r) => ({ name: String(r.tool_name ?? ""), description: String(r.description ?? "") }));
}

/** Replaces the cached tool list for a server (called after discovery). */
export async function saveMCPTools(pool: Db, serverID: number, tools: MCPTool[]): Promise<void> {
  await withTx(pool, async (tx) => {
    await exec(tx, `DELETE FROM mcp_tools_cache WHERE server_id=$1`, [serverID]);
    for (const t of tools) {
      await exec(
        tx,
        `INSERT INTO mcp_tools_cache(server_id, tool_name, description) VALUES ($1,$2,$3)
         ON CONFLICT (server_id, tool_name) DO UPDATE SET description=EXCLUDED.description`,
        [serverID, t.name, t.description],
      );
    }
  });
}

/** Inserts (id=0) or updates a server; returns its id. */
export async function saveMCP(pool: Queryable, m: SaveMCPInput): Promise<number> {
  const args = m.args === undefined || m.args === null ? "[]" : JSON.stringify(m.args);
  const env = m.env === undefined || m.env === null ? "{}" : JSON.stringify(m.env);
  const command = m.command ?? "";
  const url = m.url ?? "";
  const insecure = m.insecure === true;
  if (m.id === 0) {
    const rows = await query<{ id: string }>(
      pool,
      `INSERT INTO mcp_servers(name,transport,command,args,env,url,enabled,insecure)
       VALUES ($1,$2,NULLIF($3,''),$4,$5,NULLIF($6,''),$7,$8) RETURNING id`,
      [m.name, m.transport, command, args, env, url, m.enabled, insecure],
    );
    return toNum(rows[0]?.id);
  }
  await exec(
    pool,
    `UPDATE mcp_servers SET name=$1,transport=$2,command=NULLIF($3,''),args=$4,env=$5,url=NULLIF($6,''),enabled=$7,insecure=$8 WHERE id=$9`,
    [m.name, m.transport, command, args, env, url, m.enabled, insecure, m.id],
  );
  return m.id;
}

/** Deletes a server (drops its agent visibility rows + cascades the tool cache). */
export async function deleteMCP(pool: Db, id: number): Promise<void> {
  await withTx(pool, async (tx) => {
    await exec(tx, `DELETE FROM agent_visibility WHERE resource_kind='mcp' AND resource_id=$1`, [id]);
    await exec(tx, `DELETE FROM mcp_servers WHERE id=$1`, [id]);
  });
}
