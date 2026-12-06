import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import type { BasicAuthGate } from "../auth/basicAuth.js";
import { queryInt, writeErr, writeJSON } from "../http.js";
import { getBool, getSetting, setBool, setSetting } from "../db/settings.js";
import { deleteMCP, listMCP, mcpToolsDetailed, saveMCP, type SaveMCPInput } from "../db/mcp.js";
import {
  SETTING_MCP_SERVER_ACCESS,
  SETTING_MCP_SERVER_ENABLED,
  createAPIToken,
  deleteAPIToken,
  listAPITokens,
  listMCPAudit,
  normalizeAPITokenInput,
  revokeAPIToken,
  type APITokenInput,
} from "../db/apiTokens.js";
import { getCompany } from "../db/companies.js";
import { normalizeAccessConfig, resolveAccess, type McpAccessConfig } from "../subsystems/mcp/access.js";

// MCP management, two halves:
//   1. Client servers (mirrors server/server_mgmt.go): artex-x connects OUT to these
//      external providers. Config + cached tools are persisted; live discovery is
//      a runtime concern (deferred) — POST /refresh reports as deferred.
//   2. Exposed server (mirrors server/mcp_server.go): whether artex-x serves /mcp,
//      the source allowlist, access tokens (api_tokens) and the call audit log.
//      The /mcp endpoint itself is a runtime/serving concern (deferred); this is
//      the admin surface.

export interface McpDeps {
  pool: Db;
  gate: BasicAuthGate;
}

const MCP_ENDPOINT_PATH = "/mcp";

/** Loads + normalises the stored /mcp access config. Throws when unreadable/corrupt. */
async function loadAccess(pool: Db): Promise<McpAccessConfig> {
  const raw = await getSetting(pool, SETTING_MCP_SERVER_ACCESS);
  let cfg: McpAccessConfig = { allowed_ips: [], trusted_proxies: [] };
  if (raw && raw.trim() !== "") {
    try {
      const parsed = JSON.parse(raw) as Partial<McpAccessConfig>;
      cfg = {
        allowed_ips: Array.isArray(parsed.allowed_ips) ? parsed.allowed_ips.map(String) : [],
        trusted_proxies: Array.isArray(parsed.trusted_proxies) ? parsed.trusted_proxies.map(String) : [],
      };
    } catch {
      throw new Error("invalid MCP access configuration");
    }
  }
  return normalizeAccessConfig(cfg);
}

function idParam(req: FastifyRequest): number {
  const n = Number.parseInt((req.params as { id?: string }).id ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

const TRANSPORTS = new Set(["stdio", "http", "sse"]);

export function mcpRoutes(app: FastifyInstance, deps: McpDeps): void {
  const { pool, gate } = deps;

  async function settingsSnapshot(req: FastifyRequest): Promise<Record<string, unknown>> {
    const enabled = await getBool(pool, SETTING_MCP_SERVER_ENABLED, false);
    let cfg: McpAccessConfig;
    try {
      cfg = await loadAccess(pool);
    } catch (e) {
      // Corrupt stored value: surface allowed lists empty rather than 503 on read.
      cfg = { allowed_ips: [], trusted_proxies: [] };
      app.log.warn({ err: e }, "[mcp-server] 来源白名单读取失败");
    }
    const access = resolveAccess(req, cfg);
    const out: Record<string, unknown> = {
      enabled,
      path: MCP_ENDPOINT_PATH,
      basic_auth_enabled: gate.snapshot().enabled,
      allowed_ips: cfg.allowed_ips,
      trusted_proxies: cfg.trusted_proxies,
    };
    if (access.client_ip !== "") out.client_ip = access.client_ip;
    return out;
  }

  // GET /api/mcp — list servers with cached tool names.
  app.get("/api/mcp", async (_req: FastifyRequest, reply: FastifyReply) => {
    try {
      const servers = await listMCP(pool);
      writeJSON(reply, 200, { servers });
    } catch (e) {
      writeErr(reply, 500, (e as Error).message);
    }
  });

  // POST /api/mcp — insert or update a server. Returns {id}.
  app.post("/api/mcp", async (req: FastifyRequest, reply: FastifyReply) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const name = typeof b.name === "string" ? b.name.trim() : "";
    const transport = typeof b.transport === "string" ? b.transport : "";
    if (name === "") {
      writeErr(reply, 400, "缺少名称");
      return;
    }
    if (!TRANSPORTS.has(transport)) {
      writeErr(reply, 400, "transport 必须是 stdio / http / sse");
      return;
    }
    const input: SaveMCPInput = {
      id: typeof b.id === "number" ? b.id : 0,
      name,
      transport,
      command: typeof b.command === "string" ? b.command : undefined,
      args: b.args,
      env: b.env,
      url: typeof b.url === "string" ? b.url : undefined,
      enabled: b.enabled !== false,
      insecure: b.insecure === true,
    };
    try {
      const id = await saveMCP(pool, input);
      // NOTE: the reference auto-discovers + caches tools on initial add when the
      // server is enabled. That needs the live MCP client (deferred); the cache
      // stays empty until POST /refresh is implemented against the runtime.
      writeJSON(reply, 200, { id });
    } catch (e) {
      writeErr(reply, 500, (e as Error).message);
    }
  });

  // DELETE /api/mcp/{id} — remove a server (+ its visibility rows).
  app.delete("/api/mcp/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    try {
      await deleteMCP(pool, id);
      writeJSON(reply, 200, { deleted: id });
    } catch (e) {
      writeErr(reply, 500, (e as Error).message);
    }
  });

  // GET /api/mcp/{id}/tools — cached tools (name + description).
  app.get("/api/mcp/:id/tools", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    try {
      const tools = await mcpToolsDetailed(pool, id);
      writeJSON(reply, 200, { tools });
    } catch (e) {
      writeErr(reply, 500, (e as Error).message);
    }
  });

  // POST /api/mcp/{id}/refresh — re-discover tools. Deferred: needs the runtime.
  app.post("/api/mcp/:id/refresh", async (_req: FastifyRequest, reply: FastifyReply) => {
    writeErr(reply, 501, "MCP 工具发现需要 MCP 运行时（后续里程碑实现）；当前仅支持配置与缓存读取");
  });

  // --- exposed MCP server (/api/mcp-server/*) --------------------------------

  // GET /api/mcp-server/settings
  app.get("/api/mcp-server/settings", async (req: FastifyRequest, reply: FastifyReply) => {
    try {
      const out = await settingsSnapshot(req);
      reply.header("Cache-Control", "no-store");
      writeJSON(reply, 200, out);
    } catch (e) {
      writeErr(reply, 503, "来源白名单读取失败: " + (e as Error).message);
    }
  });

  // PUT /api/mcp-server/settings — partial update of enabled / allowlist / proxies.
  app.put("/api/mcp-server/settings", async (req: FastifyRequest, reply: FastifyReply) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const enabled = typeof b.enabled === "boolean" ? b.enabled : undefined;
    const allowedIPs = Array.isArray(b.allowed_ips) ? b.allowed_ips.map(String) : undefined;
    const trustedProxies = Array.isArray(b.trusted_proxies) ? b.trusted_proxies.map(String) : undefined;
    if (enabled === undefined && allowedIPs === undefined && trustedProxies === undefined) {
      writeErr(reply, 400, "请求格式错误");
      return;
    }
    if (allowedIPs !== undefined || trustedProxies !== undefined) {
      let cfg: McpAccessConfig;
      try {
        cfg = await loadAccess(pool);
      } catch {
        cfg = { allowed_ips: [], trusted_proxies: [] }; // keep a corrupt store replaceable
      }
      if (allowedIPs !== undefined) cfg.allowed_ips = allowedIPs;
      if (trustedProxies !== undefined) cfg.trusted_proxies = trustedProxies;
      let normalized: McpAccessConfig;
      try {
        normalized = normalizeAccessConfig(cfg);
      } catch (e) {
        writeErr(reply, 400, (e as Error).message);
        return;
      }
      try {
        await setSetting(pool, SETTING_MCP_SERVER_ACCESS, JSON.stringify(normalized));
      } catch (e) {
        writeErr(reply, 500, "保存失败: " + (e as Error).message);
        return;
      }
    }
    if (enabled !== undefined) {
      try {
        await setBool(pool, SETTING_MCP_SERVER_ENABLED, enabled);
      } catch (e) {
        writeErr(reply, 500, "保存失败: " + (e as Error).message);
        return;
      }
    }
    const out = await settingsSnapshot(req);
    reply.header("Cache-Control", "no-store");
    writeJSON(reply, 200, out);
  });

  // GET /api/mcp-server/tokens
  app.get("/api/mcp-server/tokens", async (_req: FastifyRequest, reply: FastifyReply) => {
    try {
      const tokens = await listAPITokens(pool);
      reply.header("Cache-Control", "no-store");
      writeJSON(reply, 200, { tokens });
    } catch (e) {
      writeErr(reply, 500, (e as Error).message);
    }
  });

  // POST /api/mcp-server/tokens — create a token (plaintext returned once).
  app.post("/api/mcp-server/tokens", async (req: FastifyRequest, reply: FastifyReply) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const days = typeof b.expires_in_days === "number" ? b.expires_in_days : 0;
    if (days < 0 || days > 3650) {
      writeErr(reply, 400, "有效期必须在 0 到 3650 天之间");
      return;
    }
    const inp: APITokenInput = {
      name: typeof b.name === "string" ? b.name : "",
      scopes: Array.isArray(b.scopes) ? b.scopes.map(String) : [],
      companyIds: Array.isArray(b.company_ids) ? b.company_ids.map((x) => Number(x)) : [],
      maxActiveTasks: typeof b.max_active_tasks === "number" ? b.max_active_tasks : 0,
      maxTasksPerHour: typeof b.max_tasks_per_hour === "number" ? b.max_tasks_per_hour : 0,
      expiresAt: days > 0 ? new Date(Date.now() + days * 86400000) : null,
    };
    let normalized: APITokenInput;
    try {
      normalized = normalizeAPITokenInput(inp);
    } catch (e) {
      writeErr(reply, 400, (e as Error).message);
      return;
    }
    for (const id of normalized.companyIds) {
      const company = await getCompany(pool, id);
      if (!company) {
        writeErr(reply, 400, `企业 #${id} 不存在`);
        return;
      }
    }
    try {
      const { token, plaintext } = await createAPIToken(pool, normalized);
      reply.header("Cache-Control", "no-store");
      writeJSON(reply, 201, { token: plaintext, item: token });
    } catch (e) {
      writeErr(reply, 500, "创建失败: " + (e as Error).message);
    }
  });

  // POST /api/mcp-server/tokens/{id}/revoke
  app.post("/api/mcp-server/tokens/:id/revoke", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id <= 0) {
      writeErr(reply, 400, "令牌 id 无效");
      return;
    }
    try {
      const ok = await revokeAPIToken(pool, id);
      if (!ok) {
        writeErr(reply, 404, "访问令牌不存在");
        return;
      }
      writeJSON(reply, 200, { ok: true });
    } catch (e) {
      writeErr(reply, 500, (e as Error).message);
    }
  });

  // DELETE /api/mcp-server/tokens/{id}
  app.delete("/api/mcp-server/tokens/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id <= 0) {
      writeErr(reply, 400, "令牌 id 无效");
      return;
    }
    try {
      const ok = await deleteAPIToken(pool, id);
      if (!ok) {
        writeErr(reply, 404, "访问令牌不存在");
        return;
      }
      writeJSON(reply, 200, { ok: true });
    } catch (e) {
      writeErr(reply, 500, (e as Error).message);
    }
  });

  // GET /api/mcp-server/audit?token_id=&limit=
  app.get("/api/mcp-server/audit", async (req: FastifyRequest, reply: FastifyReply) => {
    const tokenID = queryInt(req, "token_id", 0);
    const limit = queryInt(req, "limit", 100);
    try {
      const entries = await listMCPAudit(pool, tokenID, limit);
      writeJSON(reply, 200, { entries });
    } catch (e) {
      writeErr(reply, 500, (e as Error).message);
    }
  });
}
