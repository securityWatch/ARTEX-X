import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Pool } from "pg";
import {
  API_SCOPE_READ,
  API_SCOPE_TASK_CONTROL,
  API_SCOPE_TASK_CREATE,
  SETTING_MCP_SERVER_ACCESS,
  SETTING_MCP_SERVER_ENABLED,
  authenticateAPIToken,
  insertMCPAudit,
  type APIToken,
} from "../db/apiTokens.js";
import { getBool, getSetting } from "../db/settings.js";
import { normalizeAccessConfig, resolveAccess } from "../subsystems/mcp/access.js";
import { getTask, listTasks, createTaskWithExploration, setPaused, type Task } from "../db/tasks.js";
import { taskDTO } from "../dto/task.js";
import { getFinding, listFindings } from "../db/findings.js";
import { tokenResultTotal } from "../db/exploration.js";
import { query, queryOne, exec, toNum } from "../db/query.js";
import type { Manager } from "../engine/manager.js";

/**
 * MCP Server mode (Streamable HTTP JSON-RPC, stateless).
 *
 * `/mcp` is disabled by default. When enabled it requires a long-lived
 * `artex-x_mcp_` API token plus the configured source allowlist. Tool
 * permissions (read / task:create / task:control) are enforced per token, and
 * company restrictions are applied before any task is returned or controlled.
 */

interface McpDeps {
  pool: Pool;
  manager: Manager;
}

interface RpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

interface ToolContext {
  pool: Pool;
  manager: Manager;
  token: APIToken;
}

interface McpTool {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  scope: string;
  call: (args: Record<string, unknown>, ctx: ToolContext) => Promise<unknown>;
}

class ToolError extends Error {}

const str = (description: string) => ({ type: "string", description });
const intp = (description: string) => ({ type: "integer", description });
const obj = (properties: Record<string, unknown>, required: string[] = []) => ({
  type: "object",
  properties,
  required,
});

function n(v: unknown): number | null {
  if (v === null || v === undefined || v === "") return null;
  const out = typeof v === "number" ? v : Number(v);
  return Number.isFinite(out) ? out : null;
}

function taskVisible(token: APIToken, task: Task): boolean {
  if (token.company_ids.length === 0) return true;
  return task.companyId !== null && token.company_ids.includes(task.companyId);
}

async function allowedTaskIDs(pool: Pool, token: APIToken): Promise<number[] | null> {
  if (token.company_ids.length === 0) return null; // unrestricted
  const rows = await query<{ id: string }>(
    pool,
    `SELECT id FROM tasks WHERE deleted_at IS NULL AND company_id = ANY($1::bigint[])`,
    [token.company_ids],
  );
  return rows.map((r) => toNum(r.id));
}

async function activeTaskCount(pool: Pool, tokenID: number): Promise<number> {
  const row = await queryOne<{ c: string }>(
    pool,
    `SELECT count(*) AS c
       FROM api_token_tasks at
       JOIN tasks t ON t.id=at.task_id
      WHERE at.token_id=$1 AND t.deleted_at IS NULL
        AND t.status NOT IN ('done','failed','timeout')`,
    [tokenID],
  );
  return toNum(row?.c);
}

async function hourlyTaskCount(pool: Pool, tokenID: number): Promise<number> {
  const row = await queryOne<{ c: string }>(
    pool,
    `SELECT count(*) AS c FROM api_token_tasks
      WHERE token_id=$1 AND created_at > now() - interval '1 hour'`,
    [tokenID],
  );
  return toNum(row?.c);
}

function tools(): McpTool[] {
  return [
    {
      name: "list_tasks",
      description: "查询 artex-x 任务列表；可按状态过滤。只返回当前 token 允许企业范围内的任务。",
      scope: API_SCOPE_READ,
      inputSchema: obj({
        limit: intp("返回条数，默认 50，最大 200"),
        status: str("可选状态：created/running/paused/queued/done/failed/timeout"),
      }),
      async call(args, ctx) {
        const limit = Math.min(200, Math.max(1, Math.trunc(n(args.limit) ?? 50)));
        const status = typeof args.status === "string" ? args.status : undefined;
        const rows = await listTasks(ctx.pool, { limit: 500, status: status as Task["status"] | undefined });
        const visible = rows.filter((t) => taskVisible(ctx.token, t)).slice(0, limit);
        return { tasks: visible.map((t) => taskDTO(t)) };
      },
    },
    {
      name: "get_task",
      description: "读取单个任务的状态、目标、token 用量与目标判定进展。",
      scope: API_SCOPE_READ,
      inputSchema: obj({ task_id: intp("任务 ID") }, ["task_id"]),
      async call(args, ctx) {
        const id = n(args.task_id);
        if (!id) throw new ToolError("task_id 必填");
        const t = await getTask(ctx.pool, id);
        if (!t || !taskVisible(ctx.token, t)) throw new ToolError("task not found");
        const tokens = await tokenResultTotal(ctx.pool, t.explorationId);
        return { task: taskDTO(t, tokens) };
      },
    },
    {
      name: "list_findings",
      description: "查询 findings；支持按任务、漏洞状态和严重度过滤。只返回授权任务范围内的结果。",
      scope: API_SCOPE_READ,
      inputSchema: obj({
        task_id: intp("可选任务 ID"),
        severity: str("可选严重度"),
        status: str("可选处置状态"),
        limit: intp("返回条数，默认 50，最大 200"),
        offset: intp("偏移量，默认 0"),
      }),
      async call(args, ctx) {
        const limit = Math.min(200, Math.max(1, Math.trunc(n(args.limit) ?? 50)));
        const offset = Math.max(0, Math.trunc(n(args.offset) ?? 0));
        const taskId = n(args.task_id) ?? undefined;
        const allowed = await allowedTaskIDs(ctx.pool, ctx.token);
        if (taskId !== undefined && allowed !== null && !allowed.includes(taskId)) throw new ToolError("task not found");
        const filter: Parameters<typeof listFindings>[1] = {
          taskId,
          severity: typeof args.severity === "string" ? args.severity : undefined,
          status: typeof args.status === "string" ? args.status : undefined,
          limit,
          offset,
        };
        if (allowed !== null && taskId === undefined) filter.taskIds = allowed;
        const rows = await listFindings(ctx.pool, filter);
        return { findings: rows };
      },
    },
    {
      name: "get_finding",
      description: "读取单个 finding 的完整信息，包括证据验证状态和 poe_level。",
      scope: API_SCOPE_READ,
      inputSchema: obj({ finding_id: intp("Finding ID") }, ["finding_id"]),
      async call(args, ctx) {
        const id = n(args.finding_id);
        if (!id) throw new ToolError("finding_id 必填");
        const f = await getFinding(ctx.pool, id);
        if (!f) throw new ToolError("finding not found");
        if (f.taskId !== null) {
          const t = await getTask(ctx.pool, f.taskId);
          if (!t || !taskVisible(ctx.token, t)) throw new ToolError("finding not found");
        } else if (ctx.token.company_ids.length > 0) {
          throw new ToolError("finding not found");
        }
        return { finding: f };
      },
    },
    {
      name: "create_task",
      description:
        "创建一个 root 任务并自动启动。需要 task:create scope；公司限制类 token 必须传 company_id。支持 timeout、worker_count 和预算字段。",
      scope: API_SCOPE_TASK_CREATE,
      inputSchema: obj(
        {
          name: str("任务名称"),
          description: str("任务描述（缺省使用 goal）"),
          goal: str("任务目标"),
          company_id: intp("可选企业 ID；受限 token 必填且在授权企业内"),
          timeout_seconds: intp("实际耗时上限秒，0=默认"),
          worker_count: intp("并发 worker 数，0=默认"),
          budget_tokens: intp("任务 token 预算，0=默认"),
          budget_turns: intp("任务 turn 预算，0=默认"),
          intent_budget_tokens: intp("单意图 token 预算，0=默认"),
          intent_budget_turns: intp("单意图 turn 预算，0=默认"),
        },
        ["goal"],
      ),
      async call(args, ctx) {
        const goal = typeof args.goal === "string" ? args.goal.trim() : "";
        if (!goal) throw new ToolError("goal 必填");
        const companyId = n(args.company_id);
        if (ctx.token.company_ids.length > 0) {
          if (companyId === null || !ctx.token.company_ids.includes(companyId)) {
            throw new ToolError("company_id 必须是该 token 授权的企业");
          }
        }
        if (ctx.token.max_active_tasks > 0 && (await activeTaskCount(ctx.pool, ctx.token.id)) >= ctx.token.max_active_tasks) {
          throw new ToolError("token 并发任务数已达上限");
        }
        if (ctx.token.max_tasks_per_hour > 0 && (await hourlyTaskCount(ctx.pool, ctx.token.id)) >= ctx.token.max_tasks_per_hour) {
          throw new ToolError("token 每小时建任务数已达上限");
        }
        const description = typeof args.description === "string" && args.description.trim() ? args.description : goal;
        const task = await createTaskWithExploration(ctx.pool, {
          name: typeof args.name === "string" ? args.name : "",
          description,
          goal,
          companyId: companyId,
          timeoutSeconds: Math.max(0, Math.trunc(n(args.timeout_seconds) ?? 0)),
          workerCount: Math.max(0, Math.trunc(n(args.worker_count) ?? 0)),
          budgetTokens: Math.max(0, Math.trunc(n(args.budget_tokens) ?? 0)),
          budgetTurns: Math.max(0, Math.trunc(n(args.budget_turns) ?? 0)),
          intentBudgetTokens: Math.max(0, Math.trunc(n(args.intent_budget_tokens) ?? 0)),
          intentBudgetTurns: Math.max(0, Math.trunc(n(args.intent_budget_turns) ?? 0)),
        });
        await exec(
          ctx.pool,
          `INSERT INTO api_token_tasks(token_id, task_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`,
          [ctx.token.id, task.id],
        );
        let started = false;
        try {
          started = await ctx.manager.start(task.id);
        } catch {
          started = false;
        }
        return { task: taskDTO(task), started };
      },
    },
    {
      name: "pause_task",
      description: "暂停正在运行的任务（task:control）。",
      scope: API_SCOPE_TASK_CONTROL,
      inputSchema: obj({ task_id: intp("任务 ID") }, ["task_id"]),
      async call(args, ctx) {
        const id = n(args.task_id);
        if (!id) throw new ToolError("task_id 必填");
        const t = await getTask(ctx.pool, id);
        if (!t || !taskVisible(ctx.token, t)) throw new ToolError("task not found");
        await setPaused(ctx.pool, id, true, "");
        const stopped = ctx.manager.isRunning(id) ? ctx.manager.pause(id) : false;
        return { ok: stopped, paused: true, id: String(id) };
      },
    },
    {
      name: "resume_task",
      description: "恢复暂停的任务（task:control）。",
      scope: API_SCOPE_TASK_CONTROL,
      inputSchema: obj({ task_id: intp("任务 ID") }, ["task_id"]),
      async call(args, ctx) {
        const id = n(args.task_id);
        if (!id) throw new ToolError("task_id 必填");
        const t = await getTask(ctx.pool, id);
        if (!t || !taskVisible(ctx.token, t)) throw new ToolError("task not found");
        await setPaused(ctx.pool, id, false, "");
        const started = await ctx.manager.resume(id);
        return { ok: started, status: started ? "running" : "not_started", id: String(id) };
      },
    },
    {
      name: "stop_task",
      description: "停止正在运行的任务（task:control）。",
      scope: API_SCOPE_TASK_CONTROL,
      inputSchema: obj({ task_id: intp("任务 ID") }, ["task_id"]),
      async call(args, ctx) {
        const id = n(args.task_id);
        if (!id) throw new ToolError("task_id 必填");
        const t = await getTask(ctx.pool, id);
        if (!t || !taskVisible(ctx.token, t)) throw new ToolError("task not found");
        const ok = ctx.manager.requestStop(id, "stopped via MCP");
        return { ok, id: String(id) };
      },
    },
  ];
}

function toolByName(name: string): McpTool | undefined {
  return tools().find((t) => t.name === name);
}

function rpcResult(id: RpcRequest["id"], result: unknown): Record<string, unknown> {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function rpcError(id: RpcRequest["id"], code: number, message: string): Record<string, unknown> {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

function toolContent(value: unknown, isError = false): Record<string, unknown> {
  const text = typeof value === "string" ? value : JSON.stringify(value, null, 2);
  return { content: [{ type: "text", text }], isError };
}

async function handleRequest(
  req: RpcRequest,
  ctx: ToolContext,
  protocolVersion: string,
  remoteAddr: string,
): Promise<Record<string, unknown> | null> {
  const isNotification = !Object.prototype.hasOwnProperty.call(req, "id");
  if (req.jsonrpc !== "2.0" || typeof req.method !== "string") {
    return rpcError(req.id, -32600, "Invalid Request");
  }
  if (req.method === "initialize") {
    if (isNotification) return null;
    return rpcResult(req.id, {
      protocolVersion,
      capabilities: { tools: { listChanged: false } },
      serverInfo: { name: "artex-x", version: "0.1.0" },
      instructions:
        "Use artex-x tools to inspect tasks/findings and, when your API token has task:create or task:control, manage tasks. Agent request policy and scope checks still apply.",
    });
  }
  if (req.method.startsWith("notifications/")) return null;
  if (req.method === "ping") return isNotification ? null : rpcResult(req.id, {});
  if (req.method === "tools/list") {
    const allowed = tools().filter((t) => ctx.token.scopes.includes(t.scope));
    return rpcResult(req.id, {
      tools: allowed.map((t) => ({ name: t.name, description: t.description, inputSchema: t.inputSchema })),
    });
  }
  if (req.method === "tools/call") {
    const params = req.params ?? {};
    const name = typeof params.name === "string" ? params.name : "";
    const args = params.arguments && typeof params.arguments === "object" ? (params.arguments as Record<string, unknown>) : {};
    const tool = toolByName(name);
    const started = Date.now();
    if (!tool) return rpcError(req.id, -32602, `Unknown tool: ${name}`);
    if (!ctx.token.scopes.includes(tool.scope)) {
      return rpcResult(req.id, toolContent(`permission denied: token lacks scope ${tool.scope}`, true));
    }
    let ok = false;
    let outcome: unknown;
    try {
      outcome = await tool.call(args, ctx);
      ok = true;
    } catch (err) {
      outcome = err instanceof Error ? err.message : String(err);
    }
    const content = toolContent(outcome, !ok);
    try {
      await insertMCPAudit(ctx.pool, {
        token_id: ctx.token.id,
        token_name: ctx.token.name,
        tool: name,
        args: JSON.stringify(args).slice(0, 4000),
        ok,
        result: JSON.stringify(content).slice(0, 4000),
        remote_addr: remoteAddr,
        duration_ms: Date.now() - started,
      });
    } catch {
      /* audit must never break a tool call */
    }
    return rpcResult(req.id, content);
  }
  return isNotification ? null : rpcError(req.id, -32601, `Method not found: ${req.method}`);
}

async function loadAccess(pool: Pool): Promise<{ allowed_ips: string[]; trusted_proxies: string[] }> {
  const raw = await getSetting(pool, SETTING_MCP_SERVER_ACCESS);
  if (!raw || raw.trim() === "") return { allowed_ips: [], trusted_proxies: [] };
  const parsed = JSON.parse(raw) as Partial<{ allowed_ips: string[]; trusted_proxies: string[] }>;
  return normalizeAccessConfig({
    allowed_ips: Array.isArray(parsed.allowed_ips) ? parsed.allowed_ips.map(String) : [],
    trusted_proxies: Array.isArray(parsed.trusted_proxies) ? parsed.trusted_proxies.map(String) : [],
  });
}

export function mcpServerRoutes(app: FastifyInstance, deps: McpDeps): void {
  app.post("/mcp", async (req: FastifyRequest, reply: FastifyReply) => {
    reply.header("Cache-Control", "no-store");
    let enabled = false;
    try {
      enabled = await getBool(deps.pool, SETTING_MCP_SERVER_ENABLED, false);
    } catch {
      enabled = false;
    }
    if (!enabled) return reply.code(404).send({ error: "mcp_server_disabled" });

    try {
      const access = await loadAccess(deps.pool);
      if (!resolveAccess(req, access).allowed) return reply.code(403).send({ error: "mcp_source_not_allowed" });
    } catch (err) {
      return reply.code(500).send({ error: "mcp_access_config_error", message: String((err as Error).message) });
    }

    const auth = req.headers.authorization ?? "";
    if (!auth.startsWith("Bearer ")) {
      reply.header("WWW-Authenticate", "Bearer");
      return reply.code(401).send({ error: "mcp_token_required" });
    }
    let token: APIToken | null = null;
    try {
      token = await authenticateAPIToken(deps.pool, auth.slice("Bearer ".length));
    } catch {
      token = null;
    }
    if (!token) return reply.code(401).send({ error: "mcp_token_invalid" });

    const body = req.body;
    const requests: RpcRequest[] = Array.isArray(body) ? (body as RpcRequest[]) : body && typeof body === "object" ? [body as RpcRequest] : [];
    if (requests.length === 0) return reply.code(400).send(rpcError(null, -32600, "Invalid Request"));
    const protocolVersion =
      typeof (req.headers["mcp-protocol-version"] as string | undefined) === "string" && req.headers["mcp-protocol-version"]
        ? String(req.headers["mcp-protocol-version"])
        : "2025-03-26";
    const ctx: ToolContext = { pool: deps.pool, manager: deps.manager, token };
    const responses: Record<string, unknown>[] = [];
    for (const one of requests) {
      try {
        const r = await handleRequest(one ?? {}, ctx, protocolVersion, req.ip);
        if (r) responses.push(r);
      } catch (err) {
        responses.push(rpcError(one?.id, -32603, err instanceof Error ? err.message : String(err)));
      }
    }
    if (responses.length === 0) return reply.code(202).send();
    reply.header("Mcp-Protocol-Version", protocolVersion);
    return reply.code(200).send(Array.isArray(body) ? responses : responses[0]);
  });

  app.get("/mcp", async (_req, reply) => {
    return reply.code(405).header("Allow", "POST").send({ error: "mcp_get_stream_not_supported" });
  });

  app.delete("/mcp", async (_req, reply) => reply.code(204).send());
}
