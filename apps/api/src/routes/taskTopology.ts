import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import type { AppConfig } from "../config.js";
import { getTask } from "../db/tasks.js";
import { getAgentByKey } from "../db/agents.js";
import { listAssets } from "../db/assets.js";
import { appendConvActivity, createConversation, listConversations } from "../db/conversations.js";
import { assetLabel } from "../dto/finding.js";
import { resolveChatProvider } from "../engine/taskLlm.js";
import { CHAT_UNAVAILABLE_REASON, type ChatRunner } from "../subsystems/chat/runner.js";
import { writeErr, writeJSON } from "../http.js";

// Task topology-mapping surface (mirrors server/task_asset_mapping.go): start a
// visible asset_mapper conversation whose audit trail holds two human-readable
// reports (asset relationships + network topology). The relationship graph itself
// stays sourced directly from the DB; the conversation is the narrative.

export interface TaskTopologyDeps {
  pool: Db;
  config: AppConfig;
  runner: ChatRunner;
}

function taskIdParam(req: FastifyRequest): number | null {
  const n = Number.parseInt(String((req.params as { id?: string }).id ?? ""), 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

const MAPPING_TITLE = (taskId: number): string => `资产与网络梳理 · 任务 #${taskId}`;
const LEGACY_TITLE = (taskId: number): string => `资产梳理 · 任务 #${taskId}`;

function mappingMessage(taskId: number, snapshot: string): string {
  return [
    `请重新梳理任务 #${taskId} 的网络拓扑，并在同一次会话中输出两份相互独立的结果。`,
    "",
    "三层区域是本任务拓扑的硬约束，不是可忽略的排版：",
    "- internet（互联网区）：公网根域、子域名、公共 IP 和外部入口。",
    "- boundary（边界区）：对外暴露的服务、网关、Web 应用或端点；只有存在公开主机/URL 证据时才归入此层。",
    "- internal（内网区）：私有 IP、回环/链路本地地址及其承载的业务应用、端点和数据库。",
    "没有 zone 或证据不足时必须标记“待确认”，不能臆造跨区连接。",
    "",
    "输出必须严格使用下面两个一级标题，不能合并成一份：",
    "## 资产关系结果",
    "- 只根据当前任务真实资产数据，保留资产库中的层级和归属关系。",
    "- 这部分是资产关系图的说明，不要声称本次会话改写了资产关系，也不要补充摘要中没有的资产。",
    "",
    "## 网络拓扑结果",
    "- 只整理互联网入口、边界服务、内网业务三层网络关系，并说明每个节点所属区域。",
    "- 只展示有真实资产证据的连接；数据库节点标注可识别的数据库类型。",
    "",
    "两份结果都只能使用当前任务的真实资产数据；不要探测目标、不要修改资产库，也不要把没有证据的连接描述成已验证通路。",
    "",
    snapshot,
  ].join("\n");
}

export function taskTopologyRoutes(app: FastifyInstance, deps: TaskTopologyDeps): void {
  const { pool, config, runner } = deps;

  // Launches the asset_mapper agent on a task. Both the legacy `/asset-mapping`
  // and current `/topology-mapping` paths drive the SAME agent (verified against
  // the reference: both POSTs return agent_key=asset_mapper and share status).
  async function startMapping(req: FastifyRequest, reply: FastifyReply) {
    const id = taskIdParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const task = await getTask(pool, id);
    if (!task) return writeErr(reply, 404, "task not found");
    const resolved = await resolveChatProvider(pool, config, null);
    if (!resolved) return writeErr(reply, 503, CHAT_UNAVAILABLE_REASON);
    const agent = await getAgentByKey(pool, "asset_mapper");
    if (!agent || !agent.enabled) return writeErr(reply, 503, "网络拓扑梳理 Agent 未启用");

    // Compact asset snapshot so the agent reasons about THIS task's assets, not
    // the global pool, even without extra task-scoped read tools.
    let snapshot = "页面刚读取的任务资产摘要（样本，未列出的节点不要逐一补写）：";
    try {
      const assets = await listAssets(pool, { taskId: id, limit: 60 });
      const counts: Record<string, number> = {};
      const sample = assets.map((a) => {
        counts[a.type] = (counts[a.type] ?? 0) + 1;
        return { type: a.type, label: assetLabel(a), domain: a.domain ?? "", ip: a.ip ?? "", port: a.port ?? 0 };
      });
      snapshot += "\n" + JSON.stringify({ sample_total: sample.length, counts_by_type: counts, node_sample: sample });
    } catch {
      /* snapshot is best-effort */
    }

    const title = MAPPING_TITLE(task.id);
    const message = mappingMessage(task.id, snapshot);
    const conv = await createConversation(pool, "asset_mapper", title, null);
    await appendConvActivity(pool, conv.id, { worker: "asset_mapper", kind: "user", summary: title, detail: message });
    try {
      await runner.dispatchCommand(conv, message);
    } catch {
      // dispatch failure surfaces as a step in the conversation; the row remains.
    }
    return writeJSON(reply, 202, { status: "accepted", agent_key: "asset_mapper", conversation_id: conv.id });
  }

  async function mappingStatus(req: FastifyRequest, reply: FastifyReply) {
    const id = taskIdParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const task = await getTask(pool, id);
    if (!task) return writeErr(reply, 404, "task not found");
    const title = MAPPING_TITLE(task.id);
    const legacy = LEGACY_TITLE(task.id);
    const convs = await listConversations(pool);
    for (const conv of convs) {
      if (conv.agent_key !== "asset_mapper" || (conv.title !== title && conv.title !== legacy)) continue;
      if (runner.isRunning(conv.id)) {
        return writeJSON(reply, 200, { running: true, conversation_id: conv.id });
      }
    }
    return writeJSON(reply, 200, { running: false });
  }

  // POST → 202 {status,agent_key,conversation_id}; legacy asset-mapping alias kept
  // for parity with the reference, which exposes both paths on the same feature.
  app.post("/api/tasks/:id/topology-mapping", startMapping);
  app.post("/api/tasks/:id/asset-mapping", startMapping);

  // GET → {running, conversation_id?}
  app.get("/api/tasks/:id/topology-mapping/status", mappingStatus);
  app.get("/api/tasks/:id/asset-mapping/status", mappingStatus);
}
