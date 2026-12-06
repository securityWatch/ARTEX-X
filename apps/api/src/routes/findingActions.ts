import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import type { AppConfig } from "../config.js";
import type { Manager } from "../engine/manager.js";
import type { Broadcaster } from "../streaming/broadcaster.js";
import { getFinding, listFindingsForExport, setFindingReportConversationID, type FindingFilter } from "../db/findings.js";
import { getTask } from "../db/tasks.js";
import { getAgentByKey } from "../db/agents.js";
import { ERR_FINDING_ORIGIN_UNAVAILABLE, exploration, type Activity } from "../db/exploration.js";
import { appendConvActivity, createConversation } from "../db/conversations.js";
import { assetsByIds, type Asset } from "../db/assets.js";
import { findingFromDB } from "../dto/finding.js";
import { getFindingTraffic } from "../db/findingTraffic.js";
import { CHAT_UNAVAILABLE_REASON, type ChatRunner } from "../subsystems/chat/runner.js";
import { resolveChatProvider } from "../engine/taskLlm.js";
import {
  buildZip,
  findingFilename,
  findingsCSV,
  findingsMarkdown,
  singleFindingMarkdown,
  type ExportTrafficMap,
  type ZipEntry,
} from "../subsystems/report/findingsExport.js";
import { queryStr, writeErr, writeJSON } from "../http.js";

// Finding action surface (mirrors server/findings_groups.go deepenFinding,
// server/finding_report.go generateFindingReport, server/server.go findingsExport):
// 深化(follow-up intent) / 生成报告(dispatch reporter) / 导出(md-single|md-zip|csv|json).

const MAX_DESCRIPTION_RUNES = 4000;

export interface FindingActionsDeps {
  pool: Db;
  config: AppConfig;
  runner: ChatRunner;
  manager: Manager;
  broadcaster: Broadcaster;
}

function findingIdParam(req: FastifyRequest): number | null {
  const n = Number.parseInt(String((req.params as { id?: string }).id ?? ""), 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function runeLen(s: string): number {
  return Array.from(s).length;
}

function normFilter(v: string): string {
  return v === "all" ? "" : v;
}

function globalFilterFromQuery(req: FastifyRequest): FindingFilter {
  const f: FindingFilter = {};
  const sev = normFilter(queryStr(req, "severity"));
  if (sev) f.severity = sev;
  const status = normFilter(queryStr(req, "status"));
  if (status) f.status = status;
  const vc = normFilter(queryStr(req, "vulnclass"));
  if (vc) f.vulnclass = vc;
  const tid = normFilter(queryStr(req, "task_id"));
  if (tid) f.taskId = tid;
  const q = queryStr(req, "q");
  if (q) f.query = q;
  const sort = queryStr(req, "sort");
  if (sort) f.sort = sort;
  const td = queryStr(req, "time_direction");
  if (td) f.timeDirection = td;
  const from = queryStr(req, "from").trim();
  if (from) f.from = from;
  const to = queryStr(req, "to").trim();
  if (to) f.to = to;
  return f;
}

/** Builds the export traffic map (per-finding proof/verification evidence). */
async function buildTrafficMap(pool: Db, findingIds: number[]): Promise<ExportTrafficMap> {
  const map: ExportTrafficMap = new Map();
  await Promise.all(
    findingIds.map(async (id) => {
      try {
        const ev = await getFindingTraffic(pool, id);
        map.set(id, {
          version: ev.version,
          bindings: ev.bindings.map((b) => ({
            id: b.id,
            role: b.role,
            note: b.note,
            method: b.snapshot.method,
            url: b.snapshot.url,
            status: b.snapshot.status,
          })),
        });
      } catch {
        // a finding with no evidence store row simply has no traffic section
      }
    }),
  );
  return map;
}

function manualReportMessage(
  findingId: number,
  nodeId: number,
  taskId: number | null,
  taskDesc: string,
): string {
  const b: string[] = [];
  b.push(
    "【人工重新生成步骤与报告】这是一个已经登记的漏洞，请补生成该漏洞的结构化复现步骤和完整详细报告；不要创建新的漏洞记录，也不要修改或删除原始证据。",
  );
  b.push(`漏洞记录 ID(finding_id)=${findingId}；探索节点 ID(finding_node_id)=${nodeId}。`);
  if (taskId !== null) b.push(`来源任务 ID=${taskId}；任务描述=${taskDesc || "（无）"}。`);
  b.push("本会话已绑定该漏洞，下列工具无需再传 finding_id，只能读写本漏洞：");
  b.push("1) 调用 get_finding_traffic() 读取已绑定流量证据清单及 version；有绑定时在复现步骤中引用证据编号与用途，空清单不阻止撰写。");
  b.push(`2) 调用 get_task_node_detail(id=${nodeId}) 读取该漏洞节点的完整证据/PoC；必要时读取关联节点。`);
  b.push("3) 只使用实际保存的请求、响应和执行证据，不臆造步骤或数据包；没有绑定流量时如实说明，不虚构请求/响应。");
  b.push("报告必须包含“概述”“影响与危害”“受影响范围”“复现步骤”“根因分析”“修复建议”，复现步骤按“步骤 1、步骤 2 …”完整展开。");
  b.push("最后调用 update_finding_report(report=<Markdown 全文>, evidence_version=<刚读取的 version>) 保存；未读取版本时省略 evidence_version。这是最终产物，不写等于没做。");
  return b.join("\n");
}

export function findingActionRoutes(app: FastifyInstance, deps: FindingActionsDeps): void {
  const { pool, config, runner, manager, broadcaster } = deps;

  // POST /api/exploration/findings/:id/deepen {description} → {task_id,intent_id,state,queued}
  app.post("/api/exploration/findings/:id/deepen", { bodyLimit: 32 * 1024 }, async (req: FastifyRequest, reply: FastifyReply) => {
    const id = findingIdParam(req);
    if (id === null) return writeErr(reply, 400, "bad finding id");
    const body = (req.body ?? {}) as Record<string, unknown>;
    const description = typeof body.description === "string" ? body.description.trim() : "";
    if (description === "") return writeErr(reply, 400, "description is required");
    if (runeLen(description) > MAX_DESCRIPTION_RUNES) {
      return writeErr(reply, 400, `description must be at most ${MAX_DESCRIPTION_RUNES} characters`);
    }
    const f = await getFinding(pool, id);
    if (!f) return writeErr(reply, 404, "finding not found");
    if (f.taskId === null || f.nodeId === null) {
      return writeErr(reply, 409, "finding origin task or node is no longer available");
    }
    const task = await getTask(pool, f.taskId);
    if (!task) return writeErr(reply, 409, "finding origin task is no longer available");

    const store = exploration(pool, task.explorationId);
    let intentId = 0;
    let activity: Activity | null = null;
    try {
      const res = await store.addFindingFollowUpIntent(f.id, f.nodeId, description, {
        worker: "system",
        kind: "text",
        summary: "人工提交漏洞深入利用意图",
        detail: description,
      });
      intentId = res.intentId;
      activity = res.activity;
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (msg === ERR_FINDING_ORIGIN_UNAVAILABLE) {
        return writeErr(reply, 409, "finding origin task or node is no longer available");
      }
      return writeErr(reply, 500, msg);
    }
    if (!activity) return writeErr(reply, 500, "failed to create follow-up intent");
    const queued = false;
    try {
      // Admit the task: relaunch an idle/paused/finished engine, or no-op when it
      // is already running (its engine will pick the open intent up on next poll).
      await manager.start(task.id);
    } catch (e) {
      try {
        await store.discardOpenIntent(intentId);
      } catch {
        /* best-effort rollback */
      }
      return writeErr(reply, 500, e instanceof Error ? e.message : String(e));
    }
    // The audit row committed atomically with the intent; publish that exact row
    // (do not append a second copy) so DB and SSE stay in lockstep.
    broadcaster.publish(String(task.id), activity);
    const node = await store.getNode(intentId);
    const state = node?.state ?? "open";
    return writeJSON(reply, 200, {
      task_id: String(task.id),
      intent_id: String(intentId),
      state,
      queued,
    });
  });

  // POST /api/exploration/findings/:id/generate-report → 202 {queued,agent_key,...}
  app.post("/api/exploration/findings/:id/generate-report", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = findingIdParam(req);
    if (id === null) return writeErr(reply, 400, "bad finding id");
    const f = await getFinding(pool, id);
    if (!f) return writeErr(reply, 404, "finding not found");
    if (f.nodeId === null || f.nodeId <= 0) {
      return writeErr(reply, 409, "漏洞没有可用的探索节点，无法生成复现步骤");
    }
    const reporter = await getAgentByKey(pool, "reporter");
    if (!reporter || !reporter.enabled) {
      return writeErr(reply, 409, "报告 Agent 未启用，请在 Agent 管理中启用 reporter");
    }
    const resolved = await resolveChatProvider(pool, config, null);
    if (!resolved) return writeErr(reply, 503, CHAT_UNAVAILABLE_REASON);

    let taskId: number | null = null;
    let taskDesc = "";
    if (f.taskId !== null) {
      taskId = f.taskId;
      const task = await getTask(pool, taskId);
      if (task) taskDesc = task.description ?? "";
    }
    const conv = await createConversation(pool, "reporter", `漏洞报告 · finding#${f.id}`, null);
    await setFindingReportConversationID(pool, f.id, conv.id);
    const message = manualReportMessage(f.id, f.nodeId, taskId, taskDesc);
    await appendConvActivity(pool, conv.id, {
      worker: "reporter",
      kind: "user",
      summary: `人工生成步骤与报告 · finding#${f.id}`,
      detail: message,
    });
    try {
      await runner.dispatchCommand(conv, message);
    } catch {
      // dispatch failures surface as a step inside the conversation; the row +
      // conversation still exist so the client can inspect it.
    }
    return writeJSON(reply, 202, {
      queued: true,
      agent_key: "reporter",
      finding_id: f.id,
      finding_node_id: f.nodeId,
      conversation_id: conv.id,
    });
  });

  // GET /api/exploration/findings/export?format=&scope=&ids=&<filters>
  app.get("/api/exploration/findings/export", async (req: FastifyRequest, reply: FastifyReply) => {
    const scope = queryStr(req, "scope");
    const format = queryStr(req, "format");
    let ids: number[] = [];
    let filter: FindingFilter = {};
    if (scope === "selected") {
      for (const part of queryStr(req, "ids").split(",")) {
        const t = part.trim();
        if (t === "") continue;
        const n = Number.parseInt(t, 10);
        if (!Number.isFinite(n) || n <= 0) return writeErr(reply, 400, "bad finding id: " + part);
        ids.push(n);
      }
      if (ids.length === 0) return writeErr(reply, 400, "no findings selected");
    } else if (scope === "all") {
      filter = {};
    } else if (scope === "filtered" || scope === "") {
      filter = globalFilterFromQuery(req);
    } else {
      return writeErr(reply, 400, "bad scope: " + scope);
    }

    const rows = await listFindingsForExport(pool, filter, ids);
    const now = new Date();
    const pad = (n: number): string => String(n).padStart(2, "0");
    const stamp = `${now.getFullYear()}${pad(now.getMonth() + 1)}${pad(now.getDate())}-${pad(now.getHours())}${pad(now.getMinutes())}${pad(now.getSeconds())}`;
    const baseName = `findings-${stamp}`;
    const setDownload = (contentType: string, filename: string): void => {
      const ascii = filename.replace(/[^\x20-\x7e]/g, "_");
      reply.header("Content-Type", contentType);
      reply.header(
        "Content-Disposition",
        `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(filename)}`,
      );
    };

    if (format === "md-single") {
      const traffic = await buildTrafficMap(pool, rows.map((r) => r.finding.id));
      setDownload("text/markdown; charset=utf-8", baseName + ".md");
      return reply.send(findingsMarkdown(rows, now, traffic));
    }
    if (format === "md-zip") {
      const traffic = await buildTrafficMap(pool, rows.map((r) => r.finding.id));
      const entries: ZipEntry[] = [];
      const used = new Set<string>();
      for (const row of rows) {
        let name = findingFilename(row);
        if (used.has(name)) name = name.replace(/\.md$/, `_${row.finding.id}.md`);
        used.add(name);
        entries.push({ name, data: Buffer.from(singleFindingMarkdown(row, now, traffic), "utf8") });
      }
      const zip = buildZip(entries, now);
      setDownload("application/zip", baseName + ".zip");
      return reply.send(zip);
    }
    if (format === "csv") {
      const traffic = await buildTrafficMap(pool, rows.map((r) => r.finding.id));
      setDownload("text/csv; charset=utf-8", baseName + ".csv");
      return reply.send(findingsCSV(rows, traffic));
    }
    if (format === "json") {
      const allIds = rows.flatMap((r) => r.finding.assetIds);
      const map = new Map<number, Asset>();
      const uniq = [...new Set(allIds.filter((n) => n > 0))];
      if (uniq.length > 0) for (const a of await assetsByIds(pool, uniq)) map.set(a.id, a);
      const out = rows.map((r) => findingFromDB(r.finding, map));
      setDownload("application/json; charset=utf-8", baseName + ".json");
      return reply.send(JSON.stringify(out, null, 2));
    }
    return writeErr(reply, 400, "bad format: " + format);
  });
}
