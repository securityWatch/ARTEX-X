import type { Pool } from "pg";
import type { CoreTool, ToolResult } from "@artex-x/norma";
import { getTask } from "../../db/tasks.js";
import { exploration } from "../../db/exploration.js";
import { findingIdByReportConversation, getFinding, type Finding } from "../../db/findings.js";
import { getFindingTraffic, setFindingReportVersionByNodeID } from "../../db/findingTraffic.js";

// Conversation-scoped tools for the reporter agent (mirrors the worker tools
// update_finding_report / get_finding_traffic / get_task_node_detail in
// server/orchestration.go). The finding is resolved from SERVER-owned
// conversation context (findings.report_conversation_id); model arguments can
// never redirect a read or write into a different finding or conversation.
//
// The elaborate reference reporter prompt instructs the model to pass explicit
// finding_id/node_id handles. Our tools derive those from the conversation and
// simply ignore mismatched ids, so both this manual generate-report flow and the
// (future) automatic report_finding trigger stay scoped to the right finding.

function jsonResult(v: unknown): ToolResult {
  return { content: JSON.stringify(v) };
}
function errResult(content: string): ToolResult {
  return { content, isError: true };
}

/** Resolves the finding bound to this reporter conversation, or null. */
async function conversationFinding(pool: Pool, conversationId: number): Promise<Finding | null> {
  const fid = await findingIdByReportConversation(pool, conversationId);
  if (fid <= 0) return null;
  return getFinding(pool, fid);
}

/** The reporter tools bound to one conversation id. */
export function reporterTools(pool: Pool, conversationId: number): CoreTool[] {
  return [
    {
      name: "get_finding_traffic",
      description:
        "读取本会话正在撰写报告的漏洞已绑定的流量证据清单及证据版本(version)。无参数，只能读取本会话的漏洞。绑定可选，空清单不阻止撰写报告。",
      inputSchema: { type: "object", properties: {}, required: [] },
      isReadOnly: true,
      call: async (): Promise<ToolResult> => {
        try {
          const f = await conversationFinding(pool, conversationId);
          if (!f) return errResult("当前会话未关联漏洞记录，请从漏洞详情重新生成报告");
          const ev = await getFindingTraffic(pool, f.id);
          const bindings = ev.bindings.map((b) => ({
            id: b.id,
            role: b.role,
            note: b.note,
            method: b.snapshot.method,
            url: b.snapshot.url,
            status: b.snapshot.status,
          }));
          return jsonResult({ finding_id: f.id, version: ev.version, bindings });
        } catch (e) {
          return errResult(e instanceof Error ? e.message : String(e));
        }
      },
    },
    {
      name: "get_task_node_detail",
      description:
        "读取本漏洞所在探索图中某个节点的完整内容(摘要 + 详情/证据/PoC)。id 为探索节点 id；只能读取本漏洞所在任务的探索图。写报告前用它取完整证据。",
      inputSchema: {
        type: "object",
        properties: {
          task_id: { type: "string", description: "任务 id(可省略，系统以本漏洞所属任务为准)" },
          id: { type: "integer", description: "探索图节点 id" },
        },
        required: ["id"],
      },
      isReadOnly: true,
      call: async (input): Promise<ToolResult> => {
        try {
          const o = (input && typeof input === "object" ? input : {}) as Record<string, unknown>;
          const nodeId = Number.parseInt(String(o.id ?? ""), 10);
          if (!Number.isFinite(nodeId) || nodeId <= 0) return errResult("id 无效");
          const f = await conversationFinding(pool, conversationId);
          if (!f) return errResult("当前会话未关联漏洞记录");
          if (f.taskId === null) return errResult("该漏洞没有所属任务，无法读取探索图");
          const task = await getTask(pool, f.taskId);
          if (!task) return errResult("漏洞所属任务已不存在");
          const node = await exploration(pool, task.explorationId).getNode(nodeId);
          if (!node) return errResult(`未找到节点 ${nodeId}`);
          return jsonResult({ id: node.id, kind: node.kind, state: node.state, payload: node.payload });
        } catch (e) {
          return errResult(e instanceof Error ? e.message : String(e));
        }
      },
    },
    {
      name: "update_finding_report",
      description:
        "为本次会话的漏洞写入/更新【详细报告】(Markdown 全文，整段覆盖旧内容)。无参数 finding_id——系统以本会话关联的漏洞为准。evidence_version 传 get_finding_traffic 返回的 version 以避免覆盖新的证据变更；未读取版本时省略。这是最终产物，不写等于没做。",
      inputSchema: {
        type: "object",
        properties: {
          report: { type: "string", description: "详细报告全文，Markdown 格式" },
          evidence_version: { type: "integer", description: "get_finding_traffic 返回的 version" },
        },
        required: ["report"],
      },
      call: async (input): Promise<ToolResult> => {
        const o = (input && typeof input === "object" ? input : {}) as Record<string, unknown>;
        const report = typeof o.report === "string" ? o.report : "";
        if (report.trim() === "") return errResult("report 不能为空");
        let version: number | null = null;
        const vr = o.evidence_version;
        if (typeof vr === "number" && Number.isFinite(vr)) version = vr;
        else if (typeof vr === "string" && vr.trim() !== "") {
          const n = Number.parseInt(vr, 10);
          if (Number.isFinite(n)) version = n;
        }
        try {
          const f = await conversationFinding(pool, conversationId);
          if (!f) return errResult("当前会话未关联漏洞记录，请从漏洞详情重新生成报告");
          if (f.nodeId === null || f.nodeId <= 0) return errResult("该漏洞没有可用的探索节点，无法保存报告");
          const n = await setFindingReportVersionByNodeID(pool, f.nodeId, report, version);
          if (n === 0) return errResult("未找到对应漏洞记录，请先用 report_finding 登记");
          return jsonResult({ saved: true, node_id: f.nodeId, chars: report.length });
        } catch (e) {
          return errResult(e instanceof Error ? e.message : String(e));
        }
      },
    },
  ];
}
