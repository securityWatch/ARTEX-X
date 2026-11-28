import type { Pool } from "pg";
import type { CoreTool, ToolResult } from "@artex-x/norma";
import { getTask } from "../../db/tasks.js";
import { getFinding } from "../../db/findings.js";
import { listConstraints } from "../../db/constraints.js";
import { findingRetestForConversation, recordFindingRetestResult } from "../../db/findingRetests.js";

// Conversation-scoped tools for the retester agent (mirrors the two tools in
// server/finding_retests.go: get_finding_retest_context / record_finding_retest_result).
// Both derive the finding + retest from SERVER-owned conversation context; model
// arguments can never redirect a result into a different finding or conversation.

function jsonResult(v: unknown): ToolResult {
  return { content: JSON.stringify(v) };
}
function errResult(content: string): ToolResult {
  return { content, isError: true };
}

/** The two retest tools bound to one conversation id. */
export function findingRetestTools(pool: Pool, conversationId: number): CoreTool[] {
  return [
    {
      name: "get_finding_retest_context",
      description:
        "读取当前复测会话关联的漏洞证据快照、复测状态、补充说明与当前任务约束。无参数，只能读取本会话。",
      inputSchema: { type: "object", properties: {}, required: [] },
      isReadOnly: true,
      call: async (): Promise<ToolResult> => {
        try {
          const r = await findingRetestForConversation(pool, conversationId);
          if (!r) return errResult("当前会话未关联复测记录，请从漏洞详情发起复测");
          let constraints: { id: number; kind: string; text: string }[] = [];
          const f = await getFinding(pool, r.finding_id);
          if (f && f.taskId !== null) {
            const task = await getTask(pool, f.taskId);
            if (task) {
              const cs = await listConstraints(pool, task.explorationId);
              constraints = cs.map((c) => ({ id: c.id, kind: c.kind, text: c.text }));
            }
          }
          return jsonResult({ retest: r, current_constraints: constraints });
        } catch (e) {
          return errResult(e instanceof Error ? e.message : String(e));
        }
      },
    },
    {
      name: "record_finding_retest_result",
      description:
        "为当前复测会话保存唯一结论；原漏洞证据与报告保持不变。会话成功结束且结论为 fixed 时，系统自动将漏洞状态改为已修复；其他结论保留原状态。必须提供本次实际检查的证据，无法确认时写明阻塞原因。",
      inputSchema: {
        type: "object",
        properties: {
          verdict: {
            type: "string",
            enum: ["reproduced", "fixed", "inconclusive"],
            description: "复测结论：仍可复现 / 已修复 / 无法确认",
          },
          summary: { type: "string", description: "本次复测结论摘要" },
          evidence: {
            type: "string",
            description: "Markdown：本次实际步骤、观察、对照、结论依据；无法确认则列出已检查内容和阻塞原因",
          },
        },
        required: ["verdict", "summary", "evidence"],
      },
      call: async (input): Promise<ToolResult> => {
        const o = (input && typeof input === "object" ? input : {}) as Record<string, unknown>;
        const verdict = typeof o.verdict === "string" ? o.verdict : "";
        const summary = typeof o.summary === "string" ? o.summary : "";
        const evidence = typeof o.evidence === "string" ? o.evidence : "";
        try {
          await recordFindingRetestResult(pool, conversationId, verdict, summary, evidence);
          return jsonResult({ saved: true, verdict });
        } catch (e) {
          return errResult(e instanceof Error ? e.message : String(e));
        }
      },
    },
  ];
}
