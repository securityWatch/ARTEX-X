import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import type { AppConfig } from "../config.js";
import { getFinding } from "../db/findings.js";
import { getAgentByKey } from "../db/agents.js";
import { getTool } from "../db/tools.js";
import { getConversation } from "../db/conversations.js";
import {
  FindingRetestAgentKey,
  createFindingRetest,
  findingRetestInitialMessage,
  listActiveFindingRetests,
  listFindingRetests,
} from "../db/findingRetests.js";
import { resolveChatProvider } from "../engine/taskLlm.js";
import { CHAT_UNAVAILABLE_REASON, type ChatRunner } from "../subsystems/chat/runner.js";
import { writeErr, writeJSON } from "../http.js";

// Finding-retest surface (mirrors server/finding_retests.go): list active +
// per-finding history, and start a retest. Starting snapshots the source, creates
// a dedicated "retester" conversation, persists the opening message, and
// dispatches one agent turn that re-verifies the finding and saves a verdict.

const RETEST_TOOLS = ["get_finding_retest_context", "record_finding_retest_result"];
const MAX_NOTES_RUNES = 4000;

interface FindingRetestRoutesDeps {
  pool: Db;
  config: AppConfig;
  runner: ChatRunner;
}

export function findingRetestRoutes(app: FastifyInstance, deps: FindingRetestRoutesDeps): void {
  const { pool, config, runner } = deps;

  // GET /api/exploration/findings/retests/active → {retests}
  app.get("/api/exploration/findings/retests/active", async (_req: FastifyRequest, reply: FastifyReply) => {
    const items = await listActiveFindingRetests(pool);
    reply.header("Cache-Control", "no-store");
    writeJSON(reply, 200, { retests: items });
  });

  // GET /api/exploration/findings/:id/retests → {retests}
  app.get("/api/exploration/findings/:id/retests", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = Number.parseInt(String((req.params as { id?: string }).id ?? ""), 10);
    if (!Number.isFinite(id) || id <= 0) {
      writeErr(reply, 400, "bad finding id");
      return;
    }
    const f = await getFinding(pool, id);
    if (!f) {
      writeErr(reply, 404, "finding not found");
      return;
    }
    const items = await listFindingRetests(pool, id);
    reply.header("Cache-Control", "no-store");
    writeJSON(reply, 200, { retests: items });
  });

  // POST /api/exploration/findings/:id/retests {notes} → {retest, created}
  app.post("/api/exploration/findings/:id/retests", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = Number.parseInt(String((req.params as { id?: string }).id ?? ""), 10);
    if (!Number.isFinite(id) || id <= 0) {
      writeErr(reply, 400, "bad finding id");
      return;
    }
    const b = (req.body ?? {}) as Record<string, unknown>;
    const notes = typeof b.notes === "string" ? b.notes.trim() : "";
    if (Array.from(notes).length > MAX_NOTES_RUNES) {
      writeErr(reply, 400, `复测补充说明最多 ${MAX_NOTES_RUNES} 个字符`);
      return;
    }
    const f = await getFinding(pool, id);
    if (!f) {
      writeErr(reply, 404, "finding not found");
      return;
    }
    // The retester agent + its two tools must be present, enabled, and bound.
    const agent = await getAgentByKey(pool, FindingRetestAgentKey);
    if (!agent || !agent.enabled) {
      writeErr(reply, 409, "漏洞复测 Agent 不存在或未启用，请在 Agent 管理中配置 retester");
      return;
    }
    for (const key of RETEST_TOOLS) {
      const t = await getTool(pool, key);
      if (!t || !t.enabled || !t.agents.includes(agent.key)) {
        writeErr(reply, 409, "请为复测 Agent 启用并绑定工具：" + key);
        return;
      }
    }
    const resolved = await resolveChatProvider(pool, config, null);
    if (!resolved) {
      writeErr(reply, 503, CHAT_UNAVAILABLE_REASON);
      return;
    }

    let res;
    try {
      res = await createFindingRetest(pool, id, notes);
    } catch (e) {
      writeErr(reply, 500, (e as Error).message);
      return;
    }
    if (res === null) {
      writeErr(reply, 404, "finding not found");
      return;
    }
    if (res.created) {
      const conv = await getConversation(pool, res.conversationId);
      if (conv) {
        try {
          await runner.dispatchRetest(conv, findingRetestInitialMessage(res.retest));
        } catch {
          // dispatch failures surface as a failed retest step in the conversation;
          // the row + conversation still exist so the client can inspect it.
        }
      }
    }
    writeJSON(reply, res.created ? 202 : 200, { retest: res.retest, created: res.created });
  });
}
