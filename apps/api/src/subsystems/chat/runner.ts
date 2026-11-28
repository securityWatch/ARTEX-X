import { mkdirSync } from "node:fs";
import * as nodePath from "node:path";
import type { Pool } from "pg";
import { Session, builtinTools } from "@artex-x/norma";
import type { AppConfig } from "../../config.js";
import { captureRun, type Emit } from "../../agent/capture.js";
import { DEFAULT_ASSISTANT_PROMPT } from "../../agent/defaults.js";
import { currentPrompt, getAgentByKey } from "../../db/agents.js";
import {
  appendConvActivity,
  renameConversation,
  touchConversation,
  type Conversation,
} from "../../db/conversations.js";
import { resolveChatProvider, type ResolvedLlm } from "../../engine/taskLlm.js";
import {
  FindingRetestAgentKey,
  failPendingRetestForConversation,
  findingRetestForConversation,
  finishFindingRetest,
  startFindingRetest,
} from "../../db/findingRetests.js";
import { findingRetestTools } from "./retestTools.js";
import { reporterTools } from "./reporterTools.js";

// ChatRunner runs ONE turn of a standalone chat conversation (ported from
// agent/chat.go ChatAgent): a generic, task-independent assistant using the SDK
// built-in tools (bash/read/write/edit/ls/glob/grep), the agent's DB-managed
// prompt, and per-conversation history. Steps stream into conversation_activities
// (polled by the client). One in-flight turn per conversation, tracked in memory.

export interface ChatAttachment {
  name: string;
  path: string;
  size: number;
  abs?: string;
}

export type SendStatus = "accepted" | "busy" | "unavailable";

export interface SendResult {
  status: SendStatus;
  reason?: string;
}

interface SessionEntry {
  session: Session;
  providerKey: string;
}

/** Chinese message surfaced as 503 when no LLM profile can be resolved. */
export const CHAT_UNAVAILABLE_REASON = "未配置可用的 LLM 模型，请先在系统设置中配置 LLM 档案";

function chatWorkDirSpec(workDir: string): string {
  return `\n\n**文件输出规约**：需要写文件时，一律写到工作目录 ${workDir}（这是默认 CWD，相对路径即落在这里，也可用该绝对路径）——不要写 /tmp 或其他绝对路径。`;
}

function sessionWorkDir(config: AppConfig, convId: number): string {
  return nodePath.join(config.dataDir, "sessions", `conv-${convId}`);
}

/** Single-line, length-capped preview (shared with persisted summaries). */
export function firstLine(s: string, max: number): string {
  s = s.trim();
  const nl = s.search(/[\r\n]/);
  if (nl >= 0) s = s.slice(0, nl);
  const r = Array.from(s);
  return r.length > max ? r.slice(0, max).join("") + "…" : s;
}

export class ChatRunner {
  private readonly busy = new Set<number>();
  private readonly controllers = new Map<number, AbortController>();
  private readonly sessions = new Map<number, SessionEntry>();

  constructor(
    private readonly pool: Pool,
    private readonly config: AppConfig,
  ) {}

  isRunning(id: number): boolean {
    return this.busy.has(id);
  }

  /**
   * Persists the human turn and launches the agent turn in the background. The
   * busy marker is claimed before any write, so a concurrent send is rejected.
   * Mention expansion is done by the caller (it may reject before claiming).
   */
  async send(
    conv: Conversation,
    agentMessage: string,
    displayMessage: string,
    attachments: ChatAttachment[],
  ): Promise<SendResult> {
    if (this.busy.has(conv.id)) return { status: "busy" };

    const agent = await getAgentByKey(this.pool, conv.agent_key);
    const profileId = conv.llm_profile_id ?? agent?.llmProfileId ?? null;
    const resolved = await resolveChatProvider(this.pool, this.config, profileId);
    if (!resolved) return { status: "unavailable", reason: CHAT_UNAVAILABLE_REASON };

    const controller = new AbortController();
    this.busy.add(conv.id);
    this.controllers.set(conv.id, controller);

    try {
      const ua: { kind: string; worker: string; summary: string; detail: string } = {
        worker: conv.agent_key,
        kind: "user",
        summary: firstLine(displayMessage, 200),
        detail: displayMessage,
      };
      if (attachments.length > 0) {
        ua.detail = JSON.stringify({ text: displayMessage, attachments });
      }
      await appendConvActivity(this.pool, conv.id, ua);
      if (conv.title === "" || conv.title === "新对话") {
        let title = firstLine(displayMessage, 40);
        if (title === "") title = "附件消息";
        await renameConversation(this.pool, conv.id, title);
      }
      await touchConversation(this.pool, conv.id);
    } catch (e) {
      this.busy.delete(conv.id);
      this.controllers.delete(conv.id);
      throw e;
    }

    const workDir = sessionWorkDir(this.config, conv.id);
    const systemPrompt = await this.buildSystem(conv.agent_key, workDir);
    const maxTurns = agent && agent.maxTurns > 0 ? agent.maxTurns : 100;
    void this.runTurn(conv, agentMessage, systemPrompt, resolved, controller, workDir, maxTurns);
    return { status: "accepted" };
  }

  /**
   * Launches ONE retest turn for a freshly created retest conversation. Unlike
   * send() it does NOT persist a user step or auto-title: createFindingRetest
   * already wrote the opening user message and title in the same transaction.
   * Settlement (pending→running→completed/failed/stopped) mirrors the reference
   * runConversationTurn's retester branch.
   */
  async dispatchRetest(conv: Conversation, initialMessage: string): Promise<SendResult> {
    if (this.busy.has(conv.id)) return { status: "busy" };
    const agent = await getAgentByKey(this.pool, conv.agent_key);
    const profileId = conv.llm_profile_id ?? agent?.llmProfileId ?? null;
    const resolved = await resolveChatProvider(this.pool, this.config, profileId);
    if (!resolved) return { status: "unavailable", reason: CHAT_UNAVAILABLE_REASON };

    const controller = new AbortController();
    this.busy.add(conv.id);
    this.controllers.set(conv.id, controller);
    const workDir = sessionWorkDir(this.config, conv.id);
    const maxTurns = agent && agent.maxTurns > 0 ? agent.maxTurns : 100;
    try {
      const systemPrompt = await this.buildSystem(conv.agent_key, workDir);
      void this.runRetestTurn(conv, initialMessage, systemPrompt, resolved, controller, workDir, maxTurns);
    } catch (e) {
      this.busy.delete(conv.id);
      this.controllers.delete(conv.id);
      throw e;
    }
    return { status: "accepted" };
  }

  /**
   * Launches ONE server-initiated agent turn on an existing conversation, like
   * dispatchRetest but with NO retest settlement and NO user/title write — the
   * caller has already persisted whatever opening user message + title it wants
   * (topology mapping, manual report generation). Reuses the standard runTurn
   * pipeline (busy marker, capture, touch). Mirrors the reference
   * StartTriggeredRunWithConversation / runConversation entry points.
   */
  async dispatchCommand(conv: Conversation, agentMessage: string): Promise<SendResult> {
    if (this.busy.has(conv.id)) return { status: "busy" };
    const agent = await getAgentByKey(this.pool, conv.agent_key);
    const profileId = conv.llm_profile_id ?? agent?.llmProfileId ?? null;
    const resolved = await resolveChatProvider(this.pool, this.config, profileId);
    if (!resolved) return { status: "unavailable", reason: CHAT_UNAVAILABLE_REASON };

    const controller = new AbortController();
    this.busy.add(conv.id);
    this.controllers.set(conv.id, controller);
    const workDir = sessionWorkDir(this.config, conv.id);
    const maxTurns = agent && agent.maxTurns > 0 ? agent.maxTurns : 100;
    try {
      const systemPrompt = await this.buildSystem(conv.agent_key, workDir);
      void this.runTurn(conv, agentMessage, systemPrompt, resolved, controller, workDir, maxTurns);
    } catch (e) {
      this.busy.delete(conv.id);
      this.controllers.delete(conv.id);
      throw e;
    }
    return { status: "accepted" };
  }

  /** Aborts the in-flight turn for a conversation. */
  stop(id: number): "idle" | "stopping" {
    const c = this.controllers.get(id);
    if (!c) return "idle";
    c.abort();
    return "stopping";
  }

  private getSession(
    convId: number,
    resolved: ResolvedLlm,
    systemPrompt: string,
    workDir: string,
    maxTurns: number,
    agentKey: string,
  ): Session {
    const key = `${resolved.profileId ?? "env"}:${resolved.model}`;
    const existing = this.sessions.get(convId);
    if (existing && existing.providerKey === key) return existing.session;
    try {
      mkdirSync(workDir, { recursive: true });
    } catch {
      // best-effort; tool calls will surface a real error if the dir is unusable
    }
    const tools = builtinTools();
    // Retest conversations also carry the conversation-scoped retest tools so the
    // agent can read the snapshot and save a verdict (mirrors the reference's
    // per-agent tool bindings for the "retester" agent).
    if (agentKey === FindingRetestAgentKey) tools.push(...findingRetestTools(this.pool, convId));
    // Reporter conversations carry the conversation-scoped report tools so the
    // agent can read the finding's evidence and save the Markdown report
    // (mirrors the reference per-agent bindings for the "reporter" agent).
    if (agentKey === "reporter") tools.push(...reporterTools(this.pool, convId));
    const session = new Session({
      provider: resolved.provider,
      systemPrompt,
      tools,
      maxTurns,
      toolContext: { workingDir: workDir },
      sessionId: `conv-${convId}`,
    });
    this.sessions.set(convId, { session, providerKey: key });
    return session;
  }

  private async runTurn(
    conv: Conversation,
    agentMessage: string,
    systemPrompt: string,
    resolved: ResolvedLlm,
    controller: AbortController,
    workDir: string,
    maxTurns: number,
  ): Promise<void> {
    const agentKey = conv.agent_key;
    try {
      const session = this.getSession(conv.id, resolved, systemPrompt, workDir, maxTurns, agentKey);
      const emit: Emit = (a) => {
        void appendConvActivity(this.pool, conv.id, a).catch(() => {});
      };
      await captureRun(session, agentMessage, emit, { nodeId: null, worker: agentKey });
    } catch (e) {
      if (!controller.signal.aborted) {
        const msg = e instanceof Error ? e.message : String(e);
        await appendConvActivity(this.pool, conv.id, {
          worker: agentKey,
          kind: "text",
          isError: true,
          summary: "（出错：" + msg + "）",
          detail: msg,
        }).catch(() => {});
      }
    } finally {
      this.busy.delete(conv.id);
      this.controllers.delete(conv.id);
      await touchConversation(this.pool, conv.id).catch(() => {});
    }
  }

  /**
   * Runs one retest turn and settles the retest row. Only the FIRST turn (loaded
   * as 'pending') starts + seals the retest; a later follow-up turn on the same
   * conversation finds it already sealed and merely explains the result. A
   * completed run without a recorded verdict is downgraded to failed by
   * finishFindingRetest; a cancellation seals it as stopped.
   */
  private async runRetestTurn(
    conv: Conversation,
    agentMessage: string,
    systemPrompt: string,
    resolved: ResolvedLlm,
    controller: AbortController,
    workDir: string,
    maxTurns: number,
  ): Promise<void> {
    const agentKey = conv.agent_key;
    const convId = conv.id;
    let retestId: number | null = null;
    let finishStatus = "failed";
    let finishReason = "Agent 未能启动";
    try {
      const r = await findingRetestForConversation(this.pool, convId);
      if (!r) {
        // No retest row for this conversation — seal by conversation so nothing
        // is left dangling, then bail out with a clear step.
        await failPendingRetestForConversation(this.pool, convId, "复测记录不存在，请重新发起").catch(() => {});
        await appendConvActivity(this.pool, convId, {
          worker: agentKey,
          kind: "text",
          isError: true,
          summary: "复测记录不存在，请重新发起",
          detail: "finding_retests row missing for this conversation",
        }).catch(() => {});
        return;
      }
      if (r.status === "pending") {
        if (controller.signal.aborted) {
          await finishFindingRetest(this.pool, r.id, "stopped", "复测已停止或服务已关闭").catch(() => {});
          return;
        }
        const started = await startFindingRetest(this.pool, r.id);
        if (!started) return; // another actor already sealed/started it
        retestId = r.id;
      }
      const session = this.getSession(convId, resolved, systemPrompt, workDir, maxTurns, agentKey);
      const emit: Emit = (a) => {
        void appendConvActivity(this.pool, convId, a).catch(() => {});
      };
      const outcome = await captureRun(session, agentMessage, emit, { nodeId: null, worker: agentKey });
      if (controller.signal.aborted || outcome.reason === "aborted_streaming") {
        finishStatus = "stopped";
        finishReason = "复测已停止或服务已关闭";
      } else if (outcome.reason === "completed" || outcome.reason === "max_turns" || outcome.reason === "timeout") {
        finishStatus = "completed";
        finishReason = "";
      } else {
        finishStatus = "failed";
        finishReason = outcome.error || outcome.reason || "复测运行失败";
      }
    } catch (e) {
      if (controller.signal.aborted) {
        finishStatus = "stopped";
        finishReason = "复测已停止或服务已关闭";
      } else {
        const msg = e instanceof Error ? e.message : String(e);
        finishReason = msg;
        await appendConvActivity(this.pool, convId, {
          worker: agentKey,
          kind: "text",
          isError: true,
          summary: "（出错：" + msg + "）",
          detail: msg,
        }).catch(() => {});
      }
    } finally {
      if (retestId !== null) {
        await finishFindingRetest(this.pool, retestId, finishStatus, finishReason).catch(() => {});
      }
      this.busy.delete(convId);
      this.controllers.delete(convId);
      await touchConversation(this.pool, convId).catch(() => {});
    }
  }

  private async buildSystem(agentKey: string, workDir: string): Promise<string> {
    const agent = await getAgentByKey(this.pool, agentKey);
    let body = agent ? await currentPrompt(this.pool, agent.id) : "";
    if (body.trim() === "") body = DEFAULT_ASSISTANT_PROMPT;
    body = body
      .replace(/\{\{\.DataDir\}\}/g, this.config.dataDir)
      .replace(/\{\{\.Now\}\}/g, new Date().toISOString());
    return body + chatWorkDirSpec(workDir);
  }
}
