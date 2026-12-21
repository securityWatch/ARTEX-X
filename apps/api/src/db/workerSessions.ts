import { randomUUID } from "node:crypto";
import type { Pool } from "pg";
import { blocksOf, type Message, type ToolResultBlock } from "@artex-x/norma";
import { exec, query, queryOne } from "./query.js";

// Durable worker conversation + tool execution checkpoint. This is deliberately
// separate from the activity log: activity is for humans, while these rows are
// replayed into the next Session so an interrupted worker can continue with its
// real context instead of starting the intent over.

export type WorkerSessionStatus = "running" | "interrupted" | "completed" | "failed";
export type ToolRunStatus = "running" | "completed" | "failed" | "interrupted";

export interface OpenWorkerSession {
  sessionKey: string;
  messages: Message[];
  resumed: boolean;
  interruptedTools: number;
}

interface SessionRow {
  session_key: string;
  messages: Message[];
  status: WorkerSessionStatus;
}

interface ToolRunRow {
  tool_use_id: string;
  tool: string;
  input: unknown;
  status: ToolRunStatus;
  output: string;
}

function asMessages(value: unknown): Message[] {
  return Array.isArray(value) ? (value as Message[]) : [];
}

async function appendMessage(pool: Pool, sessionKey: string, message: Message): Promise<void> {
  await exec(
    pool,
    `UPDATE worker_sessions
        SET messages = messages || jsonb_build_array($2::jsonb), updated_at = now()
      WHERE session_key = $1`,
    [sessionKey, JSON.stringify(message)],
  );
}

/**
 * Fallback for tasks that were already running before worker_sessions existed:
 * rebuild an approximate conversation from the durable activity trace. Exact
 * thinking/tool streaming is not recoverable, but the worker regains the target
 * context, commands and results instead of starting blind.
 */
async function messagesFromActivity(
  pool: Pool,
  explorationId: number,
  intentId: number,
  worker: string,
): Promise<Message[]> {
  const rows = await query<{
    kind: string;
    tool: string | null;
    tool_use_id: string | null;
    is_error: boolean;
    summary: string | null;
    detail: string | null;
    metadata: Record<string, unknown> | null;
  }>(
    pool,
    `SELECT kind, tool, tool_use_id, is_error, summary, detail, metadata
       FROM activity
      WHERE exploration_id = $1 AND node_id = $2 AND worker = $3
      ORDER BY id
      LIMIT 300`,
    [explorationId, intentId, worker],
  );
  if (rows.length === 0) return [];
  const messages: Message[] = [
    {
      role: "user",
      content: "（历史会话恢复）服务重启前已执行此意图。以下是根据持久化活动记录恢复的上下文；请在此基础上继续，不要从头盲目重复。",
    },
  ];
  let textBuffer = "";
  const flushText = (): void => {
    if (textBuffer.trim() === "") return;
    messages.push({ role: "assistant", content: textBuffer });
    textBuffer = "";
  };
  for (const row of rows) {
    if (row.kind === "text" || row.kind === "thinking") {
      textBuffer += row.detail || row.summary || "";
      continue;
    }
    if (row.kind === "tool_use" && row.tool_use_id && row.tool) {
      flushText();
      const input = row.metadata && typeof row.metadata.input !== "undefined" ? row.metadata.input : {};
      messages.push({
        role: "assistant",
        content: [{ type: "tool_use", id: row.tool_use_id, name: row.tool, input }],
      });
      continue;
    }
    if (row.kind === "tool_result" && row.tool_use_id && row.tool) {
      flushText();
      messages.push({
        role: "tool",
        content: [
          {
            type: "tool_result",
            toolUseId: row.tool_use_id,
            content: row.detail || row.summary || "",
            isError: !!row.is_error,
          },
        ],
      });
      continue;
    }
    if (row.kind === "result") {
      flushText();
      const detail = row.detail || row.summary || "";
      if (detail) messages.push({ role: "assistant", content: detail });
    }
  }
  flushText();
  return messages;
}

/**
 * Finds an unfinished session for this intent, repairs dangling tool calls, and
 * marks it running. Otherwise creates a fresh session row.
 */
export async function openWorkerSession(
  pool: Pool,
  taskId: number,
  explorationId: number,
  intentId: number,
  worker: string,
): Promise<OpenWorkerSession> {
  const row = await queryOne<SessionRow>(
    pool,
    `SELECT session_key, messages, status FROM worker_sessions
      WHERE task_id = $1 AND intent_id = $2 AND status IN ('running','interrupted')
      ORDER BY id DESC LIMIT 1`,
    [taskId, intentId],
  );
  if (!row) {
    const sessionKey = `${worker}@${Date.now().toString(36)}-${randomUUID().slice(0, 8)}`;
    const recovered: Message[] = await messagesFromActivity(pool, explorationId, intentId, worker).catch(() => []);
    const useIds = new Set<string>();
    const resultIds = new Set<string>();
    for (const message of recovered) {
      for (const block of blocksOf(message)) {
        if (block.type === "tool_use") useIds.add(block.id);
        if (block.type === "tool_result") resultIds.add(block.toolUseId);
      }
    }
    const missing = [...useIds].filter((id) => !resultIds.has(id));
    if (missing.length > 0) {
      const blocks: ToolResultBlock[] = missing.map((id) => ({
        type: "tool_result",
        toolUseId: id,
        content: "历史活动记录中该工具调用没有持久化结果；服务重启后请检查现场，谨慎决定是否重试。",
        isError: true,
      }));
      recovered.push({
        role: "tool",
        content: blocks,
      });
    }
    await exec(
      pool,
      `INSERT INTO worker_sessions(session_key, task_id, exploration_id, intent_id, worker, messages)
       VALUES ($1,$2,$3,$4,$5,$6::jsonb)`,
      [sessionKey, taskId, explorationId, intentId, worker, JSON.stringify(recovered)],
    );
    return {
      sessionKey,
      messages: recovered,
      resumed: recovered.length > 0,
      interruptedTools: 0,
    };
  }

  const messages = asMessages(row.messages);
  const toolRuns = await query<ToolRunRow>(
    pool,
    `SELECT tool_use_id, tool, input, status, output FROM worker_tool_runs
      WHERE session_key = $1`,
    [row.session_key],
  );
  const runByUse = new Map(toolRuns.map((r) => [r.tool_use_id, r]));
  const useIds = new Set<string>();
  const resultIds = new Set<string>();
  for (const message of messages) {
    for (const block of blocksOf(message)) {
      if (block.type === "tool_use") useIds.add(block.id);
      if (block.type === "tool_result") resultIds.add(block.toolUseId);
    }
  }
  const missing = [...useIds].filter((id) => !resultIds.has(id));
  const interrupted = toolRuns.filter((r) => r.status === "running");
  for (const run of interrupted) {
    await exec(
      pool,
      `UPDATE worker_tool_runs
          SET status = 'interrupted', is_error = true, finished_at = now(),
              duration_ms = GREATEST(0, EXTRACT(EPOCH FROM (now() - started_at)) * 1000)::bigint,
              output = CASE WHEN output = '' THEN $2 ELSE output END
        WHERE session_key = $1 AND tool_use_id = $3 AND status = 'running'`,
      [
        row.session_key,
        "服务重启时该工具仍在执行，已标记为中断；未捕获到完整输出。",
        run.tool_use_id,
      ],
    );
  }

  let repaired = 0;
  if (missing.length > 0) {
    const blocks: ToolResultBlock[] = missing.map((id) => {
      const run = runByUse.get(id);
      const completed = run && (run.status === "completed" || run.status === "failed");
      const output = completed
        ? run.output
        : `工具调用 ${id}${run ? ` (${run.tool})` : ""} 因服务重启中断，未获得完整结果。请检查目标现场后决定是否重试；对写操作务必保持幂等，避免重复副作用。`;
      return {
        type: "tool_result",
        toolUseId: id,
        content: output || "工具执行被服务重启中断。",
        isError: !completed || run?.status === "failed",
      };
    });
    messages.push({ role: "tool", content: blocks });
    await exec(
      pool,
      `UPDATE worker_sessions SET messages = $2::jsonb, updated_at = now() WHERE session_key = $1`,
      [row.session_key, JSON.stringify(messages)],
    );
    repaired = blocks.length;
  }
  await exec(
    pool,
    `UPDATE worker_sessions SET status = 'running', error = '', updated_at = now() WHERE session_key = $1`,
    [row.session_key],
  );
  return {
    sessionKey: row.session_key,
    messages,
    resumed: true,
    interruptedTools: interrupted.length + repaired,
  };
}

export async function recordWorkerMessage(pool: Pool, sessionKey: string, message: Message): Promise<void> {
  try {
    await appendMessage(pool, sessionKey, message);
  } catch {
    /* checkpoint is best-effort; the activity log remains */
  }
}

export async function recordToolStart(
  pool: Pool,
  sessionKey: string,
  taskId: number,
  intentId: number,
  event: { id: string; name: string; input: unknown },
): Promise<void> {
  try {
    await exec(
      pool,
      `INSERT INTO worker_tool_runs(session_key, task_id, intent_id, tool_use_id, tool, input)
       VALUES ($1,$2,$3,$4,$5,$6::jsonb)
       ON CONFLICT (session_key, tool_use_id) DO UPDATE
         SET status = 'running', tool = EXCLUDED.tool, input = EXCLUDED.input,
             started_at = now(), finished_at = NULL, output = '', is_error = false`,
      [sessionKey, taskId, intentId, event.id, event.name, JSON.stringify(event.input ?? {})],
    );
  } catch {
    /* best-effort */
  }
}

export async function recordToolResult(
  pool: Pool,
  sessionKey: string,
  event: { id: string; name: string; output: string; isError: boolean },
): Promise<void> {
  try {
    const output = Array.from(event.output ?? "");
    const bounded = output.length > 200_000 ? output.slice(0, 200_000).join("") + "\n…（工具输出已截断）" : output.join("");
    await exec(
      pool,
      `UPDATE worker_tool_runs
          SET status = $2, output = $3, is_error = $4, finished_at = now(),
              duration_ms = GREATEST(0, EXTRACT(EPOCH FROM (now() - started_at)) * 1000)::bigint
        WHERE session_key = $1 AND tool_use_id = $5`,
      [sessionKey, event.isError ? "failed" : "completed", bounded, !!event.isError, event.id],
    );
  } catch {
    /* best-effort */
  }
}

export async function finishWorkerSession(
  pool: Pool,
  sessionKey: string,
  status: Exclude<WorkerSessionStatus, "running">,
  error = "",
): Promise<void> {
  try {
    await exec(
      pool,
      `UPDATE worker_sessions
          SET status = $2, error = $3, updated_at = now(),
              completed_at = CASE WHEN $2 IN ('completed','failed') THEN now() ELSE completed_at END
        WHERE session_key = $1`,
      [sessionKey, status, error.slice(0, 2000)],
    );
  } catch {
    /* best-effort */
  }
}
