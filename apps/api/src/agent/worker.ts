import { Session, type Provider } from "@artex-x/norma";
import type { Pool } from "pg";
import { promises as fs } from "node:fs";
import { dirname } from "node:path";
import type { ExplorationStore, Node } from "../db/exploration.js";
import { ToolSet, type WriteCounts } from "./toolset.js";
import { captureRun, type Emit, type RunOutcome } from "./capture.js";
import { sessionBudget } from "./budget.js";
import { getTask } from "../db/tasks.js";
import type { Traffic } from "../subsystems/traffic/store.js";
import type { EvidenceStore } from "../subsystems/evidence/store.js";
import { constraintBlock, renderGraphOverview, renderIntentTask, workerSystem, WORKER_WRAPUP_MESSAGE } from "./prompts.js";
import { isLeanMode, LEAN_WORKER_TOOL_NAMES } from "./lean.js";
import {
  finishWorkerSession,
  openWorkerSession,
  recordToolResult,
  recordToolStart,
  recordWorkerMessage,
} from "../db/workerSessions.js";

// Per-run budget mirroring the reference agent defaults (agent max_turns 0 =
// unlimited, run_seconds 1200). Turns are effectively unbounded within the wall
// clock; the wall clock + a wrap-up settlement turn (not a hard step cap) bound
// the run, so a deep exploitation chain is not chopped at an arbitrary step count.
const WORKER_MAX_TURNS = 1000;
const WORKER_RUN_SECONDS = 1200;

// Worker: claims one open intent, executes it with the dual-graph tools + builtin
// shell/filesystem tools, writes findings/facts/assets back, then stops. Ported
// from agent/worker.go Execute(). Returns the terminal reason and per-kind write
// counts so the engine can distinguish "done" from "explored but wrote nothing".

export interface WorkerDeps {
  provider: Provider;
  opsec: boolean;
  /**
   * Optional supplier of extra env for the Bash tool subprocess — routes worker
   * egress through the recording MITM proxy and trusts its CA when traffic capture
   * is on. Resolved per execute() so a mid-task toggle takes effect.
   */
  proxyEnv?: () => Record<string, string>;
  /** Recorded-traffic store for diff_identity. */
  traffic?: Traffic | null;
  /** Immutable finding-traffic snapshots for traffic-bound proof. */
  evidence?: EvidenceStore | null;
  /** Starts a delegated child task (Engine passes Manager.start). */
  startTask?: (id: number) => Promise<boolean>;
}

export interface ExecuteOptions {
  taskId: number;
  store: ExplorationStore;
  pool: Pool;
  intent: Node;
  runDir: string;
  emit: Emit;
  notify?: () => void;
  notifyFinding?: (intentId: number, summary: string) => void;
  /** Engine abort signal (pause/stop). */
  signal?: AbortSignal;
}

export interface ExecuteResult {
  reason: string;
  writes: WriteCounts;
  outcome: RunOutcome;
}

export function workerSessionId(explorationId: number, intentId: number): string {
  return `exp${explorationId}-worker-i${intentId}`;
}

/** Best-effort absolute URL found in an intent payload, used to seed endpoint
 *  capture's origin so relative routes in tool output resolve correctly. */
function intentTargetUrl(payload: unknown): string | undefined {
  try {
    const s = JSON.stringify(payload);
    const m = /https?:\/\/[^\s"'<>)\]}\\]+/.exec(s);
    return m ? m[0] : undefined;
  } catch {
    return undefined;
  }
}

export class Worker {
  constructor(private readonly d: WorkerDeps) {}

  async execute(opts: ExecuteOptions): Promise<ExecuteResult> {
    const workerUid = Number(process.env.ARTEX_X_WORKER_UID ?? "10001");
    const workerGid = Number(process.env.ARTEX_X_WORKER_GID ?? "10001");
    const runAsRoot = typeof process.getuid === "function" && process.getuid() === 0;
    if (runAsRoot && Number.isInteger(workerUid) && workerUid > 0) {
      await chownWorkspace(dirname(opts.runDir), workerUid, Number.isInteger(workerGid) ? workerGid : workerUid);
    }
    const worker = workerSessionId(opts.store.id, opts.intent.id);
    const ts = new ToolSet({
      pool: opts.pool,
      store: opts.store,
      taskId: opts.taskId,
      worker,
      ownerNode: opts.intent.id,
      targetUrl: intentTargetUrl(opts.intent.payload),
      notify: opts.notify,
      notifyFinding: opts.notifyFinding,
      traffic: this.d.traffic,
      evidence: this.d.evidence,
      startTask: this.d.startTask,
    });
    const sys = workerSystem(opts.runDir, this.d.opsec) + (await constraintBlock(opts.pool, opts.store.id));
    const overview = await ts.graphOverviewData();
    const input = renderIntentTask({ id: opts.intent.id, payload: opts.intent.payload }) + renderGraphOverview(overview);
    const task = await getTask(opts.pool, opts.taskId);
    const budget = task ? await sessionBudget(opts.pool, task, opts.intent.id) : null;
    if (budget?.exhausted) {
      try {
        await opts.store.addNode(
          "fact",
          {
            summary: `意图 ${opts.intent.id} 因预算耗尽未能开始执行，留给后续继续`,
            outcome: "incomplete",
            checkpoint: `意图尚未开始。预算原因：${budget.exhausted}。工作目录已分配：${opts.runDir}；下一步：待预算恢复后继续该意图。`,
            budget_exhausted: true,
          },
          3,
          "confirmed",
          "system",
        );
      } catch {
        /* checkpoint is best-effort; must not hide the budget reason */
      }
      return {
        reason: "max_tokens",
        writes: ts.writes,
        outcome: {
          reason: "max_tokens",
          text: budget.exhausted,
          usage: { inputTokens: 0, outputTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0 },
          turns: 0,
          error: budget.exhausted,
        },
      };
    }
    const checkpoint = await openWorkerSession(opts.pool, opts.taskId, opts.store.id, opts.intent.id, worker);
    const resumeInput = checkpoint.resumed && checkpoint.messages.length > 0
      ? "继续上次因服务重启中断的同一意图。请先查看已有对话与工具结果，确认哪些步骤已完成；对标记为中断的工具调用，先检查目标现场再决定是否重试，避免重复写操作或副作用，然后继续完成意图。"
      : input;

    const proxyEnv = this.d.proxyEnv?.() ?? {};
    const lean = isLeanMode();
    const allTools = ts.workerTools();
    const activeTools = lean ? allTools.filter((t) => LEAN_WORKER_TOOL_NAMES.has(t.name)) : allTools;
    const session = new Session({
      provider: this.d.provider,
      systemPrompt: sys,
      tools: activeTools,
      initialMessages: checkpoint.messages,
      sessionId: checkpoint.sessionKey,
      maxTurns: budget?.maxTurns != null ? Math.max(1, Math.min(WORKER_MAX_TURNS, Math.floor(budget.maxTurns))) : WORKER_MAX_TURNS,
      maxTotalTokens: budget?.maxTokens ?? 0,
      toolResultLimit: lean ? 8000 : 0,
      maxDuration: WORKER_RUN_SECONDS * 1000,
      wrapupMessage: WORKER_WRAPUP_MESSAGE,
      signal: opts.signal,
      onMessage: (message) => recordWorkerMessage(opts.pool, checkpoint.sessionKey, message),
      onToolStart: (event) =>
        recordToolStart(opts.pool, checkpoint.sessionKey, opts.taskId, opts.intent.id, event),
      onToolResult: (event) => recordToolResult(opts.pool, checkpoint.sessionKey, event),
      toolContext: {
        taskId: opts.taskId,
        intentId: opts.intent.id,
        workingDir: opts.runDir,
        allowedRoots: [dirname(opts.runDir)],
        ...(runAsRoot && Number.isInteger(workerUid) && workerUid > 0
          ? { workerUid, workerGid: Number.isInteger(workerGid) ? workerGid : workerUid }
          : {}),
        ...(Object.keys(proxyEnv).length > 0 ? { env: proxyEnv } : {}),
      },
    });
    try {
      const outcome = await captureRun(session, resumeInput, opts.emit, { nodeId: opts.intent.id, worker });
      const interrupted = outcome.reason === "aborted_streaming" || outcome.reason === "aborted_tools";
      const status = interrupted ? "interrupted" : outcome.reason === "model_error" ? "failed" : "completed";
      await finishWorkerSession(opts.pool, checkpoint.sessionKey, status, outcome.error ?? outcome.reason);
      return { reason: outcome.reason, writes: ts.writes, outcome };
    } catch (err) {
      await finishWorkerSession(
        opts.pool,
        checkpoint.sessionKey,
        "failed",
        err instanceof Error ? err.message : String(err),
      );
      throw err;
    }
  }
}

/** Give the dedicated worker uid ownership of only its own task directory. */
async function chownWorkspace(root: string, uid: number, gid: number): Promise<void> {
  const stack = [root];
  while (stack.length > 0) {
    const current = stack.pop()!;
    try {
      await fs.chown(current, uid, gid);
      await fs.chmod(current, 0o700);
      const entries = await fs.readdir(current, { withFileTypes: true });
      for (const entry of entries) {
        const child = `${current}/${entry.name}`;
        await fs.chown(child, uid, gid).catch(() => {});
        if (entry.isDirectory()) stack.push(child);
      }
    } catch {
      /* best-effort; the agent reports permission failures */
    }
  }
}
