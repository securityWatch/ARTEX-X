import { Session, type Provider } from "@artex-x/norma";
import type { Pool } from "pg";
import type { ExplorationStore, Node } from "../db/exploration.js";
import { ToolSet, type WriteCounts } from "./toolset.js";
import { captureRun, type Emit, type RunOutcome } from "./capture.js";
import { constraintBlock, renderGraphOverview, renderIntentTask, workerSystem, WORKER_WRAPUP_MESSAGE } from "./prompts.js";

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
    });
    const sys = workerSystem(opts.runDir, this.d.opsec) + (await constraintBlock(opts.pool, opts.store.id));
    const overview = await ts.graphOverviewData();
    const input = renderIntentTask({ id: opts.intent.id, payload: opts.intent.payload }) + renderGraphOverview(overview);

    const proxyEnv = this.d.proxyEnv?.() ?? {};
    const session = new Session({
      provider: this.d.provider,
      systemPrompt: sys,
      tools: ts.workerTools(),
      maxTurns: WORKER_MAX_TURNS,
      maxDuration: WORKER_RUN_SECONDS * 1000,
      wrapupMessage: WORKER_WRAPUP_MESSAGE,
      signal: opts.signal,
      toolContext: {
        workingDir: opts.runDir,
        ...(Object.keys(proxyEnv).length > 0 ? { env: proxyEnv } : {}),
      },
      sessionId: worker,
    });
    const outcome = await captureRun(session, input, opts.emit, { nodeId: opts.intent.id, worker });
    return { reason: outcome.reason, writes: ts.writes, outcome };
  }
}
