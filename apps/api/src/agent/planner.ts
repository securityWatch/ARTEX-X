import { Session, type Provider } from "@artex-x/norma";
import type { Pool } from "pg";
import type { ExplorationStore } from "../db/exploration.js";
import { ToolSet } from "./toolset.js";
import { captureRun, type Emit, type RunOutcome } from "./capture.js";
import {
  constraintBlock,
  plannerSystem,
  renderGraphOverview,
  renderTriggers,
  PLANNER_WRAPUP_MESSAGE,
  type TriggerEvent,
} from "./prompts.js";

// Planner: the sole intent generator. Woken on graph changes, it reads the full
// situation (graph_overview prefetched into the prompt), judges goals via
// prove_goal/goal_met, and dispatches new directions via add_intent. Ported from
// agent/planner.go Plan().

export interface PlannerDeps {
  provider: Provider;
  workDir: string;
  opsec: boolean;
}

export interface PlanOptions {
  taskId: number;
  store: ExplorationStore;
  pool: Pool;
  goal: string;
  triggers: TriggerEvent[];
  emit: Emit;
  notify?: () => void;
  notifyFinding?: (intentId: number, summary: string) => void;
  /** Engine abort signal (pause/stop). */
  signal?: AbortSignal;
}

export interface PlanResult {
  met: boolean;
  reason: string;
  outcome: RunOutcome;
  writes: { intents: number };
}

export class Planner {
  constructor(private readonly d: PlannerDeps) {}

  async plan(opts: PlanOptions): Promise<PlanResult> {
    const ts = new ToolSet({
      pool: opts.pool,
      store: opts.store,
      taskId: opts.taskId,
      worker: "planner",
      ownerNode: await opts.store.originFactId(),
      notify: opts.notify,
      notifyFinding: opts.notifyFinding,
    });
    const sys = plannerSystem(opts.goal, this.d.workDir, this.d.opsec) + (await constraintBlock(opts.pool, opts.store.id));
    const overview = await ts.graphOverviewData();
    const input = renderTriggers(opts.triggers) + renderGraphOverview(overview);

    const session = new Session({
      provider: this.d.provider,
      systemPrompt: sys,
      tools: ts.plannerTools(),
      maxTurns: 40,
      maxDuration: 600 * 1000,
      wrapupMessage: PLANNER_WRAPUP_MESSAGE,
      signal: opts.signal,
      toolContext: { taskId: opts.taskId, workingDir: this.d.workDir },
    });
    const outcome = await captureRun(session, input, opts.emit, { nodeId: null, worker: "planner" });
    return { met: ts.goalMet, reason: ts.reason || outcome.text, outcome, writes: { intents: ts.writes.intents } };
  }
}
