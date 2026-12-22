import { mkdirSync } from "node:fs";
import { join } from "node:path";
import type { Pool } from "pg";
import { isBillingMessage } from "@artex-x/norma";
import { exploration, type ExplorationStore, type NewActivity, type Node, type Activity } from "../db/exploration.js";
import { recordToolUsage } from "../db/tools.js";
import { getBool, getSetting } from "../db/settings.js";
import { markRunning, setStatus, setPaused, type Task } from "../db/tasks.js";
import type { AppConfig } from "../config.js";
import type { Broadcaster } from "../streaming/broadcaster.js";
import type { TriggerEvent } from "../agent/prompts.js";
import { Planner } from "../agent/planner.js";
import { Worker, workerSessionId, type ExecuteResult } from "../agent/worker.js";
import type { EvidenceStore } from "../subsystems/evidence/store.js";
import { decomposeGoals, fallbackGoal } from "../agent/goals.js";
import {
  computeCoverage,
  seedCoverageIntents,
  seedChainIntents,
  seedPortCoverageIntents,
  goalTextRequestsFindings,
} from "../agent/coverage.js";
import { computeTaskFrontierSpots, seedExtraFrontierSpots } from "../agent/frontier.js";
import { countFindings } from "../db/findings.js";
import { exec } from "../db/query.js";
import { resolveLlmCandidates, type ResolvedLlm } from "./taskLlm.js";
import { processLocalDiscoveries, processPendingDiscoveries } from "../db/discovery.js";
import { hasActiveChildTasks, hasChildTasks } from "../db/tasks.js";
import { sessionBudget } from "../agent/budget.js";
import type { Traffic } from "../subsystems/traffic/store.js";

// Engine — one task's autonomous loop (ported from server/engine*.go). Wires the
// dual-graph building blocks into an event-driven cycle: ensure goals (round 0) →
// planner round (intents / goal judgement) → persistent workers claim & run frontier
// intents → workers write facts/findings/assets back and notify the planner →
// planner fans out follow-ups. Terminates when every goal is met, the frontier drains
// with no open goal, or a guard (round cap / idle) trips.
//
// Concurrency model: one sequential planner loop + N persistent worker loops,
// matching the reference (1 planner goroutine + N worker goroutines) and coupled
// through the same notify channel. Cancellation is an AbortSignal; pause/stop abort
// the loops and let the manager restart the task.

export interface EngineDeps {
  pool: Pool;
  config: AppConfig;
  task: Task;
  broadcaster: Broadcaster;
  /** Supplied to workers: extra Bash env routing egress through the record proxy. */
  proxyEnv?: () => Record<string, string>;
  /** Starts a newly dispatched child/pivot task (Manager.start). */
  startTask?: (id: number) => Promise<boolean>;
  /** Current recorded-traffic store (used by diff_identity tool). */
  traffic?: Traffic | null;
  /** Immutable finding-traffic snapshots for traffic-bound proof. */
  evidence?: EvidenceStore | null;
}

// The reference engine runs ONE planner loop + N persistent worker loops,
// coordinated through a notify channel: every worker completion / finding wakes the
// planner (debounced), which runs a single planning round then sleeps again; each
// worker loop independently claims the next open intent and, when none is available,
// idles briefly and re-checks. This keeps all workers continuously busy and lets the
// planner fan out narrow, fact-derived follow-ups the instant any worker returns —
// the mechanism behind the reference's 60+ intents. We mirror that structure here.
//
// There is no hard round cap in the reference; it stops only when the planner proves
// every goal (or the task times out / user stops). We keep a high guard cap plus an
// idle guard (no queued/running intent and nothing added for a few short wake-ups) so
// a genuinely stuck task still terminates instead of spinning forever.
const MAX_ROUNDS = 1000;
const IDLE_LIMIT = 12;
const DEFAULT_WORKERS = 3;
/** Planner fallback heartbeat when no worker/finding notify arrives (safety net). */
const HEARTBEAT_MS = 120_000;
/** Wait before re-planning while fully idle (no workers busy, nothing to do). */
const IDLE_WAIT_MS = 20_000;
/** How long a worker loop sleeps before re-checking the frontier for new work. */
const IDLE_POLL_MS = 800;
/**
 * Bounded whole-intent re-runs after a transient `model_error` (provider 429/5xx/
 * timeout/empty or a non-retryable 4xx). The provider already retries 429/5xx
 * internally and runWorker fails over across the LLM profile pool, but a single
 * env-config profile is one shot — so re-run the intent a couple of times with a
 * short backoff before marking it blocked (reference re-runs on model_error).
 */
const MODEL_ERROR_RETRIES = 2;
/**
 * How many untested endpoints the coverage gate seeds per pass. Keeps the frontier
 * fed in bounded batches so N workers stay busy without dumping hundreds of intents
 * at once; the gate re-runs on the next round and seeds the next batch.
 */
const COVERAGE_SEED_BATCH = 24;
/** Bounded number of uncovered open-port intents seeded per root planning round. */
const PORT_COVERAGE_SEED_BATCH = 8;
/**
 * Hard wall-clock safety budget. The coverage gate intentionally refuses to let the
 * task self-declare "done" while discovered endpoints are still untested, so a
 * genuinely stuck target could otherwise run forever. This caps the total run
 * regardless of coverage. Resolution order: env ARTEX_X_TASK_MAX_SECONDS →
 * setting task_max_seconds → default below.
 */
const DEFAULT_TASK_MAX_MS = 45 * 60 * 1000;

export class Engine {
  private readonly store: ExplorationStore;
  private readonly llm: ResolvedLlm[];
  private llmIndex = 0;
  private triggers: TriggerEvent[] = [];
  private abort = new AbortController();
  /** Pending planner wake-ups (resolved by notify(), the heartbeat timer, or abort). */
  private wakeWaiters = new Set<() => void>();
  private stopping = false;
  private stopReason = "";
  private opsec = false;
  /** Set by runPlanner when every profile failed with a billing/quota block on the
   *  last round; plannerLoop turns it into an immediate, actionable task failure. */
  private lastModelError = "";
  /** Wall-clock start of the run, for the hard safety budget. */
  private startedAt = 0;
  /** Hard wall-clock cap in ms (0 = unbounded); resolved in run(). */
  private maxRunMs = DEFAULT_TASK_MAX_MS;
  /** Whether the measured-coverage termination gate is active. */
  private coverageEnabled = true;
  /** Chain-rule keys already seeded this run (dedupes multi-step follow-ups). */
  private readonly chainSeen = new Set<string>();

  constructor(private readonly d: EngineDeps) {
    this.store = exploration(d.pool, d.task.explorationId);
    this.llm = [];
  }

  get aborted(): boolean {
    return this.abort.signal.aborted;
  }

  /** Aborts the running loop (pause/stop). */
  requestStop(reason: string): void {
    this.stopping = true;
    this.stopReason = reason;
    this.abort.abort();
  }

  private emit = async (a: NewActivity): Promise<void> => {
    const id = await this.store.appendActivity(a);
    // Per-tool call accounting for the Tools page counts. One ledger row per tool
    // invocation; best-effort so a ledger write can never disturb the agent loop.
    if (a.kind === "tool_use" && a.tool) {
      void recordToolUsage(this.d.pool, {
        toolKey: a.tool,
        agentKey: a.worker,
        taskId: this.d.task.id,
        explorationId: this.store.id,
        intentId: a.nodeId,
        sessionId: a.worker,
      }).catch(() => {});
    }
    const act: Activity = {
      id,
      nodeId: a.nodeId ?? null,
      worker: a.worker ?? null,
      kind: a.kind ?? null,
      tool: a.tool ?? null,
      toolUseId: a.toolUseId ?? null,
      isError: !!a.isError,
      summary: a.summary ?? null,
      detail: a.detail ?? null,
      metadata: a.metadata ?? {},
      inputTokens: a.inputTokens ?? null,
      outputTokens: a.outputTokens ?? null,
      cacheReadTokens: a.cacheReadTokens ?? null,
      cacheWriteTokens: a.cacheWriteTokens ?? null,
      mainSeg: a.mainSeg ?? null,
      createdAt: new Date(),
    };
    this.d.broadcaster.publish(String(this.d.task.id), act);
  };

  /** Wakes the planner loop (and any sleeping worker) — mirrors reference t.Notify. */
  private notify = (): void => {
    for (const w of this.wakeWaiters) w();
    this.wakeWaiters.clear();
  };

  private pushFinding = (intentId: number, summary: string): void => {
    this.triggers.push({ kind: "finding", intentId, detail: summary });
    this.notify();
  };

  /** Resolves on the next notify() / abort, or after `ms` (planner heartbeat). */
  private waitForWake(ms: number): Promise<void> {
    return new Promise((resolve) => {
      let settled = false;
      let timer: ReturnType<typeof setTimeout>;
      const finish = (): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        this.wakeWaiters.delete(finish);
        this.abort.signal.removeEventListener("abort", finish);
        resolve();
      };
      timer = setTimeout(finish, ms);
      this.wakeWaiters.add(finish);
      this.abort.signal.addEventListener("abort", finish, { once: true });
    });
  }

  /** Abort-aware delay used by idle worker loops. */
  private sleep(ms: number): Promise<void> {
    return new Promise((resolve) => {
      if (this.abort.signal.aborted) {
        resolve();
        return;
      }
      let timer: ReturnType<typeof setTimeout>;
      const onAbort = (): void => {
        clearTimeout(timer);
        resolve();
      };
      timer = setTimeout(() => {
        this.abort.signal.removeEventListener("abort", onAbort);
        resolve();
      }, ms);
      this.abort.signal.addEventListener("abort", onAbort, { once: true });
    });
  }

  private rotateLlm(): void {
    if (this.llm.length > 1) this.llmIndex = (this.llmIndex + 1) % this.llm.length;
  }

  private current(): ResolvedLlm | undefined {
    return this.llm[this.llmIndex];
  }

  private workRoot(): string {
    return join(this.d.config.dataDir, "tasks");
  }

  private ensureRunDir(intentId: number): string {
    const dir = join(this.workRoot(), String(this.d.task.id), intentId > 0 ? `i${intentId}` : "");
    try {
      mkdirSync(dir, { recursive: true });
    } catch {
      /* best-effort; writes fail the same way an unwritable CWD would */
    }
    return dir;
  }

  // --- lifecycle ------------------------------------------------------------

  async run(): Promise<void> {
    this.startedAt = Date.now();
    const candidates = await resolveLlmCandidates(this.d.pool, this.d.config, this.d.task);
    this.llm.push(...candidates);
    try {
      this.opsec = await getBool(this.d.pool, "opsec_enabled", false);
    } catch {
      this.opsec = false;
    }
    try {
      this.coverageEnabled = await getBool(this.d.pool, "coverage_gate_enabled", true);
    } catch {
      this.coverageEnabled = true;
    }
    this.maxRunMs = await this.resolveBudgetMs();
    if (this.llm.length === 0) {
      await this.finish("failed", "未配置可用的 LLM");
      return;
    }

    // The planner loop checks maxRunMs only between rounds. A long planner/tool
    // call must not keep a timed-out task alive indefinitely: this watchdog aborts
    // the same signal the agents/tools already honor and writes the terminal state
    // immediately. The loop's own timeout check remains as a second safety net.
    const timeoutTimer = this.maxRunMs > 0
      ? setTimeout(() => {
          if (this.aborted) return;
          this.abort.abort();
          void setStatus(this.d.pool, this.d.task.id, "timeout", "运行时长达到上限，自动停止").catch(() => {});
        }, this.maxRunMs)
      : null;
    timeoutTimer?.unref?.();

    try {
      await markRunning(this.d.pool, this.d.task.id);
      await setStatus(this.d.pool, this.d.task.id, "running");
      // Clear orphan 'running' intents left by a prior crash / pause so the worker
      // loops can re-claim them (claimIntent only picks 'open').
      try {
        await this.store.resetRunningIntents();
      } catch {
        /* best-effort */
      }
      await this.ensureGoals();

      // Reference architecture: N persistent worker loops + one planner loop running
      // concurrently, coupled only through notify(). Workers stay continuously busy
      // (claiming the next open intent the moment they finish one) while the planner
      // re-plans on every worker-done / finding. This is what lets narrow, fact-derived
      // follow-up intents fan out immediately instead of waiting for a whole batch.
      const workers = Array.from({ length: this.workerLimit() }, () => this.workerLoop());
      const outcome = await this.plannerLoop();
      this.abort.abort(); // planner is terminal — stop the worker loops
      await Promise.allSettled(workers);
      if (outcome === "stopped") {
        await setPaused(this.d.pool, this.d.task.id, true, this.stopReason);
      } else {
        // Terminal finish (done/failed/timeout): close any frontier intents a
        // worker had claimed but the abort cut short, so a finished task never
        // shows dangling open/running intents (reference drains or closes them).
        try {
          await this.store.stopOpenIntents();
        } catch {
          /* best-effort */
        }
      }
    } catch (err) {
      this.abort.abort();
      await this.finish("failed", err instanceof Error ? err.message : String(err));
    } finally {
      if (timeoutTimer) clearTimeout(timeoutTimer);
    }
  }

  // --- planner loop ---------------------------------------------------------

  // Runs one planning round per wake-up (worker-done / finding notify, or the
  // heartbeat). Returns once the task reaches a terminal state.
  private async plannerLoop(): Promise<"done" | "stopped"> {
    let idle = 0;
    for (let round = 0; round < MAX_ROUNDS; round++) {
      if (round > 0) {
        // Round 0 fires immediately to seed the first intents; after that we wait for
        // a real edge (worker done / finding) or the heartbeat. When fully idle we use
        // a short re-check delay so a stuck task stops quickly instead of after 10min.
        await this.waitForWake(idle > 0 ? IDLE_WAIT_MS : HEARTBEAT_MS);
      }
      if (this.aborted) return this.stopping ? "stopped" : "done";

      try {
        const budget = await sessionBudget(this.d.pool, this.d.task);
        if (budget.exhausted) {
          await this.finish("timeout", budget.exhausted);
          return "done";
        }
      } catch {
        /* budget lookup is best-effort; the session-level cap still applies */
      }

      // A root task with children is an orchestrator: the configured scan budget
      // belongs to the child tasks, so lift the root cap as soon as any child exists.
      if (this.d.task.parentTaskId === null && this.maxRunMs > 0) {
        try {
          if (await hasChildTasks(this.d.pool, this.d.task.id)) this.maxRunMs = 0;
        } catch {
          /* keep the current budget on a transient DB error */
        }
      }

      // Hard wall-clock safety budget: even with the coverage gate keeping the task
      // alive, never run past the cap (0 = unbounded).
      if (this.maxRunMs > 0 && Date.now() - this.startedAt >= this.maxRunMs) {
        await this.finish("timeout", "运行时长达到上限，自动停止");
        return "done";
      }

      const triggers = this.triggers.splice(0);
      // Dispatch is a deterministic step, not an LLM decision: public discoveries
      // go up to the root queue; child-local internal discoveries become pivots.
      try {
        if (this.d.task.taskKind === "root") {
          const started = await processPendingDiscoveries(this.d.pool, this.d.task, this.d.startTask);
          if (started > 0) this.notify();
        }
        await processLocalDiscoveries(this.d.pool, this.d.task, this.d.startTask);
      } catch {
        /* dispatch is best-effort; the next round retries */
      }
      // The endpoint ledger cannot see an open port whose service asset has no
      // URL (e.g. unknown-tcp). Run the deterministic port gate on every root
      // planning round so a port the planner forgot is repaired before timeout,
      // not only at the final stop decision.
      let portGateSeeded = 0;
      if (this.d.task.parentTaskId === null) {
        try {
          const portGate = await this.runPortCoverageGate();
          portGateSeeded = portGate.seeded;
        } catch {
          /* gate is best-effort and must not break planning */
        }
      }
      const plan = await this.runPlanner(triggers);
      if (this.aborted) return this.stopping ? "stopped" : "done";
      // Every LLM profile failed with a billing/quota block (the key is out of
      // budget / capped). Stop now with a clear, actionable reason so the task
      // never appears stuck "running" while retrying a dead key for minutes.
      if (!plan && this.lastModelError !== "") {
        await this.finish(
          "failed",
          "LLM 额度/预算已耗尽（网关返回 429：Budget has been exceeded）。任务已自动停止，请为该 API Key 充值或更换 Key 后重新启动。",
        );
        return "done";
      }

      const openGoal = await this.store.hasOpenGoal();
      const active = await this.store.hasActiveIntent();
      const added = (plan?.writes.intents ?? 0) + portGateSeeded;

      // A stop is *proposed* when the planner says every goal is met, or when no goal
      // is open and nothing is in flight. But we only actually stop after the measured
      // coverage gate passes — otherwise we deterministically seed intents for the
      // untested endpoints so the full discovered module manifest is driven to the end
      // (this is what prevents the "self-declare done in ~5 minutes" early stop).
      const activeChildren =
        this.d.task.parentTaskId === null ? await hasActiveChildTasks(this.d.pool, this.d.task.id) : false;
      const wantsStop = !activeChildren && (plan?.met === true || (!openGoal && !active));
      if (wantsStop) {
        const gate = await this.runCoverageGate();
        if (!gate.satisfied) {
          idle = 0;
          continue; // freshly seeded coverage intents — keep workers busy
        }
        await this.finish("done", plan?.met ? "goal met" : "全部目标已解决");
        return "done";
      }

      if (!openGoal) {
        idle = 0;
        continue; // workers still finishing queued intents — wait for them
      }

      if (!active && added === 0) {
        // Open goals remain but nothing is queued/running and the planner added no new
        // direction. Before giving up, try the coverage gate (it may seed endpoints that
        // keep workers busy); then allow a few short wake-ups, then stop.
        const gate = await this.runCoverageGate();
        if (gate.satisfied && gate.seeded === 0) {
          idle += 1;
          if (idle >= IDLE_LIMIT && !activeChildren) {
            await this.finish("done", "长期无新方向");
            return "done";
          }
        } else {
          idle = 0;
        }
      } else {
        idle = 0;
      }
    }
    await this.finish("done", "达到规划轮上限");
    return "done";
  }

  /**
   * Resolves the remaining hard wall-clock budget in ms (0 = unbounded). An
   * explicit task timeout wins, then env ARTEX_X_TASK_MAX_SECONDS, then the
   * `task_max_seconds` setting, then the built-in default. Persisted active run
   * time is deducted so a restart does not grant a fresh budget.
   */
  private async resolveBudgetMs(): Promise<number> {
    // A root with children is only an orchestrator; its children carry the scan
    // budget. Without children the root still obeys the normal total cap.
    if (this.d.task.parentTaskId === null && (await hasChildTasks(this.d.pool, this.d.task.id))) {
      return 0;
    }
    let total = DEFAULT_TASK_MAX_MS;
    if (this.d.task.timeoutSeconds > 0) total = this.d.task.timeoutSeconds * 1000;
    else total = await this.configuredBudgetMs();
    if (total <= 0) return 0; // configured as unbounded
    // A restarted task keeps its persisted active-run seconds; do not hand it a
    // fresh wall-clock budget just because the process restarted.
    const usedMs = Math.max(0, (this.d.task.activeRunSeconds ?? 0) * 1000);
    return Math.max(1, total - usedMs);
  }

  private async configuredBudgetMs(): Promise<number> {
    const env = process.env.ARTEX_X_TASK_MAX_SECONDS;
    if (env !== undefined && env.trim() !== "") {
      const n = Number.parseInt(env, 10);
      if (Number.isFinite(n) && n >= 0) return n * 1000;
    }
    try {
      const s = await getSetting(this.d.pool, "task_max_seconds");
      if (s !== null && s.trim() !== "") {
        const n = Number.parseInt(s, 10);
        if (Number.isFinite(n) && n >= 0) return n * 1000;
      }
    } catch {
      /* fall through to default */
    }
    return DEFAULT_TASK_MAX_MS;
  }

  /**
   * Measured-coverage termination gate. Returns `satisfied:false` (and seeds a batch
   * of intents for untested endpoints) while the discovered module manifest still has
   * endpoints no worker has driven yet. When it cannot measure (no DB access) or there
   * is nothing to drive, it lets the caller stop.
   */
  private async runCoverageGate(): Promise<{ satisfied: boolean; seeded: number }> {
    if (!this.coverageEnabled) return { satisfied: true, seeded: 0 };
    // If any intent is still open/running, the frontier has not drained — there is real
    // pending work (e.g. previously seeded endpoint intents not yet claimed). Never
    // announce a stop yet, regardless of the coverage math (a 'plan.met' can arrive
    // while queued seeds are still unrun).
    try {
      if (await this.store.hasActiveIntent()) return { satisfied: false, seeded: 0 };
    } catch {
      /* fall through to the measured checks */
    }
    let cov;
    try {
      cov = await computeCoverage(this.d.pool, this.store, this.d.task.id);
    } catch {
      return { satisfied: true, seeded: 0 };
    }
    const testable = cov.untested.filter((e) => e.url !== "");
    if (cov.endpoints_total === 0 || testable.length === 0) return this.runTailCoverageGates();
    let seeded = 0;
    try {
      seeded = await seedCoverageIntents(this.d.pool, this.store, this.d.task.id, COVERAGE_SEED_BATCH);
    } catch {
      seeded = 0;
    }
    if (seeded > 0) {
      this.notify();
      return { satisfied: false, seeded };
    }
    // Untested endpoints remain but none could be seeded (all already in flight or not
    // addressable) — don't spin waiting on them.
    return this.runTailCoverageGates();
  }

  /** Run all bounded completeness gates after endpoint coverage is satisfied. */
  private async runTailCoverageGates(): Promise<{ satisfied: boolean; seeded: number }> {
    const extra = await this.runExtraFrontierGate();
    if (!extra.satisfied) return extra;
    const port = await this.runPortCoverageGate();
    if (!port.satisfied) return port;
    return this.runZeroFindingGoalGuard();
  }

  /**
   * Every open service port needs a child/pivot task or a deterministic repair
   * intent. This is separate from endpoint coverage because nmap can register
   * `service` assets with a port but no URL; those used to leave the port
   * untested forever after one curl timeout. At-most-once via task_frontier_spots.
   */
  private async runPortCoverageGate(): Promise<{ satisfied: boolean; seeded: number }> {
    if (!this.coverageEnabled || this.d.task.parentTaskId !== null) return { satisfied: true, seeded: 0 };
    try {
      const seeded = await seedPortCoverageIntents(
        this.d.pool,
        this.store,
        this.d.task.id,
        PORT_COVERAGE_SEED_BATCH,
      );
      if (seeded > 0) {
        this.notify();
        return { satisfied: false, seeded };
      }
      return { satisfied: true, seeded: 0 };
    } catch {
      return { satisfied: true, seeded: 0 };
    }
  }

  /**
   * A goal asking for reproducible findings must not be declared done with zero
   * findings. Add one deterministic second-look intent when the normal coverage
   * ledger is already exhausted. At-most-once, so a truly clean target cannot
   * loop; after the extra verification the planner can conclude normally.
   */
  private async runZeroFindingGoalGuard(): Promise<{ satisfied: boolean; seeded: number }> {
    if (!this.coverageEnabled) return { satisfied: true, seeded: 0 };
    try {
      if ((await countFindings(this.d.pool, this.d.task.id)) > 0) return { satisfied: true, seeded: 0 };
      const goals = await this.store.listByKind("goal", 500);
      const expectsFindings = goals.some((g) => goalTextRequestsFindings(String(g.payload?.text ?? "")));
      if (!expectsFindings) return { satisfied: true, seeded: 0 };
      const inserted = await exec(
        this.d.pool,
        `INSERT INTO task_frontier_spots(root_task_id, key, kind, host, route, missing_vector, priority, prompted_at)
         VALUES ($1,'zero_finding_goal_verification','zero_finding_goal','','','goal asks for findings but the task has zero findings; independently verify before done',65,now())
         ON CONFLICT (root_task_id, key) DO NOTHING`,
        [this.d.task.id],
      );
      if (!inserted) return { satisfied: true, seeded: 0 };
      try {
        await this.store.addIntent(
          {
            summary:
              "【零检出复核门禁】本任务的目标要求产出可复现发现，但当前 findings=0。" +
              "请独立复核尚未验证的高风险接口/参数（优先 POST、认证后接口、文件读取与业务逻辑），不要只看首页 200/404。" +
              "只有覆盖完并给出明确 negative/scoped 证据后，才能在下一轮 prove_goal 标记完成。",
            zero_finding_guard: true,
          },
          10, // above normal planner intents (5) so this verification is not starved
          [],
          "system",
        );
        this.notify();
        return { satisfied: false, seeded: 1 };
      } catch {
        return { satisfied: true, seeded: 0 };
      }
    } catch {
      return { satisfied: true, seeded: 0 };
    }
  }

  /**
   * Completeness gate beyond the endpoint ledger: unscoped negative claims,
   * anonymously-only-tested sensitive routes and unconsumed inconclusive leads.
   * Each deterministic blind spot is seeded at most once so this cannot spin.
   */
  private async runExtraFrontierGate(): Promise<{ satisfied: boolean; seeded: number }> {
    try {
      const spots = await computeTaskFrontierSpots(this.d.pool, this.store, this.d.task.id);
      if (spots.length === 0) return { satisfied: true, seeded: 0 };
      const seeded = await seedExtraFrontierSpots(this.d.pool, this.store, this.d.task.id, spots);
      if (seeded > 0) {
        this.notify();
        return { satisfied: false, seeded };
      }
      return { satisfied: true, seeded: 0 };
    } catch {
      return { satisfied: true, seeded: 0 };
    }
  }

  // --- worker loops ---------------------------------------------------------

  // One persistent worker: claim the next open intent, run it to settlement, repeat.
  // When the frontier is momentarily empty it idles briefly and re-checks so a freshly
  // planned intent is picked up without waiting for a batch barrier.
  private async workerLoop(): Promise<void> {
    while (!this.aborted) {
      const claimed = await this.claimBatch(1);
      if (this.aborted) return;
      const intent = claimed[0];
      if (!intent) {
        await this.sleep(IDLE_POLL_MS);
        continue;
      }
      await this.runIntent(intent);
    }
  }

  private async finish(status: "done" | "failed" | "timeout", reason: string): Promise<void> {
    try {
      await setStatus(this.d.pool, this.d.task.id, status, reason);
    } catch {
      /* leave the task as-is if the update fails */
    }
  }

  // --- goals ----------------------------------------------------------------

  private async ensureGoals(): Promise<void> {
    const goals = await this.store.listByKind("goal", 500);
    if (goals.length > 0) return;
    const primary = this.current();
    if (!primary) return;
    let written = 0;
    try {
      written = await decomposeGoals({
        provider: primary.provider,
        pool: this.d.pool,
        store: this.store,
        taskId: this.d.task.id,
        goal: this.d.task.goal,
        description: this.d.task.description,
        emit: this.emit,
        notify: this.notify,
        notifyGoal: (texts) => this.triggers.push({ kind: "goal", goals: texts }),
        opsec: this.opsec,
      });
    } catch {
      written = 0;
    }
    if (written === 0) await fallbackGoal(this.store, this.d.task.goal);
  }

  // --- planner --------------------------------------------------------------

  private async runPlanner(triggers: TriggerEvent[]) {
    this.lastModelError = "";
    for (let attempt = 0; attempt < Math.max(1, this.llm.length); attempt++) {
      const llm = this.current();
      if (!llm) return null;
      const planner = new Planner({
        provider: llm.provider,
        workDir: this.ensureRunDir(0),
        opsec: this.opsec,
        traffic: this.d.traffic,
        evidence: this.d.evidence,
        startTask: this.d.startTask,
      });
      try {
        const res = await planner.plan({
          taskId: this.d.task.id,
          store: this.store,
          pool: this.d.pool,
          goal: this.d.task.goal,
          triggers,
          emit: this.emit,
          notify: this.notify,
          notifyFinding: this.pushFinding,
          signal: this.abort.signal,
        });
        if (res.outcome.reason !== "model_error") return res;
        // Carry a billing/quota block across the failover chain so that if EVERY
        // profile fails, plannerLoop fails the task fast instead of idling.
        if (isBillingMessage(res.outcome.error ?? "")) this.lastModelError = res.outcome.error ?? "";
      } catch {
        /* rotate below */
      }
      this.rotateLlm();
    }
    return null;
  }

  // --- workers --------------------------------------------------------------

  private workerLimit(): number {
    return Math.max(1, this.d.task.workerCount || DEFAULT_WORKERS);
  }

  /** Claims up to `limit` open frontier intents (each claimed to a distinct owner). */
  private async claimBatch(limit: number): Promise<Node[]> {
    const frontier = await this.store.frontier(limit);
    const claimed: Node[] = [];
    for (const n of frontier) {
      if (claimed.length >= limit) break;
      const owner = workerSessionId(this.store.id, n.id);
      if (await this.store.claimIntent(n.id, owner)) claimed.push(n);
    }
    return claimed;
  }

  private async runIntent(intent: Node): Promise<void> {
    const runDir = this.ensureRunDir(intent.id);
    let res = await this.runWorker(intent, runDir);
    // A `model_error` is a transient provider failure; re-run the whole intent a
    // bounded number of times (rotating the profile pool between tries) before
    // falling through to `blocked`. Skipped once stopping so pause/stop is honored.
    for (let retry = 1; !this.stopping && res.reason === "model_error" && retry <= MODEL_ERROR_RETRIES; retry++) {
      this.rotateLlm();
      await this.sleep(600 * retry);
      if (this.stopping) break;
      res = await this.runWorker(intent, runDir);
    }
    if (this.stopping) return; // pause/stop: leave state for the manager to reconcile
    try {
      switch (res.reason) {
        case "completed":
          await this.store.setIntentState(intent.id, "done");
          break;
        case "max_turns":
        case "max_tokens":
        case "timeout":
          await this.store.setIntentState(intent.id, "exhausted");
          break;
        case "aborted_streaming":
        case "aborted_tools":
          await this.store.reopenIntent(intent.id);
          return;
        default:
          await this.store.setIntentState(intent.id, "blocked");
      }
    } catch {
      /* state CAS races are benign */
    }
    // Enrich the done trigger so the planner sees WHAT this worker concluded and
    // which facts/findings it yielded — the reference renders the worker's output
    // conclusion + yielded fact ids on every wake-up; without it the planner re-plans
    // blind to the just-finished result and converges early.
    let summary = "";
    try {
      const n = await this.store.getNode(intent.id);
      if (n && typeof n.payload?.summary === "string") summary = n.payload.summary;
    } catch {
      /* best-effort */
    }
    let factIds: number[] = [];
    try {
      factIds = await this.store.factsYielded(intent.id);
    } catch {
      /* best-effort */
    }
    // Multi-step chaining: if the worker's conclusion mentions a chain trigger (valid
    // session / leaked secret, JWT key or DB creds / heapdump / upload point / SQLi /
    // actuator), deterministically seed the matching follow-up intent instead of
    // relying on the LLM to remember to chain. Deduped per rule across the whole run.
    let chainAdded = 0;
    try {
      chainAdded = await seedChainIntents(this.d.pool, this.store, this.d.task.id, [summary, res.outcome.text], this.chainSeen);
    } catch {
      chainAdded = 0;
    }
    this.triggers.push({ kind: "done", intentId: intent.id, summary, detail: truncate(res.outcome.text, 800), factIds });
    if (chainAdded > 0) {
      this.triggers.push({ kind: "finding", intentId: intent.id, detail: `已依据本次结果自动生成 ${chainAdded} 个利用链后续意图` });
    }
    // Wake the planner immediately with this worker's conclusion + yielded facts so it
    // can fan out the next narrow follow-up while the other workers keep running.
    this.notify();
  }

  private async runWorker(intent: Node, runDir: string): Promise<ExecuteResult> {
    let last: ExecuteResult | null = null;
    for (let attempt = 0; attempt < Math.max(1, this.llm.length); attempt++) {
      const llm = this.current();
      if (!llm) break;
      const worker = new Worker({
        provider: llm.provider,
        opsec: this.opsec,
        proxyEnv: this.d.proxyEnv,
        traffic: this.d.traffic,
        evidence: this.d.evidence,
        startTask: this.d.startTask,
      });
      try {
        const res = await worker.execute({
          taskId: this.d.task.id,
          store: this.store,
          pool: this.d.pool,
          intent,
          runDir,
          emit: this.emit,
          notify: this.notify,
          notifyFinding: this.pushFinding,
          signal: this.abort.signal,
        });
        if (res.reason !== "model_error") return res;
        last = res;
      } catch {
        /* rotate below */
      }
      this.rotateLlm();
    }
    return last ?? { reason: "model_error", writes: { intents: 0, facts: 0, findings: 0, assets: 0, goals: 0 }, outcome: { reason: "model_error", text: "", usage: { inputTokens: 0, outputTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0 }, turns: 0 } };
  }
}

/** Caps a worker-output blob so the trigger context does not bloat each round. */
function truncate(s: string, n: number): string {
  const r = Array.from(s);
  return r.length <= n ? s : r.slice(0, n).join("") + " …（已截断）";
}
