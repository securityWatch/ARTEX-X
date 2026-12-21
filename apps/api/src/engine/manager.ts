import type { Pool } from "pg";
import type { AppConfig } from "../config.js";
import type { Broadcaster } from "../streaming/broadcaster.js";
import type { Traffic } from "../subsystems/traffic/store.js";
import type { EvidenceStore } from "../subsystems/evidence/store.js";
import { getTask, listResumableTasks, settleInterruptedRunSegment } from "../db/tasks.js";
import { Engine } from "./engine.js";

// Manager tracks one running Engine per task and owns start/stop/pause/resume
// (ported from server/manager.go lifecycle surface). start() is non-blocking: the
// engine runs in the background and is removed from the registry when it settles.
// A second start on an already-running task is a no-op (admission).

export interface ManagerDeps {
  pool: Pool;
  config: AppConfig;
  broadcaster: Broadcaster;
  /** Extra Bash env for workers (traffic-capture proxy); see EngineDeps.proxyEnv. */
  proxyEnv?: () => Record<string, string>;
  /** Current recorded-traffic store (used by diff_identity tool). */
  traffic?: () => Traffic | null;
  /** Immutable finding-traffic snapshot store for traffic-bound proof. */
  evidence?: EvidenceStore | null;
}

export class Manager {
  private readonly engines = new Map<number, Engine>();
  private readonly runs = new Map<number, Promise<void>>();
  private readonly pump: NodeJS.Timeout;

  constructor(private readonly d: ManagerDeps) {
    // Dispatchers create child rows and then call startTask; if that callback is
    // missed (e.g. a transient start failure), accepted discoveries would sit in
    // `created` forever. This small reconciler makes child auto-start idempotent.
    this.pump = setInterval(() => void this.startAcceptedChildren().catch(() => {}), 5000);
    this.pump.unref?.();
  }

  private async startAcceptedChildren(): Promise<void> {
    const result = await this.d.pool.query<{ id: string }>(
      `SELECT DISTINCT t.id
         FROM tasks t
        WHERE t.status = 'created'
          AND t.parent_task_id IS NOT NULL
          AND t.deleted_at IS NULL
          AND EXISTS (
            SELECT 1 FROM discovery_events d
             WHERE d.owner_task_id = t.id AND d.root_task_id = t.root_task_id
          )
        ORDER BY t.id
        LIMIT 20`,
    );
    for (const row of result.rows) await this.start(Number(row.id));
  }

  /**
   * Reattaches engines to tasks that were live when the process last exited.
   * Intents/facts/findings/assets are already in PostgreSQL, so the engine
   * resumes from the persisted frontier rather than starting over.
   */
  async resumeInterruptedTasks(): Promise<number> {
    const tasks = await listResumableTasks(this.d.pool);
    let resumed = 0;
    for (const task of tasks) {
      if (this.engines.has(task.id)) continue;
      try {
        if (await this.start(task.id)) resumed += 1;
      } catch {
        /* a single broken task must not stop the others from resuming */
      }
    }
    return resumed;
  }

  isRunning(taskId: number): boolean {
    return this.engines.has(taskId);
  }

  runningCount(): number {
    return this.engines.size;
  }

  /** Starts a task's engine in the background. Returns false if unknown/already running. */
  async start(taskId: number): Promise<boolean> {
    if (this.engines.has(taskId)) return false;
    let task = await getTask(this.d.pool, taskId);
    if (!task) return false;
    // A stale run segment means the previous process died while this task was
    // running. Settle it against the last activity timestamp before constructing
    // the new engine, so the resumed budget does not include downtime.
    if (task.runSegmentStartedAt) {
      await settleInterruptedRunSegment(this.d.pool, task.id);
      task = await getTask(this.d.pool, taskId);
      if (!task) return false;
    }
    const engine = new Engine({
      pool: this.d.pool,
      config: this.d.config,
      task,
      broadcaster: this.d.broadcaster,
      proxyEnv: this.d.proxyEnv,
      startTask: (childId) => this.start(childId),
      traffic: this.d.traffic?.() ?? null,
      evidence: this.d.evidence ?? null,
    });
    this.engines.set(taskId, engine);
    const run = engine.run().finally(() => {
      if (this.engines.get(taskId) === engine) this.engines.delete(taskId);
      this.runs.delete(taskId);
    });
    this.runs.set(taskId, run);
    return true;
  }

  /** Requests a running engine to stop/pause (async settle happens in run()). */
  requestStop(taskId: number, reason: string): boolean {
    const engine = this.engines.get(taskId);
    if (!engine) return false;
    engine.requestStop(reason);
    return true;
  }

  pause(taskId: number): boolean {
    return this.requestStop(taskId, "paused");
  }

  async resume(taskId: number): Promise<boolean> {
    return this.start(taskId);
  }

  /** Aborts every running engine and waits briefly for their checkpoint writes. */
  async shutdown(): Promise<void> {
    clearInterval(this.pump);
    for (const engine of this.engines.values()) engine.requestStop("shutdown");
    const pending = [...this.runs.values()];
    if (pending.length > 0) {
      await Promise.race([
        Promise.allSettled(pending).then(() => undefined),
        new Promise<void>((resolve) => setTimeout(resolve, 10_000).unref?.()),
      ]);
    }
    this.engines.clear();
  }
}
