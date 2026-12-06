import type { Pool } from "pg";
import type { AppConfig } from "../config.js";
import type { Broadcaster } from "../streaming/broadcaster.js";
import { getTask } from "../db/tasks.js";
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
}

export class Manager {
  private readonly engines = new Map<number, Engine>();

  constructor(private readonly d: ManagerDeps) {}

  isRunning(taskId: number): boolean {
    return this.engines.has(taskId);
  }

  runningCount(): number {
    return this.engines.size;
  }

  /** Starts a task's engine in the background. Returns false if unknown/already running. */
  async start(taskId: number): Promise<boolean> {
    if (this.engines.has(taskId)) return false;
    const task = await getTask(this.d.pool, taskId);
    if (!task) return false;
    const engine = new Engine({ pool: this.d.pool, config: this.d.config, task, broadcaster: this.d.broadcaster, proxyEnv: this.d.proxyEnv });
    this.engines.set(taskId, engine);
    void engine.run().finally(() => {
      if (this.engines.get(taskId) === engine) this.engines.delete(taskId);
    });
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

  /** Aborts every running engine (server shutdown). */
  shutdown(): void {
    for (const engine of this.engines.values()) engine.requestStop("shutdown");
    this.engines.clear();
  }
}
