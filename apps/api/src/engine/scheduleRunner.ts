import type { Db } from "../db/pool.js";
import type { Manager } from "./manager.js";
import {
  listTaskSchedules,
  recordScheduleHistory,
  setScheduleWindowState,
  type TaskSchedule,
} from "../db/schedules.js";
import { getTask } from "../db/tasks.js";
import { computeScheduleWindow } from "./scheduleWindow.js";

// Background schedule runner (mirrors the reference's time.NewTicker loop). Every
// tick it evaluates each enabled schedule's time window and, when a new window
// opens, resumes the bound tasks (unless already running / finished); when a
// window closes it flips status back to waiting (or completed for a once plan).
// Per-window firing is deduped via last_window_key so a window fires exactly once.

const TICK_MS = 20_000;

export class ScheduleRunner {
  private timer: ReturnType<typeof setInterval> | null = null;
  private ticking = false;

  constructor(
    private readonly pool: Db,
    private readonly manager: Manager,
  ) {}

  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => {
      void this.tick().catch(() => {});
    }, TICK_MS);
    // Don't keep the process alive solely for the scheduler.
    this.timer.unref?.();
    // Evaluate once shortly after boot so schedules active at startup fire.
    void this.tick().catch(() => {});
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async tick(): Promise<void> {
    if (this.ticking) return; // avoid overlapping ticks on a slow DB
    this.ticking = true;
    try {
      const now = new Date();
      let schedules: TaskSchedule[];
      try {
        schedules = await listTaskSchedules(this.pool);
      } catch {
        return;
      }
      for (const s of schedules) {
        if (!s.enabled) continue;
        try {
          await this.evaluate(s, now);
        } catch {
          // Isolate one bad schedule from the rest of the tick.
        }
      }
    } finally {
      this.ticking = false;
    }
  }

  private async evaluate(s: TaskSchedule, now: Date): Promise<void> {
    const w = computeScheduleWindow(s, now);

    if (w.active) {
      if (s.lastWindowKey !== w.windowKey) {
        // Newly-opened window: resume every bound task once.
        const { started, errors } = await this.resumeBound(s);
        await setScheduleWindowState(this.pool, s.id, "running", w.windowKey, now, errors.join("；"));
        await recordScheduleHistory(this.pool, s.id, null, "running", true, `窗口开始，恢复 ${started} 个任务`);
      } else if (s.status !== "running") {
        // Already fired this window (e.g. service restarted mid-window): reassert status.
        await setScheduleWindowState(this.pool, s.id, "running", w.windowKey, now, s.lastError);
      }
      return;
    }

    // Not inside any window now.
    if (s.status === "running") {
      const closed = s.scheduleType === "once" ? "completed" : "waiting";
      await setScheduleWindowState(this.pool, s.id, closed, s.lastWindowKey, now, s.lastError);
      await recordScheduleHistory(this.pool, s.id, null, "window-end", true, "窗口结束");
      return;
    }
    // A once plan whose single window already fired and elapsed is terminal.
    if (s.scheduleType === "once" && w.windowEnd && now.getTime() > w.windowEnd.getTime() && s.status !== "completed") {
      await setScheduleWindowState(this.pool, s.id, "completed", s.lastWindowKey, now, s.lastError);
    }
  }

  private async resumeBound(s: TaskSchedule): Promise<{ started: number; errors: string[] }> {
    let started = 0;
    const errors: string[] = [];
    for (const taskId of s.taskIds) {
      const t = await getTask(this.pool, taskId);
      if (!t) {
        errors.push(`任务 #${taskId} 未找到`);
        continue;
      }
      if (t.status === "done" || t.status === "failed" || t.status === "timeout") {
        errors.push(`任务 #${taskId} 已结束，跳过`);
        continue;
      }
      if (this.manager.isRunning(taskId)) {
        started++;
        continue;
      }
      await this.manager.resume(taskId);
      await recordScheduleHistory(this.pool, s.id, taskId, "resume", true, "窗口开始自动恢复");
      started++;
    }
    return { started, errors };
  }
}
