import type { Activity } from "../db/exploration.js";

// Per-task in-process pub/sub for live activity events (mirrors
// server/broadcast.go). The engine publishes each appended activity at its emit
// point; SSE handlers subscribe per task. Storage (activity table) and the live
// stream share the same publish call so they never diverge.

export type ActivityListener = (a: Activity) => void;

export class Broadcaster {
  private readonly subs = new Map<string, Set<ActivityListener>>();

  /** Subscribes to a task's activity; returns an unsubscribe function. */
  subscribe(task: string, cb: ActivityListener): () => void {
    let set = this.subs.get(task);
    if (!set) {
      set = new Set();
      this.subs.set(task, set);
    }
    set.add(cb);
    return () => {
      const s = this.subs.get(task);
      if (!s) return;
      s.delete(cb);
      if (s.size === 0) this.subs.delete(task);
    };
  }

  /** Fans an activity out to all subscribers; a throwing listener is isolated. */
  publish(task: string, a: Activity): void {
    const set = this.subs.get(task);
    if (!set) return;
    for (const cb of set) {
      try {
        cb(a);
      } catch {
        /* a broken subscriber must not break the engine */
      }
    }
  }
}
