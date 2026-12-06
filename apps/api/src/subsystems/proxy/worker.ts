import type { Db } from "../../db/pool.js";
import { probeEgress, type EgressProbeResult } from "./egress.js";
import {
  appendSwitchLog,
  egressProbes,
  getHealthConfig,
  getRotateConfig,
  loadPool,
  savePool,
  selectHealthy,
} from "./pool.js";
import { applyProbeResult, eligibleForProbe, nextRotation } from "./rotation.js";

// Background proxy-pool supervisor (mirrors the reference's timed rotation +
// health-check loops from server/proxy_pool.go). Two duties share one tick:
//   • health: every health_check_interval_seconds, probe each eligible entry's
//     egress IP, update health/latency, and cool entries that cross the failure
//     threshold. Cooling entries are re-probed once their cooldown elapses.
//   • rotation: every rotate_interval_seconds (when timed rotation is on), switch
//     the active proxy to the next usable entry. When on-failure rotation is on
//     and the active proxy just cooled, switch away immediately.
// Pool state lives in settings; results are merged into a freshly-loaded copy
// so a concurrent manual edit is never clobbered by a stale snapshot.

const TICK_MS = 10_000;
const PROBE_TIMEOUT_MS = 10_000;
const PROBE_CONCURRENCY = 4;

/** Runs probe tasks with a bounded concurrency. */
async function probeWithLimit(tasks: Array<() => Promise<void>>): Promise<void> {
  let idx = 0;
  const workers = Array.from({ length: Math.min(PROBE_CONCURRENCY, tasks.length) }, async () => {
    while (idx < tasks.length) {
      const cur = idx++;
      await tasks[cur]!();
    }
  });
  await Promise.all(workers);
}

export class ProxyPoolWorker {
  private timer: ReturnType<typeof setInterval> | null = null;
  private busy = false;
  private lastHealthMs = 0;
  private lastRotateMs = 0;

  constructor(private readonly pool: Db) {}

  start(): void {
    if (this.timer) return;
    // Defer the first timed rotation by one interval so a restart never churns
    // the active proxy; run an initial health check promptly to learn pool state.
    this.lastRotateMs = Date.now();
    this.timer = setInterval(() => {
      void this.tick().catch(() => {});
    }, TICK_MS);
    this.timer.unref?.();
    void this.tick().catch(() => {});
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async tick(): Promise<void> {
    if (this.busy) return;
    this.busy = true;
    try {
      const now = Date.now();
      const hc = await getHealthConfig(this.pool);
      if (this.lastHealthMs === 0 || now - this.lastHealthMs >= hc.intervalSeconds * 1000) {
        this.lastHealthMs = now;
        await this.healthTick(now, hc.threshold, hc.cooldownSeconds);
      }
      const rc = await getRotateConfig(this.pool);
      if (rc.timed && now - this.lastRotateMs >= rc.intervalSeconds * 1000) {
        this.lastRotateMs = now;
        await this.rotateTick(rc.strategy);
      }
    } finally {
      this.busy = false;
    }
  }

  private async healthTick(nowMs: number, threshold: number, cooldownSeconds: number): Promise<void> {
    const probes = await egressProbes(this.pool);
    const { entries } = await loadPool(this.pool);
    const targets = entries.filter((e) => eligibleForProbe(e, nowMs, cooldownSeconds));
    if (targets.length === 0) return;

    const results = new Map<string, EgressProbeResult>();
    await probeWithLimit(
      targets.map((e) => async () => {
        const res = await probeEgress(e.raw_url, probes, PROBE_TIMEOUT_MS);
        results.set(e.id, res);
      }),
    );

    // Merge results by id into a fresh copy so concurrent edits survive.
    const fresh = await loadPool(this.pool);
    for (const e of fresh.entries) {
      const res = results.get(e.id);
      if (res) applyProbeResult(e, res, threshold);
    }

    const rc = await getRotateConfig(this.pool);
    let nextActive = fresh.active;
    const activeEntry = fresh.entries.find((x) => x.id === fresh.active);
    if (rc.onFailure && activeEntry && activeEntry.health === "unhealthy-cooling") {
      const cand = selectHealthy(fresh.entries, fresh.active, rc.strategy);
      if (cand && cand !== fresh.active) {
        await appendSwitchLog(this.pool, {
          at: new Date().toISOString(),
          from: fresh.active,
          to: cand,
          reason: "failure",
        });
        nextActive = cand;
      }
    }
    await savePool(this.pool, fresh.entries, nextActive);
  }

  private async rotateTick(strategy: string): Promise<void> {
    const { entries, active } = await loadPool(this.pool);
    const enabled = entries.filter((e) => e.enabled && e.raw_url);
    if (enabled.length < 2) return;
    const cand = nextRotation(entries, active, strategy);
    if (!cand || cand === active) return;
    await appendSwitchLog(this.pool, {
      at: new Date().toISOString(),
      from: active,
      to: cand,
      reason: "timed",
    });
    await savePool(this.pool, entries, cand);
  }
}
