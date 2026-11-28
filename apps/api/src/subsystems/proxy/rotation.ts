import type { ProxyPoolStoredEntry } from "./pool.js";
import { maskSecrets } from "./validate.js";

// Pure proxy-pool rotation/health helpers (mirrors the reference's
// markProxyProbeLocked / rotation selection). Kept IO-free so the background
// supervisor and the management routes share one code path and the decision
// logic is unit-testable.

export interface ProbeOutcome {
  ok: boolean;
  latency_ms: number;
  exit_ip?: string;
  error?: string;
}

/**
 * Applies one probe result to a pool entry: records latency/exit IP, resets the
 * failure streak on success, and marks the entry "unhealthy-cooling" once the
 * consecutive-failure count reaches the threshold (mirrors markProxyProbeLocked).
 */
export function applyProbeResult(e: ProxyPoolStoredEntry, res: ProbeOutcome, threshold: number): void {
  e.last_checked_at = new Date().toISOString();
  e.latency_ms = res.latency_ms;
  if (res.exit_ip) e.egress_ip = res.exit_ip;
  if (res.ok) {
    e.consecutive_failures = 0;
    e.last_error = "";
    e.health = "healthy";
  } else {
    e.consecutive_failures = (e.consecutive_failures || 0) + 1;
    e.last_error = maskSecrets(res.error ?? "");
    if (e.consecutive_failures >= threshold) e.health = "unhealthy-cooling";
  }
}

/** True when a cooling entry's cooldown has elapsed and it may be re-probed. */
export function isCoolingExpired(e: ProxyPoolStoredEntry, nowMs: number, cooldownSeconds: number): boolean {
  if (e.health !== "unhealthy-cooling") return false;
  const last = e.last_checked_at ? Date.parse(e.last_checked_at) : Number.NaN;
  if (!Number.isFinite(last)) return true;
  return nowMs - last >= cooldownSeconds * 1000;
}

/** Whether an enabled entry is eligible for a routine health probe right now. */
export function eligibleForProbe(e: ProxyPoolStoredEntry, nowMs: number, cooldownSeconds: number): boolean {
  if (!e.enabled || !e.raw_url) return false;
  if (e.health === "unhealthy-cooling" && !isCoolingExpired(e, nowMs, cooldownSeconds)) return false;
  return true;
}

/**
 * Picks the next active id for timed rotation. Sequential advances to the next
 * usable entry (wrapping); random picks a different usable entry. Entries that
 * are disabled, lack a raw URL, or are cooling are skipped. Returns `active`
 * unchanged when there is no alternative.
 */
export function nextRotation(entries: ProxyPoolStoredEntry[], active: string, strategy: string): string {
  const usable = entries.filter((e) => e.enabled && e.raw_url && e.health !== "unhealthy-cooling");
  if (usable.length === 0) return active;
  if (usable.length === 1) return usable[0]!.id;
  if (strategy === "random") {
    const others = usable.filter((e) => e.id !== active);
    if (others.length === 0) return active;
    return others[Math.floor(Math.random() * others.length)]!.id;
  }
  const idx = usable.findIndex((e) => e.id === active);
  if (idx < 0) return usable[0]!.id;
  return usable[(idx + 1) % usable.length]!.id;
}
