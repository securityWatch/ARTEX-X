import { createHash } from "node:crypto";

/**
 * Detect tarpit endpoints: a URL that keeps returning the same response to
 * repeated probes is burning budget without yielding new information.
 *
 * State is kept per root task (all child workers share it) and is deliberately
 * in-memory: it only needs to survive a single task run. The detector never
 * trusts target content as an instruction; it only blocks a further request to
 * the same endpoint and returns a local, trusted tool error.
 */

export interface TarpitOptions {
  threshold?: number;
  repeatWindowMs?: number;
  blockMs?: number;
  now?: () => number;
}

interface EndpointState {
  hash: string;
  count: number;
  lastAt: number;
  blockedUntil: number;
  blockReason: string;
}

const DEFAULTS = {
  // The reference uses 80 consecutive stagnant responses (configurable with
  // ARTEX_BASH_PREEMPT_REPEAT); the same knob is exposed under our prefix.
  threshold: 80,
  repeatWindowMs: 10 * 60 * 1000,
  blockMs: 5 * 60 * 1000,
};

/** Canonical endpoint key: origin + pathname, ignoring query noise. */
export function tarpitEndpointKey(raw: string): string | null {
  try {
    const u = new URL(raw);
    const path = u.pathname || "/";
    return `${u.origin.toLowerCase()}${path}`;
  } catch {
    return null;
  }
}

/** Strip volatile headers/timestamps and collapse whitespace before hashing. */
export function responseFingerprint(content: string): string {
  const normalized = content
    .replace(/\r\n/g, "\n")
    .split("\n")
    .filter((line) => !/^(?:date|set-cookie|set-cookie2|expires|age|etag|last-modified|server-timing|x-request-id|x-trace-id|connection|keep-alive)\s*:/i.test(line))
    .join("\n")
    .replace(/[ \t]+/g, " ")
    .trim();
  return createHash("sha256").update(normalized).digest("hex");
}

export class TarpitDetector {
  private readonly states = new Map<string, EndpointState>();
  private readonly threshold: number;
  private readonly repeatWindowMs: number;
  private readonly blockMs: number;
  private readonly now: () => number;

  constructor(opts: TarpitOptions = {}) {
    const envThreshold = Number.parseInt(process.env.ARTEX_X_BASH_PREEMPT_REPEAT ?? "", 10);
    this.threshold = Math.max(
      2,
      Math.floor(opts.threshold ?? (Number.isFinite(envThreshold) && envThreshold > 0 ? envThreshold : DEFAULTS.threshold)),
    );
    this.repeatWindowMs = opts.repeatWindowMs ?? DEFAULTS.repeatWindowMs;
    this.blockMs = opts.blockMs ?? DEFAULTS.blockMs;
    this.now = opts.now ?? (() => Date.now());
  }

  /**
   * Record one tool result for every endpoint mentioned in the request.
   * Returns the trusted block reason when this call crossed the threshold.
   */
  record(urls: readonly string[], content: string): string | null {
    const hash = responseFingerprint(content);
    const at = this.now();
    let hit: string | null = null;
    const seen = new Set<string>();
    for (const raw of urls) {
      const key = tarpitEndpointKey(raw);
      if (!key || seen.has(key)) continue;
      seen.add(key);
      const prev = this.states.get(key);
      if (!prev || prev.hash !== hash || at - prev.lastAt > this.repeatWindowMs) {
        this.states.set(key, { hash, count: 1, lastAt: at, blockedUntil: 0, blockReason: "" });
        continue;
      }
      prev.count += 1;
      prev.lastAt = at;
      if (prev.count >= this.threshold) {
        prev.blockedUntil = at + this.blockMs;
        prev.blockReason =
          `stagnation preempted (Bash hot-loop): tarpit endpoint ${key} returned the same response ${prev.count} times ` +
          `(${this.threshold}-repeat threshold); stop the current loop and switch route/method/payload`;
        hit = prev.blockReason;
      }
    }
    return hit;
  }

  /** Return the trusted block reason while the endpoint is in tarpit cooldown. */
  check(urls: readonly string[]): string | null {
    const at = this.now();
    for (const raw of urls) {
      const key = tarpitEndpointKey(raw);
      if (!key) continue;
      const st = this.states.get(key);
      if (st && st.blockedUntil > at) return st.blockReason;
    }
    return null;
  }

  get size(): number {
    return this.states.size;
  }
}

const detectors = new Map<number, TarpitDetector>();

export function tarpitDetector(rootTaskId: number): TarpitDetector {
  let d = detectors.get(rootTaskId);
  if (!d) {
    d = new TarpitDetector();
    detectors.set(rootTaskId, d);
  }
  return d;
}
