/**
 * Per-host request pacing for network tools. Off by default; set
 * ARTEX_X_NOISE_PROFILE=quiet|balanced|aggressive. Enforces rate, burst,
 * in-flight limit, jitter, and 429/503 backoff. This is a client-side courtesy
 * control, not a correctness boundary (request policy remains the hard gate).
 */

export interface NoiseProfile {
  name: "quiet" | "balanced" | "aggressive";
  ratePerSecond: number;
  burst: number;
  maxInFlight: number;
  jitterMs: number;
  backoffBaseMs: number;
  backoffMaxMs: number;
}

export const NOISE_PROFILES: Record<NoiseProfile["name"], NoiseProfile> = {
  quiet: { name: "quiet", ratePerSecond: 0.5, burst: 1, maxInFlight: 1, jitterMs: 200, backoffBaseMs: 15000, backoffMaxMs: 120000 },
  balanced: { name: "balanced", ratePerSecond: 2, burst: 2, maxInFlight: 2, jitterMs: 80, backoffBaseMs: 8000, backoffMaxMs: 60000 },
  aggressive: { name: "aggressive", ratePerSecond: 8, burst: 4, maxInFlight: 4, jitterMs: 20, backoffBaseMs: 2000, backoffMaxMs: 15000 },
};

export function noiseProfileFromEnv(env: NodeJS.ProcessEnv = process.env): NoiseProfile | null {
  const raw = (env.ARTEX_X_NOISE_PROFILE ?? "").trim().toLowerCase();
  if (raw === "quiet" || raw === "balanced" || raw === "aggressive") return NOISE_PROFILES[raw];
  return null;
}

function hostOf(raw: string): string | null {
  try {
    return new URL(raw).hostname.toLowerCase();
  } catch {
    return null;
  }
}

function abortError(): Error {
  return Object.assign(new Error("aborted while waiting for noise governor"), { name: "AbortError" });
}

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(abortError());
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = (): void => {
      clearTimeout(timer);
      reject(abortError());
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

interface HostState {
  tokens: number;
  lastAt: number;
  inFlight: number;
  backoffUntil: number;
  backoffCount: number;
}

export class NoiseGovernor {
  private readonly hosts = new Map<string, HostState>();
  private inFlight = 0;

  constructor(
    readonly profile: NoiseProfile,
    private readonly now: () => number = () => Date.now(),
  ) {}

  private state(host: string): HostState {
    let s = this.hosts.get(host);
    if (!s) {
      s = { tokens: this.profile.burst, lastAt: this.now(), inFlight: 0, backoffUntil: 0, backoffCount: 0 };
      this.hosts.set(host, s);
    }
    return s;
  }

  private refill(s: HostState): void {
    const at = this.now();
    const elapsed = Math.max(0, at - s.lastAt);
    s.tokens = Math.min(this.profile.burst, s.tokens + (elapsed / 1000) * this.profile.ratePerSecond);
    s.lastAt = at;
  }

  /** Waits until rate/burst/in-flight/backoff allow a request to these URLs. */
  async acquire(urls: readonly string[], signal?: AbortSignal): Promise<{ hosts: string[]; release: (result: string) => void }> {
    const hosts = Array.from(new Set(urls.map(hostOf).filter((x): x is string => x !== null)));
    const keys = hosts.length > 0 ? hosts : ["<local>"];
    for (;;) {
      if (signal?.aborted) throw abortError();
      if (this.inFlight >= this.profile.maxInFlight) {
        await sleep(20, signal);
        continue;
      }
      const at = this.now();
      let waitMs = 0;
      for (const host of keys) {
        const s = this.state(host);
        this.refill(s);
        waitMs = Math.max(waitMs, s.backoffUntil - at);
        if (s.tokens < 1) waitMs = Math.max(waitMs, Math.ceil(((1 - s.tokens) / this.profile.ratePerSecond) * 1000));
      }
      if (waitMs > 0) {
        await sleep(Math.min(250, Math.max(5, waitMs)), signal);
        continue;
      }
      this.inFlight += 1;
      for (const host of keys) {
        const s = this.state(host);
        this.refill(s);
        s.tokens = Math.max(0, s.tokens - 1);
        s.inFlight += 1;
      }
      if (this.profile.jitterMs > 0) await sleep(Math.floor(Math.random() * this.profile.jitterMs), signal);
      let released = false;
      return {
        hosts: keys,
        release: (result: string) => {
          if (released) return;
          released = true;
          this.inFlight = Math.max(0, this.inFlight - 1);
          const at = this.now();
          const limited = /\b429\b|\b503\b|too many requests|rate.?limit/i.test(result);
          for (const host of keys) {
            const s = this.state(host);
            s.inFlight = Math.max(0, s.inFlight - 1);
            if (limited) {
              s.backoffCount += 1;
              const wait = Math.min(this.profile.backoffMaxMs, this.profile.backoffBaseMs * 2 ** (s.backoffCount - 1));
              s.backoffUntil = Math.max(s.backoffUntil, at + wait);
              s.tokens = 0;
            } else {
              s.backoffCount = 0;
            }
          }
        },
      };
    }
  }

  /** True while a host is in a 429/503 cooldown (for diagnostics/tests). */
  isBackedOff(host: string): boolean {
    const s = this.hosts.get(host.toLowerCase());
    return !!s && s.backoffUntil > this.now();
  }
}

const governors = new Map<number, NoiseGovernor>();

export function noiseGovernor(rootTaskId: number): NoiseGovernor | null {
  const profile = noiseProfileFromEnv();
  if (!profile) return null;
  let g = governors.get(rootTaskId);
  if (!g) {
    g = new NoiseGovernor(profile);
    governors.set(rootTaskId, g);
  }
  return g;
}
