import type { Pool } from "pg";
import { getSetting, setSetting } from "./settings.js";

// Global LLM retry policy (mirrors db/llmretry.go + server/llmretry.go). Five
// layers of "attempts + interval"; only Connect/Empty/Stream are per-request
// (a profile may override them), while Breaker/Intent are process-wide. Stored
// as one JSON value under the `llm_retry_policy` settings key — a missing or
// unparseable value yields the zero policy (every layer on its built-in default).

const SETTING_LLM_RETRY_POLICY = "llm_retry_policy";

/** One layer's knob pair. 0 attempts = built-in default; -1 = off; >0 = that value. */
export interface RetryRule {
  attempts: number;
  interval_ms: number;
}

export interface LlmRetryPolicy {
  connect: RetryRule;
  empty: RetryRule;
  stream: RetryRule;
  breaker: RetryRule;
  intent: RetryRule;
}

const MAX_RETRY_ATTEMPTS = 20;
const MAX_RETRY_INTERVAL_MS = 3600_000; // 1h

export function zeroRule(): RetryRule {
  return { attempts: 0, interval_ms: 0 };
}

export function zeroPolicy(): LlmRetryPolicy {
  return { connect: zeroRule(), empty: zeroRule(), stream: zeroRule(), breaker: zeroRule(), intent: zeroRule() };
}

/** Pulls a rule's values back into the sane band (attempts [-1,20], interval [0,1h]). */
export function clampRule(r: RetryRule): RetryRule {
  let attempts = Math.trunc(Number(r.attempts) || 0);
  let interval = Math.trunc(Number(r.interval_ms) || 0);
  if (attempts < -1) attempts = -1;
  if (attempts > MAX_RETRY_ATTEMPTS) attempts = MAX_RETRY_ATTEMPTS;
  if (interval < 0) interval = 0;
  if (interval > MAX_RETRY_INTERVAL_MS) interval = MAX_RETRY_INTERVAL_MS;
  return { attempts, interval_ms: interval };
}

export function clampPolicy(p: LlmRetryPolicy): LlmRetryPolicy {
  return {
    connect: clampRule(p.connect),
    empty: clampRule(p.empty),
    stream: clampRule(p.stream),
    breaker: clampRule(p.breaker),
    intent: clampRule(p.intent),
  };
}

/** Fills each unset field from fallback (a profile override layered on the global). */
export function ruleOr(r: RetryRule, fallback: RetryRule): RetryRule {
  return {
    attempts: r.attempts === 0 ? fallback.attempts : r.attempts,
    interval_ms: r.interval_ms === 0 ? fallback.interval_ms : r.interval_ms,
  };
}

function ruleFrom(raw: unknown): RetryRule {
  if (raw && typeof raw === "object") {
    const o = raw as Record<string, unknown>;
    return clampRule({ attempts: Number(o.attempts) || 0, interval_ms: Number(o.interval_ms) || 0 });
  }
  return zeroRule();
}

/** Reads the global retry policy; missing/unparseable → zero policy. */
export async function getLlmRetryPolicy(pool: Pool): Promise<LlmRetryPolicy> {
  const raw = await getSetting(pool, SETTING_LLM_RETRY_POLICY);
  if (raw === null || raw.trim() === "") return zeroPolicy();
  try {
    const o = JSON.parse(raw) as Record<string, unknown>;
    return clampPolicy({
      connect: ruleFrom(o.connect),
      empty: ruleFrom(o.empty),
      stream: ruleFrom(o.stream),
      breaker: ruleFrom(o.breaker),
      intent: ruleFrom(o.intent),
    });
  } catch {
    return zeroPolicy();
  }
}

/** Persists the global retry policy (clamped first). */
export async function setLlmRetryPolicy(pool: Pool, p: LlmRetryPolicy): Promise<LlmRetryPolicy> {
  const clamped = clampPolicy(p);
  await setSetting(pool, SETTING_LLM_RETRY_POLICY, JSON.stringify(clamped));
  return clamped;
}
