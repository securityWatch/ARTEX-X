import { getChannel } from "./channels.js";

// Secret masking + update-merge for channel configs (mirrors notify/mask.go).
// Credentials are never echoed to the browser: the API returns masked values,
// and a masked value submitted back means "keep the stored one". A destination
// change (where messages go) forces the operator to re-state every credential —
// otherwise anyone who can PATCH a channel could point a stored secret at their
// own endpoint and have the server send it there.

export const MASKED_PREFIX = "__masked__";

/** Builds a masked sentinel, exposing only the last 6 chars as a recognition hint. */
export function maskedValue(secret: string): string {
  if (secret.length <= 6) return MASKED_PREFIX;
  return MASKED_PREFIX + ":…" + secret.slice(-6);
}

export function isMasked(v: string): boolean {
  return v.startsWith(MASKED_PREFIX);
}

function secretSet(kind: string): Set<string> {
  const ch = getChannel(kind);
  return new Set(ch ? ch.secretKeys : []);
}

/** Returns a copy of cfg with credential fields replaced by masked sentinels. */
export function maskConfig(kind: string, cfg: Record<string, unknown>): Record<string, unknown> {
  const ch = getChannel(kind);
  if (!ch) return {}; // unknown kind: never leak a possibly-credentialed config
  const secrets = new Set(ch.secretKeys);
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(cfg)) {
    if (!secrets.has(k)) {
      out[k] = v;
      continue;
    }
    if (typeof v === "string") out[k] = maskedValue(v);
    else out[k] = MASKED_PREFIX; // nested (e.g. headers): mask as one whole
  }
  return out;
}

/**
 * Merges an incoming partial config onto the stored one:
 *   - masked string → keep stored value (unchanged)
 *   - blank string  → explicitly clear (delete key)
 *   - other         → overwrite
 *   - stored keys absent from incoming → kept
 */
export function mergeConfig(
  stored: Record<string, unknown>,
  incoming: Record<string, unknown>,
): Record<string, unknown> {
  const out: Record<string, unknown> = { ...stored };
  for (const [k, v] of Object.entries(incoming)) {
    if (typeof v === "string") {
      if (isMasked(v)) continue;
      if (v.trim() === "") {
        delete out[k];
        continue;
      }
      out[k] = v;
      continue;
    }
    out[k] = v;
  }
  return out;
}

function isBlank(v: unknown): boolean {
  if (v === null || v === undefined) return true;
  return typeof v === "string" && v.trim() === "";
}

function sameConfigValue(a: unknown, b: unknown): boolean {
  if (isBlank(a) && isBlank(b)) return true;
  try {
    return JSON.stringify(a) === JSON.stringify(b);
  } catch {
    return false;
  }
}

function rejectMaskedInContainers(incoming: Record<string, unknown>, secrets: string[]): string | null {
  for (const key of secrets) {
    if (!(key in incoming)) continue;
    const raw = incoming[key];
    if (typeof raw === "string") continue;
    let encoded: string;
    try {
      encoded = JSON.stringify(raw) ?? "";
    } catch {
      continue;
    }
    if (encoded.includes(MASKED_PREFIX)) {
      return `字段 ${key} 的内容里含掩码标记 "${MASKED_PREFIX}"：该字段只能整体留空表示沿用、或整体提交新值，不能在结构体内部夹带掩码占位`;
    }
  }
  return null;
}

export interface DestinationChangedError {
  changed: string[];
  missing: string[];
}

/**
 * Merge for the channel UPDATE path. If any destination key changed, the caller
 * must explicitly state every credential key (new value, or explicit empty to
 * clear). A masked value / omitted credential is rejected in that case.
 *
 * Returns the merged config, or a DestinationChangedError-shaped error message.
 */
export function prepareConfigUpdate(
  kind: string,
  stored: Record<string, unknown>,
  incoming: Record<string, unknown>,
): { config: Record<string, unknown>; error?: undefined } | { error: string; config?: undefined } {
  const ch = getChannel(kind);
  if (!ch) return { error: `渠道类型 "${kind}" 未注册` };
  const secrets = ch.secretKeys;
  const destinations = ch.destinationKeys;

  // Must run before the early return: catches a sentinel smuggled inside a
  // structured field even when the destination is unchanged.
  const reject = rejectMaskedInContainers(incoming, secrets);
  if (reject) return { error: reject };

  const changed: string[] = [];
  for (const key of destinations) {
    if (!(key in incoming)) continue;
    const raw = incoming[key];
    if (typeof raw === "string" && isMasked(raw)) continue;
    if (!sameConfigValue(raw, stored[key])) changed.push(key);
  }
  if (changed.length === 0) {
    return { config: mergeConfig(stored, incoming) };
  }

  const missing: string[] = [];
  for (const key of secrets) {
    if (!(key in incoming)) {
      missing.push(key);
      continue;
    }
    const raw = incoming[key];
    if (typeof raw === "string" && isMasked(raw)) missing.push(key);
  }
  if (missing.length > 0) {
    return {
      error:
        "目标地址（" +
        changed.join("、") +
        "）已变更，请同时重新填写凭据字段（" +
        missing.join("、") +
        "）：填入新值，或显式留空表示不再需要凭据。原凭据只对旧地址有效，继续沿用等于把它交给新地址。",
    };
  }
  return { config: mergeConfig(stored, incoming) };
}

// Re-exported for callers that only need the secret-key set.
export { secretSet };
