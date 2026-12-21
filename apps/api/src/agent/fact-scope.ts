/**
 * Scoped facts and verified-scope labels (adapted from BaaRai/ARTEX #1846/#1858).
 *
 * Negative claims are only valid for the exact tuple that was tested: principal,
 * mode, method, route, host and status. A negative fact without a scope is stored
 * as inconclusive so the planner cannot generalise "not found once" into "the
 * whole application has no such vulnerability".
 */

export type FactOutcome = "observed" | "negative" | "inconclusive" | "incomplete";

export interface FactObservationScope {
  host?: string;
  route?: string;
  method?: string;
  status?: number;
  principal?: string;
  mode?: "sequential" | "race" | "raw_desync" | string;
}

export interface VerifiedScope extends FactObservationScope {
  principal: string;
  mode: string;
  method: string;
  status: number;
  route: string;
  host: string;
}

const OUTCOME_ALIASES: Record<string, FactOutcome> = {
  observed: "observed", positive: "observed", confirmed: "observed", found: "observed",
  negative: "negative", not_found: "negative", "not-found": "negative", absent: "negative",
  inconclusive: "inconclusive", unknown: "inconclusive",
  incomplete: "incomplete", checkpoint: "incomplete",
};
const NEGATIVE_TEXT_RE =
  /(未发现|未找到|未打到|不存在|没有发现|无漏洞|未命中|不可利用|not\s+vulnerable|no\s+vuln|not\s+found|absent)/i;
const NEGATIVE_SCOPE_KEYS = ["host", "route", "method"] as const;

function oneLine(s: unknown, max = 512): string {
  return typeof s === "string" ? s.replace(/\s+/g, " ").trim().slice(0, max) : "";
}

export function normalizeFactOutcome(raw: unknown, summary = ""): FactOutcome {
  const parsed = oneLine(raw, 40).toLowerCase().replace(/\s+/g, "_");
  if (parsed in OUTCOME_ALIASES) return OUTCOME_ALIASES[parsed]!;
  return NEGATIVE_TEXT_RE.test(summary) ? "negative" : "observed";
}

export function normalizeFactScope(raw: unknown): FactObservationScope | null {
  if (!raw || typeof raw !== "object") return null;
  const o = raw as Record<string, unknown>;
  const out: FactObservationScope = {};
  const host = oneLine(o.host, 255).toLowerCase().replace(/^\[|\]$/g, "");
  if (host) out.host = host;
  const route = oneLine(o.route ?? o.path, 500);
  if (route) {
    try { out.route = route.startsWith("http") ? new URL(route).pathname : route.split("?")[0]!; } catch { out.route = route; }
  }
  const method = oneLine(o.method, 16).toUpperCase();
  if (method) out.method = method;
  const st = Number(o.status);
  if (Number.isFinite(st) && st >= 0 && st < 1000) out.status = Math.trunc(st);
  const principal = oneLine(o.principal ?? o.actor, 64).toLowerCase();
  if (principal) out.principal = principal;
  const mode = oneLine(o.mode, 32).toLowerCase();
  if (mode) out.mode = mode;
  return Object.keys(out).length > 0 ? out : null;
}

export function negativeFactHasScope(scope: FactObservationScope | null): boolean {
  return !!scope && NEGATIVE_SCOPE_KEYS.every((k) => oneLine(scope[k] as unknown) !== "");
}

/** Returns null for non-negative facts; negative facts without a complete scope become inconclusive. */
export function scopeObservation(
  outcome: FactOutcome,
  scope: FactObservationScope | null,
): { outcome: FactOutcome; scope: FactObservationScope | null; warning?: string } {
  if (outcome !== "negative") return { outcome, scope };
  if (negativeFactHasScope(scope)) return { outcome, scope };
  return {
    outcome: "inconclusive",
    scope,
    warning: "negative fact requires host/route/method in observation scope; stored as inconclusive",
  };
}

export function verifiedScopeFor(scope: FactObservationScope | null): VerifiedScope | null {
  if (!scope) return null;
  const host = scope.host ?? "";
  const route = (scope.route ?? "").split("?")[0] ?? "";
  if (!host || !route) return null;
  return {
    host,
    route,
    method: (scope.method ?? "").toUpperCase(),
    status: scope.status ?? 0,
    principal: scope.principal ?? "unknown",
    mode: scope.mode ?? "sequential",
  };
}

export function verifiedScopeLabel(scope: VerifiedScope): string {
  return `[verified_scope: principal=${scope.principal} mode=${scope.mode} method=${scope.method || "-"} status=${scope.status || "-"}]`;
}
