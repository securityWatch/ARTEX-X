/**
 * Deterministic long-horizon planner-history compaction, adapted from
 * BaaRai/ARTEX #1846 (EndpointStateDigest). Old facts are folded per endpoint
 * into a tiny state summary, keeping state-bearing outcomes/scopes while
 * dropping repeated prose/evidence. Never include raw credentials.
 */

export interface StateDigestFact {
  id: number;
  payload: Record<string, unknown>;
}

export interface EndpointStateDigest {
  key: string;
  host: string;
  route: string;
  factCount: number;
  outcomes: Record<string, number>;
  methods: string[];
  statuses: number[];
  firstFactId: number;
  lastFactId: number;
  latestSummary: string;
}

function str(v: unknown): string {
  return typeof v === "string" ? v.trim() : "";
}

function factEndpoint(payload: Record<string, unknown>): { host: string; route: string } {
  const scope = (payload.observation_scope ?? {}) as Record<string, unknown>;
  let host = str(scope.host);
  let route = str(scope.route);
  if (!host || !route) {
    const text = `${str(payload.summary)} ${str(payload.detail)}`;
    const m = /https?:\/\/[^\s"'`<>)\\]}+/.exec(text);
    if (m) {
      try {
        const u = new URL(m[0]);
        host = host || u.hostname;
        route = route || u.pathname;
      } catch {
        /* ignore malformed URL */
      }
    }
  }
  return { host: host.toLowerCase(), route: route.split("?")[0] ?? route };
}

function redact(s: string): string {
  return s
    .replace(/(authorization\s*:\s*(?:bearer\s+)?)[^\s,;]+/gi, "$1[redacted]")
    .replace(/((?:password|passwd|secret|token|api[_-]?key)\s*[=:]\s*)[^\s,;]+/gi, "$1[redacted]")
    .slice(0, 240);
}

/** Fold older facts into deterministic per-endpoint state digests. */
export function buildEndpointStateDigests(
  facts: readonly StateDigestFact[],
  max = 24,
): EndpointStateDigest[] {
  const map = new Map<string, EndpointStateDigest & { _methodSet: Set<string>; _statusSet: Set<number> }>();
  for (const f of facts) {
    const { host, route } = factEndpoint(f.payload);
    const key = `${host || "?"}|${route || "?"}`;
    let d = map.get(key);
    if (!d) {
      d = {
        key, host, route, factCount: 0, outcomes: {}, methods: [], statuses: [],
        firstFactId: f.id, lastFactId: f.id, latestSummary: "",
        _methodSet: new Set<string>(), _statusSet: new Set<number>(),
      };
      map.set(key, d);
    }
    d.factCount += 1;
    d.firstFactId = Math.min(d.firstFactId, f.id);
    d.lastFactId = Math.max(d.lastFactId, f.id);
    const outcome = str(f.payload.outcome) || "observed";
    d.outcomes[outcome] = (d.outcomes[outcome] ?? 0) + 1;
    const scope = (f.payload.observation_scope ?? {}) as Record<string, unknown>;
    const method = str(scope.method).toUpperCase();
    if (method) d._methodSet.add(method);
    const status = Number(scope.status);
    if (Number.isFinite(status) && status > 0) d._statusSet.add(Math.trunc(status));
    const summary = str(f.payload.summary);
    if (summary) d.latestSummary = redact(summary);
  }
  return [...map.values()]
    .map(({ _methodSet, _statusSet, ...d }) => ({
      ...d,
      methods: [..._methodSet].sort(),
      statuses: [..._statusSet].sort((a, b) => a - b),
    }))
    .sort((a, b) => b.lastFactId - a.lastFactId || a.key.localeCompare(b.key))
    .slice(0, Math.max(1, max));
}
