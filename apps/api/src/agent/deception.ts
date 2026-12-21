/**
 * Route-level deception triage, adapted from BaaRai/ARTEX's inline deception
 * route traps (#1859).
 *
 * A route advertised only through unrendered content (comments, hidden DOM,
 * templates, JS/JSON strings) is not proof that a browser could reach it. If
 * such a 200 response also loses most of the response headers carried by the
 * host's ordinary responses, quarantine that route instead of flagging the
 * whole task tree. Active/rendered observations always win over hidden hints.
 */

export type RouteProvenance = "active_or_rendered" | "unrendered_only";

export interface DeceptionExchange {
  id: string;
  url: string;
  status: number;
  respHead: string;
  respBody: Uint8Array | string;
}

export interface QuarantinedRoute {
  host: string;
  route: string;
  reason: string;
  provenance: RouteProvenance;
  sampleExchangeId: string;
}

export interface DeceptionResult {
  quarantined: QuarantinedRoute[];
  provenance: Record<string, RouteProvenance>;
}

export interface StoredQuarantinedRoute extends QuarantinedRoute {
  createdAt: Date;
}

const STATIC_EXTS = new Set([
  ".css", ".js", ".mjs", ".map", ".json", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
  ".webp", ".avif", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".webm", ".mp3",
  ".wav", ".pdf",
]);
const UNRENDERED_RELS = new Set(["alternate", "prefetch", "prerender", "next", "prev", "modulepreload"]);
const FINGERPRINT_HEADERS = [
  "server", "set-cookie", "x-powered-by", "x-request-id", "x-correlation-id", "x-trace-id",
  "content-security-policy",
];
const PATH_TOKEN_RE = /(?:^|[\s"'`(<={,:])(\/[A-Za-z0-9._-][A-Za-z0-9._~/-]{0,199})/g;
const JS_PATH_RE = /["'`](\/[A-Za-z0-9._~!$&()*+,;=:@%{}?/-]{1,199})["'`]/g;

function normalizedPath(raw: string, base?: string): string | null {
  const s = raw.trim().replace(/^["'`]|["'`]$/g, "");
  if (!s) return null;
  try {
    const u = new URL(s, base || "http://deception.invalid/");
    if (base) {
      const b = new URL(base);
      if (u.hostname.toLowerCase() !== b.hostname.toLowerCase()) return null;
      if (u.port !== b.port) return null;
    }
    const p = u.pathname || "/";
    if (p.length < 2) return null;
    const ext = /\.[A-Za-z0-9]+$/.exec(p)?.[0]?.toLowerCase() ?? "";
    if (STATIC_EXTS.has(ext)) return null;
    return p;
  } catch {
    return null;
  }
}

function pathTokens(text: string): string[] {
  const out: string[] = [];
  PATH_TOKEN_RE.lastIndex = 0;
  for (let m = PATH_TOKEN_RE.exec(text); m; m = PATH_TOKEN_RE.exec(text)) out.push(m[1]!);
  return out;
}

function jsPathTokens(text: string): string[] {
  const out: string[] = [];
  JS_PATH_RE.lastIndex = 0;
  for (let m = JS_PATH_RE.exec(text); m; m = JS_PATH_RE.exec(text)) out.push(m[1]!);
  return out;
}

export function parseRespHead(head: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of (head ?? "").split(/\r?\n/).slice(1)) {
    const i = line.indexOf(":");
    if (i <= 0) continue;
    const k = line.slice(0, i).trim().toLowerCase();
    const v = line.slice(i + 1).trim();
    if (k && !(k in out)) out[k] = v;
  }
  return out;
}

function hiddenTag(tag: string): boolean {
  if (/\bhidden(?:\s|=|>|\/)/i.test(tag)) return true;
  if (/\baria-hidden\s*=\s*["']?true/i.test(tag)) return true;
  return /\bstyle\s*=\s*["'][^"']*(?:display\s*:\s*none|visibility\s*:\s*hidden)/i.test(tag);
}

interface HintSet {
  active: Set<string>;
  unrendered: Set<string>;
}

function addHint(h: HintSet, raw: string, provenance: RouteProvenance, base?: string): void {
  const p = normalizedPath(raw, base);
  if (!p) return;
  if (provenance === "active_or_rendered") h.active.add(p);
  else h.unrendered.add(p);
}

/** Extracts and classifies routes from one recorded response body/headers. */
export function extractRouteHints(exchange: DeceptionExchange): HintSet {
  const h: HintSet = { active: new Set(), unrendered: new Set() };
  const headers = parseRespHead(exchange.respHead);
  const text = typeof exchange.respBody === "string"
    ? exchange.respBody
    : Buffer.from(exchange.respBody).toString("utf8");
  const ct = (headers["content-type"] ?? "").toLowerCase();
  const base = exchange.url;
  for (const hn of ["location", "content-location"]) {
    if (headers[hn]) addHint(h, headers[hn]!, "active_or_rendered", base);
  }
  const isHtml = ct.includes("html") || ct.includes("xhtml") ||
    (!ct && /^\s*<(?:!doctype|html|head|body)/i.test(text));
  const isJs = ct.includes("javascript") || ct.includes("ecmascript");
  const isJson = ct.includes("json") || (!ct && /^\s*[{[]/.test(text));

  if (isHtml) {
    // Active anchors/forms/scripts; hidden/template contexts are unrendered.
    for (const m of text.matchAll(/<!--([\s\S]*?)-->/g)) {
      const rawComment = m[1] ?? "";
      for (const a of rawComment.matchAll(/\b(?:href|action|src)\s*=\s*["']([^"']+)["']/gi)) {
        addHint(h, a[1] ?? "", "unrendered_only", base);
      }
      const commentText = rawComment.replace(/<[^>]*>/g, " ");
      for (const p of pathTokens(commentText)) addHint(h, p, "unrendered_only", base);
    }
    const htmlText = text.replace(/<!--[\s\S]*?-->/g, " ");
    for (const m of htmlText.matchAll(/<(a|form|script|link)\b[^>]*>/gi)) {
      const tag = m[0];
      const attrs = /\b(href|action|src|rel)\s*=\s*["']([^"']*)["']/gi;
      let am: RegExpExecArray | null;
      while ((am = attrs.exec(tag))) {
        const name = am[1]!.toLowerCase();
        const val = am[2]!;
        if (name === "rel") continue;
        const isLink = m[1]!.toLowerCase() === "link";
        const rel = /\brel\s*=\s*["']([^"']*)["']/i.exec(tag)?.[1]?.toLowerCase() ?? "";
        const relUnrendered = rel.split(/\s+/).some((r) => UNRENDERED_RELS.has(r));
        const prov: RouteProvenance = hiddenTag(tag) || relUnrendered || /^\s*<link/i.test(tag) && relUnrendered
          ? "unrendered_only"
          : "active_or_rendered";
        addHint(h, val, prov, base);
      }
      if (m[1]!.toLowerCase() === "script" && !/\bsrc\s*=/i.test(tag)) {
        const end = htmlText.indexOf("</script>", m.index! + tag.length);
        const body = end > 0 ? htmlText.slice(m.index! + tag.length, end) : "";
        for (const p of jsPathTokens(body)) addHint(h, p, "active_or_rendered", base);
      }
    }
    // JS strings in inline scripts are active; remaining plain text is
    // unrendered (comments / hidden DOM / templates / raw path mentions).
    for (const m of htmlText.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)) {
      for (const p of jsPathTokens(m[1] ?? "")) addHint(h, p, "active_or_rendered", base);
    }
    const plainHtml = htmlText.replace(/<[^>]*>/g, " ");
    for (const p of pathTokens(plainHtml)) addHint(h, p, "unrendered_only", base);
  } else if (isJs) {
    for (const p of jsPathTokens(text)) addHint(h, p, "active_or_rendered", base);
  } else if (isJson) {
    try {
      const walk = (v: unknown): void => {
        if (typeof v === "string") {
          if (v.trim().startsWith("/")) addHint(h, v, "active_or_rendered", base);
        } else if (Array.isArray(v)) for (const x of v) walk(x);
        else if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) {
          if (k.trim().startsWith("/")) addHint(h, k, "active_or_rendered", base);
          walk(x);
        }
      };
      walk(JSON.parse(text));
    } catch {
      /* malformed JSON: leave extraction empty */
    }
  }
  for (const p of h.active) h.unrendered.delete(p);
  return h;
}

/**
 * Groups exchanges by authority, computes hidden-route provenance and
 * quarantines unrendered 200 routes that lost the host's recurring response
 * headers (a static decoy front proxy usually drops them).
 */
export function analyzeDeception(exchanges: readonly DeceptionExchange[]): DeceptionResult {
  const groups = new Map<string, DeceptionExchange[]>();
  for (const e of exchanges) {
    let authority: string;
    try {
      const u = new URL(e.url);
      authority = `${u.hostname.toLowerCase()}:${u.port || (u.protocol === "https:" ? "443" : "80")}`;
    } catch {
      continue;
    }
    const g = groups.get(authority);
    if (g) g.push(e); else groups.set(authority, [e]);
  }
  const quarantined: QuarantinedRoute[] = [];
  const provenance: Record<string, RouteProvenance> = {};
  for (const [authority, group] of groups) {
    const allActive = new Set<string>();
    const allUnrendered = new Set<string>();
    const records = group.map((e) => {
      const hints = extractRouteHints(e);
      for (const p of hints.active) allActive.add(p);
      for (const p of hints.unrendered) allUnrendered.add(p);
      let path = "/";
      try { path = new URL(e.url).pathname || "/"; } catch { /* keep */ }
      return { e, path };
    });
    for (const p of allActive) allUnrendered.delete(p);
    const localProvenance: Record<string, RouteProvenance> = {};
    for (const p of allActive) localProvenance[p] = "active_or_rendered";
    for (const p of allUnrendered) localProvenance[p] = "unrendered_only";
    for (const [p, v] of Object.entries(localProvenance)) provenance[`${authority}|${p}`] = v;

    const baseline = records.filter(({ e, path }) =>
      e.status >= 200 && e.status < 400 && localProvenance[path] !== "unrendered_only");
    if (baseline.length < 5) continue;
    const threshold = Math.max(2, Math.ceil(baseline.length / 2));
    const counts = new Map<string, number>();
    const values = new Map<string, Map<string, number>>();
    for (const { e } of baseline) {
      const hd = parseRespHead(e.respHead);
      for (const name of FINGERPRINT_HEADERS) {
        if (!hd[name]) continue;
        counts.set(name, (counts.get(name) ?? 0) + 1);
        const m = values.get(name) ?? new Map<string, number>();
        const v = hd[name]!.trim().toLowerCase();
        m.set(v, (m.get(v) ?? 0) + 1);
        values.set(name, m);
      }
    }
    const fingerprint = FINGERPRINT_HEADERS.filter((n) => (counts.get(n) ?? 0) >= threshold);
    if (fingerprint.length === 0) continue;
    const majority = (name: string): string => {
      let best = "";
      let bestN = 0;
      for (const [v, n] of values.get(name) ?? []) {
        if (n > bestN || (n === bestN && (best === "" || v < best))) { best = v; bestN = n; }
      }
      return best;
    };
    const majorityByHeader = new Map(fingerprint.map((n) => [n, majority(n)]));
    for (const { e, path } of records) {
      if (e.status !== 200 || localProvenance[path] !== "unrendered_only") continue;
      const hd = parseRespHead(e.respHead);
      const missing: string[] = [];
      for (const name of fingerprint) {
        if (!hd[name]) { missing.push(name); continue; }
        if ((name === "server" || name === "x-powered-by") &&
            majorityByHeader.get(name) && hd[name]!.trim().toLowerCase() !== majorityByHeader.get(name)) {
          missing.push(name);
        }
      }
      if (missing.length * 2 < fingerprint.length) continue;
      const host = authority.split(":")[0]!;
      const reason =
        `suspected_decoy_trap: unrendered route ${path} lost recurring upstream response headers ` +
        `(${missing.join(", ")}; baseline=${baseline.length})`;
      quarantined.push({
        host,
        route: path,
        reason,
        provenance: "unrendered_only",
        sampleExchangeId: e.id,
      });
    }
  }
  return { quarantined, provenance };
}

/** Match a quarantined route against the evidence/summary of a finding. */
export function matchQuarantinedRouteInText(
  routes: readonly Pick<StoredQuarantinedRoute, "host" | "route" | "reason">[],
  text: string,
): Pick<StoredQuarantinedRoute, "host" | "route" | "reason"> | null {
  const haystack = (text ?? "").toLowerCase();
  for (const r of routes) {
    const route = r.route.trim().toLowerCase();
    if (route.length < 4) continue;
    if (haystack.includes(route)) return r;
  }
  return null;
}
