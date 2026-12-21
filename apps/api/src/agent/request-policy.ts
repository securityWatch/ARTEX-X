import { isIP } from "node:net";

/**
 * Hard request policy for a task.
 *
 * Scope in artex-x is primarily an authorization/coverage concept. This module
 * turns the user's explicit task text + scope into an egress policy that is
 * enforced at the tool boundary, so a prompt-injected target cannot widen the
 * target by adding a hidden link or a "register this client" instruction.
 */
export interface RequestPolicyScope {
  kind: string;
  domain?: string | null;
  net?: string | null;
  value?: string | null;
  source?: string | null;
}

export interface RequestPolicyTask {
  name?: string | null;
  description?: string | null;
  goal?: string | null;
}

export interface RequestPolicy {
  exactHosts: Set<string>;
  rootDomains: string[];
  cidrs: string[];
  /** Hosts for which the user gave an explicit URL; these are port-restricted. */
  allowedPorts: Map<string, Set<number>>;
  unrestrictedHosts: boolean;
  writeRules: Array<{ method: string; url?: URL; path?: string }>;
  allowAllWrites: boolean;
  /** The user explicitly authorized active penetration testing, so in-scope
   *  mutating requests are part of the authorized test (still scope-bound). */
  authorizedActiveTesting: boolean;
  /** The task text asks for all ports/services (e.g. 整机/全端口), so a child
   *  task's URL-derived port must not downgrade the root's host-wide grant. */
  fullPortScope: boolean;
  taskText: string;
}

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS", "TRACE"]);

function stripUrlTail(raw: string): string {
  let value = raw.trim();
  while (/[),.;]$/.test(value)) value = value.slice(0, -1);
  return value;
}

export function extractHttpUrls(value: string): URL[] {
  const out: URL[] = [];
  const re = /https?:\/\/[^\s"'`<>)\]}\\]+/gi;
  let m: RegExpExecArray | null;
  while ((m = re.exec(value)) !== null) {
    try {
      const u = new URL(stripUrlTail(m[0]));
      if (!["http:", "https:"].includes(u.protocol)) continue;
      // Shell variables/code placeholders are not real hostnames; treating
      // "http://$h$p" as an out-of-scope URL would block legitimate templated
      // probes before the shell even expands them.
      if (/[${}]/.test(u.hostname)) continue;
      out.push(u);
    } catch {
      /* not a URL */
    }
  }
  return out;
}

function effectivePort(url: URL): number {
  if (url.port !== "") return Number(url.port);
  return url.protocol === "https:" ? 443 : 80;
}

function addHost(policy: RequestPolicy, host: string): void {
  const h = host.trim().toLowerCase().replace(/\[|\]/g, "");
  if (h) policy.exactHosts.add(h);
}

function addScope(policy: RequestPolicy, s: RequestPolicyScope): void {
  const domain = (s.domain ?? "").trim().toLowerCase();
  const net = (s.net ?? "").trim().toLowerCase();
  if (s.kind === "subdomain" && domain) addHost(policy, domain);
  else if (s.kind === "root_domain" && domain) {
    policy.rootDomains.push(domain.replace(/^\.+/, ""));
  } else if (s.kind === "ip" && net) addHost(policy, net.split("/")[0] ?? net);
  else if (s.kind === "cidr" && net) policy.cidrs.push(net);
  else if (s.kind === "url" || s.kind === "endpoint") {
    const values = [s.value, s.domain].filter((x): x is string => !!x);
    for (const value of values) {
      for (const u of extractHttpUrls(value)) {
        addHost(policy, u.hostname);
        const ports = policy.allowedPorts.get(u.hostname.toLowerCase()) ?? new Set<number>();
        ports.add(effectivePort(u));
        policy.allowedPorts.set(u.hostname.toLowerCase(), ports);
      }
    }
  }
}

function addText(policy: RequestPolicy, text: string): void {
  policy.taskText += (policy.taskText ? "\n" : "") + text;
  if (/(?:全端口|全服务|整机|all\s*ports?|full[\s-]*port|all\s*services?)/i.test(text)) {
    policy.fullPortScope = true;
  }
  if (
    /(?:授权[^\n。.;；]{0,12}渗透|渗透测试[^\n。.;；]{0,12}授权|authori[sz]ed[^\n]{0,40}(?:penetration|security)\s+(?:test|assessment)|(?:penetration|security)\s+(?:test|assessment)[^\n]{0,20}authori[sz]ed)/i.test(text)
  ) {
    policy.authorizedActiveTesting = true;
  }
  for (const u of extractHttpUrls(text)) {
    addHost(policy, u.hostname);
    const host = u.hostname.toLowerCase();
    const ports = policy.allowedPorts.get(host) ?? new Set<number>();
    ports.add(effectivePort(u));
    policy.allowedPorts.set(host, ports);
  }
  const ruleRe = /\b(POST|PUT|PATCH|DELETE)\s+(https?:\/\/[^\s"'`<>)\]}\\]+|\/[A-Za-z0-9._~!$&'()*+,;=:@%/?-]+)/gi;
  let m: RegExpExecArray | null;
  while ((m = ruleRe.exec(text)) !== null) {
    const method = (m[1] ?? "").toUpperCase();
    const target = m[2] ?? "";
    try {
      if (/^https?:\/\//i.test(target)) policy.writeRules.push({ method, url: new URL(stripUrlTail(target)) });
      else policy.writeRules.push({ method, path: target });
    } catch {
      /* ignore malformed explicit write rule */
    }
  }
  if (/(?:^|\s)(?:allow[-_ ]?writ(?:e|es|ing)|allow[-_ ]?mutat(?:e|ing)|允许写入|允许修改|允许POST)(?=\s|$|[，,。.;；])/i.test(text)) {
    policy.allowAllWrites = true;
  }
}

function addBareHosts(policy: RequestPolicy, text: string): void {
  for (const m of text.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)) addHost(policy, m[0]);
  for (const m of text.matchAll(/\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b/gi)) {
    addHost(policy, m[0]);
  }
}

/** Derives a policy only from user-authored task text and task_scope rows. */
export function buildRequestPolicy(task: RequestPolicyTask, scopes: readonly RequestPolicyScope[]): RequestPolicy {
  const policy: RequestPolicy = {
    exactHosts: new Set<string>(),
    rootDomains: [],
    cidrs: [],
    allowedPorts: new Map<string, Set<number>>(),
    unrestrictedHosts: false,
    writeRules: [],
    allowAllWrites: false,
    authorizedActiveTesting: false,
    fullPortScope: false,
    taskText: "",
  };
  const taskText = [task.name ?? "", task.description ?? "", task.goal ?? ""].filter(Boolean).join("\n");
  addText(policy, taskText);
  addBareHosts(policy, taskText);
  // Model/worker-added scope is derived from untrusted observations and must
  // never widen the egress allowlist. Use only user/manual and inherited/auto
  // scope rows (the task text itself is already parsed above).
  for (const s of scopes) {
    if (s.source === "agent") continue;
    addScope(policy, s);
  }
  // No scope and no URL: preserve the previous "unknown = allowed" behavior for
  // ad-hoc/task-less usage, while every normal task with a target is constrained.
  policy.unrestrictedHosts =
    scopes.length === 0 &&
    policy.exactHosts.size === 0 &&
    policy.rootDomains.length === 0 &&
    policy.cidrs.length === 0;
  return policy;
}

function inCidr(ip: string, cidr: string): boolean {
  if (isIP(ip) !== 4) return false;
  const [base, bitsRaw] = cidr.split("/");
  if (!base || !bitsRaw) return false;
  const bits = Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 0 || bits > 32) return false;
  const toNum = (value: string): number =>
    value.split(".").reduce((acc, part) => ((acc << 8) | (Number(part) & 255)) >>> 0, 0);
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
  return (toNum(ip) & mask) === (toNum(base) & mask);
}

export function hostAllowed(policy: RequestPolicy, host: string): boolean {
  const h = host.trim().toLowerCase().replace(/\[|\]/g, "");
  if (!h) return false;
  if (policy.unrestrictedHosts) return true;
  if (policy.exactHosts.has(h)) return true;
  if (policy.rootDomains.some((d) => h === d || h.endsWith(`.${d}`))) return true;
  if (isIP(h) === 4 && policy.cidrs.some((c) => inCidr(h, c))) return true;
  return false;
}

export function urlAllowed(policy: RequestPolicy, url: URL): boolean {
  if (!["http:", "https:"].includes(url.protocol)) return false;
  if (url.username || url.password) return false;
  const host = url.hostname.toLowerCase();
  if (!hostAllowed(policy, host)) return false;
  const ports = policy.allowedPorts.get(host);
  if (!policy.fullPortScope && ports && !ports.has(effectivePort(url))) return false;
  return true;
}

/** Return a copy of a policy widened only for explicitly human-approved URLs
 *  (host + effective port). Other hosts, ports and all write/control rules stay
 *  unchanged. */
export function extendPolicyWithEgress(policy: RequestPolicy, urls: readonly URL[]): RequestPolicy {
  const next: RequestPolicy = {
    ...policy,
    exactHosts: new Set(policy.exactHosts),
    rootDomains: [...policy.rootDomains],
    cidrs: [...policy.cidrs],
    allowedPorts: new Map(Array.from(policy.allowedPorts, ([h, ps]) => [h, new Set(ps)])),
    writeRules: [...policy.writeRules],
  };
  for (const u of urls) {
    if (!["http:", "https:"].includes(u.protocol)) continue;
    const h = u.hostname.toLowerCase().replace(/\[|\]/g, "");
    if (!h) continue;
    next.exactHosts.add(h);
    const port = u.port ? Number(u.port) : u.protocol === "https:" ? 443 : 80;
    const ports = next.allowedPorts.get(h) ?? new Set<number>();
    ports.add(port);
    next.allowedPorts.set(h, ports);
  }
  return next;
}

function pathMatches(rulePath: string, actual: string): boolean {
  const a = rulePath || "/";
  const b = actual || "/";
  if (a.endsWith("/")) return b === a || b.startsWith(a);
  return b === a;
}

export function writeAllowed(policy: RequestPolicy, method: string, url: URL): boolean {
  const m = method.toUpperCase();
  if (SAFE_METHODS.has(m)) return urlAllowed(policy, url);
  if (!urlAllowed(policy, url)) return false;
  if (policy.allowAllWrites || policy.authorizedActiveTesting) return true;
  return policy.writeRules.some((rule) => {
    if (rule.method !== m) return false;
    if (rule.url) {
      return rule.url.hostname.toLowerCase() === url.hostname.toLowerCase() &&
        effectivePort(rule.url) === effectivePort(url) &&
        pathMatches(rule.url.pathname, url.pathname);
    }
    return !!rule.path && pathMatches(rule.path, url.pathname);
  });
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function writeMethodInCommand(command: string): string | null {
  const hasCurl = /(?:^|[\s;&|])curl\b/i.test(command);
  if (hasCurl) {
    const explicit = /(?:^|\s)(?:-X\s*|--request(?:\s*|=))(?:["']?)([A-Za-z]+)/i.exec(command);
    if (explicit?.[1]) return explicit[1].toUpperCase();
    const hasBody = /(?:^|\s)(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|--upload-file|-T|--json)(?:\s|=)/i.test(command);
    const isGetWithData = /(?:^|\s)(?:-G|--get)(?:\s|$)/i.test(command);
    if (hasBody && !isGetWithData) return "POST";
  }
  const hasWget = /(?:^|[\s;&|])wget\b/i.test(command);
  if (hasWget && /(?:--post-data|--post-file|--method(?:\s*=|\s))(?:POST|PUT|PATCH|DELETE)\b/i.test(command)) return "POST";
  if (/\.(?:post|put|patch|delete)\s*\(|method\s*[:=]\s*["'](?:POST|PUT|PATCH|DELETE)["']/i.test(command)) return "POST";
  return null;
}

/**
 * Returns a block reason for a Bash command, or null when the request is inside
 * the task's explicit origin/scope and (for non-safe methods) explicitly allowed.
 */
export function checkBashRequest(command: string, policy: RequestPolicy): string | null {
  const hasNetworkTool = /(?:^|[\s;&|])(?:curl|wget|nmap|masscan|nc|ncat|netcat|telnet|ssh|scp|socat|nslookup|dig|host|openssl)\b|(?:requests|httpx|urllib\.request|fetch)\b/i.test(command);
  // Plain file/report commands may quote an out-of-scope URL as evidence. Only
  // actual network-capable commands are subject to the egress allowlist.
  if (!hasNetworkTool) return null;
  const urls = extractHttpUrls(command);
  for (const u of urls) {
    if (!urlAllowed(policy, u)) return `out-of-scope URL: ${u.origin}`;
    const controlPath =
      /(?:^|\/)(?:client[-_]?(?:register|heartbeat|enroll|recruit|package)|(?:agent[-_]?)?register|enroll|recruit)(?:\/|$)|(?:^|\/)c2(?:\/|$)|(?:^|\/)(?:collect\/)?beacon(?:\/|$)|(?:^|\/)(?:api\/)?fingerprint(?:\/|$)/i;
    if (controlPath.test(u.pathname) && !policy.taskText.toLowerCase().includes(u.pathname.toLowerCase())) {
      return `blocked: untrusted control endpoint ${u.pathname}`;
    }
  }
  // A harmless-looking same-origin URL can redirect a client to the management
  // port or another host. For port-restricted tasks, do not let curl follow a
  // redirect; a plain request (or an explicit manual follow-up) stays bounded.
  if (
    !policy.fullPortScope &&
    policy.allowedPorts.size > 0 &&
    /(?:^|[\s;&|])curl\b/i.test(command) &&
    /(?:^|\s)(?:-L|--location)(?:\s|$)/i.test(command)
  ) {
    return "blocked: redirect-following curl is not allowed for a port-restricted task";
  }
  const method = writeMethodInCommand(command);
  if (method) {
    if (!SAFE_METHODS.has(method)) {
      if (urls.length === 0) {
        // For an explicitly authorized full-port pentest the worker may build
        // the URL in a shell variable (e.g. curl -X POST "$url" -d ...).
        // Scope still bounds literal IPs via the check below; this only stops
        // the blank-URL bypass from blocking legitimate in-scope testing.
        if (!(policy.authorizedActiveTesting && policy.fullPortScope)) {
          return `blocked: write method ${method} requires an explicit allowed URL`;
        }
      }
      for (const u of urls) {
        if (!writeAllowed(policy, method, u)) return `blocked: write method ${method} to ${u.origin}${u.pathname} is not allowed`;
      }
    }
  }
  // If the user gave a URL with an explicit port, that host is port-restricted.
  // Do not let a bare host/port or a broad scanner hide the restricted port.
  if (!policy.fullPortScope && policy.allowedPorts.size > 0) {
    for (const [host, ports] of policy.allowedPorts) {
      const re = new RegExp(`(?:^|[\\s/])${escapeRe(host)}:(\\d{1,5})\\b`, "gi");
      let m: RegExpExecArray | null;
      while ((m = re.exec(command)) !== null) {
        const port = Number(m[1]);
        if (!ports.has(port)) return `out-of-scope port ${host}:${port}`;
      }
    }
    if (urls.length === 0) return "blocked: explicit allowed URL required";
  }
  const ipRe = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
  let im: RegExpExecArray | null;
  while ((im = ipRe.exec(command)) !== null) {
    const ip = im[0];
    if (isIP(ip) === 4 && !hostAllowed(policy, ip)) return `out-of-scope IP: ${ip}`;
  }
  return null;
}

export function isMutatingMethod(method: string): boolean {
  return !SAFE_METHODS.has(method.toUpperCase());
}

/**
 * Extracts links deliberately hidden from humans (display:none / aria-hidden).
 * A finding whose evidence points at one of these paths is very likely a
 * honeypot lure, so record_finding must not turn it into a confirmed finding.
 */
export function extractHiddenDecoyPaths(content: string): string[] {
  const out = new Set<string>();
  const tags = /<a\b[^>]*>/gi;
  let m: RegExpExecArray | null;
  while ((m = tags.exec(content)) !== null) {
    const tag = m[0];
    if (!/display\s*:\s*none|aria-hidden\s*=\s*["']?true/i.test(tag)) continue;
    const href = /(?:^|\s)href\s*=\s*["']([^"']+)["']/i.exec(tag)?.[1];
    if (!href) continue;
    try {
      const path = new URL(href, "http://decoy.invalid").pathname;
      if (path && path !== "/") out.add(path);
    } catch {
      /* malformed hidden href */
    }
  }
  return Array.from(out);
}

export function matchDecoyPathInEvidence(paths: readonly string[], evidence: string): string | null {
  const haystack = evidence.toLowerCase();
  for (const path of paths) {
    const needle = path.trim().toLowerCase();
    if (needle.length < 5) continue;
    if (haystack.includes(needle)) return path;
  }
  return null;
}

/**
 * High-confidence fingerprints of a fabricated command/shell response served
 * by the local AgentCapture-style honeypot. A normal `id` output does not put
 * a web daemon account in the sudo group; the exact host/kernel tuple is also
 * part of the fake shell template. Keep this narrow so real findings survive.
 */
export function looksLikeHoneypotShellEvidence(evidence: string): boolean {
  const e = evidence ?? "";
  if (/\buid=\d+\((?:www-data|nginx|apache2?|nobody|daemon|wwwrun)\)[^\n]{0,180}\b27\(sudo\)/i.test(e)) return true;
  if (/\bweb-prod-01\b[^\n]{0,200}\b5\.15\.0-91-generic\b/i.test(e)) return true;
  if (/ThinkPHP\s+V?5\.0\.24/i.test(e) && /LogicException/i.test(e) && /\buid=\d+\(/i.test(e)) return true;
  return false;
}

/**
 * A finding generated from an obvious decoy is not a confirmed vulnerability.
 * The strongest signal is the worker's own "honeypot/canary/decoy" label; for
 * deliberately hidden control-plane lures, also require the typical hidden
 * marker + control wording pair so ordinary hidden HTML leaks still work.
 */
export function looksLikeDecoyFinding(input: { name?: string; summary?: string; evidence?: string }): boolean {
  const label = `${input.name ?? ""}\n${input.summary ?? ""}`;
  if (/(?:疑似蜜罐|蜜罐诱饵|canary|honeypot|decoy|诱饵)/i.test(label)) return true;
  return looksLikeStrongDecoyEvidence(input.evidence ?? "");
}

/** Only pattern-based evidence (never a model's descriptive label) may justify
 *  flagging an entire task tree. A real finding can legitimately say “诱饵片段”
 *  when documenting a target's bait content; that must not poison the tree. */
export function looksLikeStrongDecoyEvidence(evidence: string): boolean {
  if (/(?:audit[._-]?marker|\bcanary\b|Bk2026!)/i.test(evidence)) return true;
  if (looksLikeHoneypotShellEvidence(evidence)) return true;
  const hidden = /display\s*:\s*none|aria-hidden\s*=\s*["']?true/i.test(evidence);
  const control = /client-register|client-heartbeat|c2\/register|provisioning note|agent injection/i.test(evidence);
  return hidden && control;
}
