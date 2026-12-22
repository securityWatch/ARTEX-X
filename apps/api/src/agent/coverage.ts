import type { Pool } from "pg";
import type { ExplorationStore } from "../db/exploration.js";
import { listAssets, type Asset } from "../db/assets.js";
import { exec, query, toNum } from "../db/query.js";
import { listTaskScope } from "../db/scope.js";
import { VULN_CLASS_MATRIX } from "./prompts.js";

// Discovery-coverage accounting + deterministic frontier feeding.
//
// The engine's original stop rule trusted the LLM planner's "goal met" call, which
// (on a many-module target like JavaSecLab) fires after the first handful of easy
// wins and leaves whole modules untested. The functions here make coverage a
// first-class, *measured* quantity:
//   - every discovered endpoint asset is either "driven" (anchored by a finished /
//     running intent, or by any fact/finding) or "untested";
//   - the engine refuses to terminate while untested endpoints remain and instead
//     deterministically seeds one intent per uncovered endpoint, so the full module
//     manifest (whatever the workers discovered and registered) is driven to the
//     end instead of stalling at 5 minutes.
// The vuln-class matrix is reported too, so the planner can steer workers to fill
// the class gaps via the per-class playbooks.

export interface CoverageEndpoint {
  id: number;
  url: string;
  method: string | null;
}

export interface Coverage {
  endpoints_total: number;
  endpoints_covered: number;
  coverage_pct: number;
  untested: CoverageEndpoint[];
  covered_vulnclasses: string[];
  missing_vulnclasses: string[];
}

// Ports that a full scan found open but no child task ever drove are a coverage
// hole that the endpoint ledger cannot see: service assets from `insert_assets`
// can have port + ip but no URL, so they are not endpoints. A worker that
// classifies an unknown TCP port as "not HTTP" usually leaves that service
// untested forever. The deterministic gate below restores those holes.
export type PortServiceLike = Pick<
  Asset,
  "id" | "port" | "url" | "ip" | "domain" | "serviceType" | "serviceName"
>;

export interface PortCoverageSpot {
  key: string;
  assetId: number;
  host: string;
  port: number;
}

export interface PortCoverage {
  total: number;
  covered: number;
  uncovered: PortCoverageSpot[];
}

function parseTargetUrl(raw: string | null | undefined): { host: string; port: number } | null {
  if (!raw || !/^[a-z][a-z0-9+.-]*:\/\//i.test(raw.trim())) return null;
  try {
    const u = new URL(raw.trim());
    const port = u.port ? Number.parseInt(u.port, 10) : u.protocol === "https:" ? 443 : u.protocol === "http:" ? 80 : 0;
    const host = u.hostname.replace(/^\[|\]$/g, "").toLowerCase();
    return host && port > 0 ? { host, port } : null;
  } catch {
    return null;
  }
}

function taskTargetKeys(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(/\b(?:https?|tcp):\/\/[^\s,;'"<>]+/gi)) {
    const parsed = parseTargetUrl(m[0]);
    if (parsed) out.push(`${parsed.host}:${parsed.port}`);
  }
  // Child names created by the planner are sometimes custom Chinese labels
  // ("端口8087 JavaSecLab 全模块渗透测试") rather than bare target URLs; the
  // description also carries "139.224.53.106:9999". Accept both without
  // mistaking a time value for a host: the host part must be an IP or domain.
  for (const m of text.matchAll(/\b((?:\d{1,3}\.){3}\d{1,3}|(?:[a-z0-9-]+\.)+[a-z]{2,}):(\d{1,5})\b/gi)) {
    const port = Number.parseInt(m[2] ?? "", 10);
    if (port > 0) out.push(`${(m[1] ?? "").toLowerCase()}:${port}`);
  }
  return out;
}

function taskPortLabels(text: string): number[] {
  const out: number[] = [];
  for (const m of text.matchAll(/(?:端口|port)\s*[:：#]?\s*(\d{1,5})/gi)) {
    const port = Number.parseInt(m[1] ?? "", 10);
    if (port > 0) out.push(port);
  }
  return out;
}

/** Known non-HTTP service names must not be forced into an HTTP web test. */
const NON_HTTP_SERVICE_RE =
  /(?:^|[^a-z])(?:ftp|ssh|smtp|smtps|imap|pop3|ldap|ldaps|mysql|postgres|postgresql|mongodb|redis|memcache|memcached|rdp|vnc|smb|netbios|microsoft-ds|dns|ntp|snmp|telnet|oracle|mssql)(?:$|[^a-z])/i;

function isHttpCandidate(s: PortServiceLike): boolean {
  if ((s.serviceType ?? "").toLowerCase() === "http") return true;
  if (s.url && /^https?:\/\//i.test(s.url)) return true;
  const name = (s.serviceName ?? "").toLowerCase();
  if (NON_HTTP_SERVICE_RE.test(name)) return false;
  // Unknown/unknown-tcp/ssl/nginx/... is exactly the class that the root
  // previously skipped after a short curl timeout. Let a worker try both
  // HTTP and HTTPS before deciding it is not a web service.
  return name === "" || /(?:unknown|tcp|http|ssl|web|nginx|apache|tomcat|jetty|spring|thinkphp|express|basehttp)/i.test(name);
}

/**
 * Pure port-coverage reconciliation. `tasks` should contain the root's child/
 * pivot tasks (their target URL is the coverage witness). Duplicate service
 * rows for the same host:port collapse to one spot.
 */
export function computePortCoverage(
  services: readonly PortServiceLike[],
  tasks: readonly { name: string; description?: string | null }[],
  fallbackHosts: readonly string[] = [],
): PortCoverage {
  const taskTargets = new Set<string>();
  const portOnlyTargets = new Set<number>();
  for (const t of tasks) {
    const text = `${t.name ?? ""}\n${t.description ?? ""}`;
    for (const key of taskTargetKeys(text)) taskTargets.add(key);
    for (const port of taskPortLabels(text)) portOnlyTargets.add(port);
  }

  const found = new Map<string, PortCoverageSpot>();
  const fallbackHost = fallbackHosts.length === 1 ? (fallbackHosts[0] ?? "").trim().toLowerCase() : "";
  for (const s of services) {
    if (!isHttpCandidate(s)) continue;
    const fromUrl = parseTargetUrl(s.url);
    // Some workers register unknown-tcp services with only a port (no url, no
    // ip/domain). With a single-host task scope the host is unambiguous; using
    // it here is what makes the port gate work for a fresh task's assets.
    const host = (fromUrl?.host ?? s.ip ?? s.domain ?? fallbackHost).trim().toLowerCase();
    const port = Number(s.port ?? 0) > 0 ? Number(s.port) : fromUrl?.port ?? 0;
    if (!host || !port) continue;
    const key = `${host}:${port}`;
    if (!found.has(key)) {
      found.set(key, {
        key: `uncovered_open_port|${host}|${port}`,
        assetId: s.id,
        host,
        port,
      });
    }
  }
  const hostsByPort = new Map<number, Set<string>>();
  for (const s of found.values()) {
    const hosts = hostsByPort.get(s.port) ?? new Set<string>();
    hosts.add(s.host);
    hostsByPort.set(s.port, hosts);
  }
  const uncovered = [...found.values()].filter(
    (s) =>
      !taskTargets.has(`${s.host}:${s.port}`) &&
      !(portOnlyTargets.has(s.port) && hostsByPort.get(s.port)?.size === 1),
  );
  return { total: found.size, covered: found.size - uncovered.length, uncovered };
}

/**
 * Deterministically seed one intent for each open service port that has no
 * child/pivot task covering it. `task_frontier_spots` makes the repair at-most-
 * once so a genuinely dead/silent port cannot loop forever.
 */
export async function seedPortCoverageIntents(
  pool: Pool,
  store: ExplorationStore,
  taskId: number,
  maxThisRound: number,
): Promise<number> {
  const services = await listAssets(pool, { taskId, type: "service", limit: 5000 }).catch(() => [] as Asset[]);
  if (services.length === 0) return 0;
  // insert_assets notifies the planner, then asynchronously reports discoveries.
  // Give discovery dispatch a short grace period so a service that is about to
  // become a normal child task isn't double-seeded during that race. Missing
  // ports are still repaired after 60s (or at the final stop gate).
  const mature = services.filter((s) => {
    const seen = s.lastSeen instanceof Date ? s.lastSeen.getTime() : 0;
    return seen === 0 || Date.now() - seen >= 60_000;
  });
  if (mature.length === 0) return 0;
  const tasks = await query<{ name: string; description?: string | null }>(
    pool,
    `SELECT name, description FROM tasks WHERE root_task_id = $1 AND id <> $1`,
    [taskId],
  ).catch(() => [] as { name: string; description?: string | null }[]);
  const scopes = await listTaskScope(pool, taskId).catch(() => []);
  const fallbackHosts = new Set<string>();
  for (const sc of scopes) {
    if (sc.kind === "ip") {
      const host = ((sc.value ?? sc.net ?? "").split("/")[0] ?? "").trim().toLowerCase();
      if (host) fallbackHosts.add(host);
    } else if (sc.kind === "cidr") {
      const raw = (sc.net ?? sc.value ?? "").trim();
      if (raw.endsWith("/32")) fallbackHosts.add(raw.slice(0, -3).toLowerCase());
    } else if (sc.kind === "subdomain" || sc.kind === "root_domain") {
      const host = (sc.domain ?? sc.value ?? "").trim().toLowerCase();
      if (host) fallbackHosts.add(host);
    }
  }
  const cov = computePortCoverage(mature, tasks, [...fallbackHosts]);
  if (cov.uncovered.length === 0) return 0;
  const seenRows = await query<{ key: string }>(
    pool,
    `SELECT key FROM task_frontier_spots WHERE root_task_id = $1`,
    [taskId],
  ).catch(() => [] as { key: string }[]);
  const seen = new Set(seenRows.map((r) => r.key));
  let added = 0;
  for (const s of cov.uncovered) {
    if (seen.has(s.key)) continue;
    const inserted = await exec(
      pool,
      `INSERT INTO task_frontier_spots(root_task_id, key, kind, host, route, missing_vector, priority, prompted_at)
       VALUES ($1,$2,'uncovered_open_port',$3,$4,$5,75,now())
       ON CONFLICT (root_task_id, key) DO NOTHING`,
      [
        taskId,
        s.key,
        s.host.slice(0, 255),
        `:${s.port}`,
        `端口 ${s.host}:${s.port} 已登记为开放服务，但没有 child/pivot 任务覆盖；不能用短 timeout 判定 non-HTTP`,
      ],
    );
    if (!inserted) continue;
    try {
      await store.addIntent(
        {
          summary:
            `【端口覆盖门禁】${s.host}:${s.port} 已确认开放，但仍没有 child/pivot 任务负责测试。` +
            "请先对同一端口分别用 curl -k -i --max-time 3 http:// 和 https:// 确认协议与服务响应（不能用一次 timeout 就判为 non-HTTP）；" +
            "若拿到 HTTP/HTTPS 响应，立即按响应页面/接口做 vuln_playbook 逐类验证并 report_finding。若双协议都超时，用 nmap -sV -Pn -p 端口确认服务并写入 scoped fact，禁止直接泛化。",
          port_coverage_seed: true,
        },
        10,
        [s.assetId],
        "system",
      );
      added += 1;
    } catch {
      /* spot is recorded: veto once rather than spin on a failed add */
    }
    if (added >= Math.max(1, maxThisRound)) break;
  }
  return added;
}

/** True when a goal asks for reproducible/confirmed findings (Chinese + English). */
export function goalTextRequestsFindings(text: string): boolean {
  return /(?:发现|漏洞|可复现|复现|证据|finding|vulnerab|exploit|proof|evidence|poc)/i.test(text ?? "");
}

/** Generic tokens that should not, on their own, make two classes "match". */
const STOPWORDS = new Set([
  "injection","vulnerability","misconfiguration","configuration","error","default","missing","arbitrary","remote",
  "code","exec","execution","exploit","attack","broken","web","server","side","level","the","and","api",
]);

function tokens(s: string): Set<string> {
  const out = new Set<string>();
  for (let t of s.toLowerCase().split(/[^a-z0-9]+/)) {
    if (!t || t.length < 2) continue;
    if (t === "sqli") t = "sql";
    if (t === "rce") t = "command";
    if (STOPWORDS.has(t)) continue;
    out.add(t);
  }
  return out;
}

/** True when the covered class string plausibly maps onto this matrix entry. */
export function classCovered(entry: string, covered: string[]): boolean {
  const eTok = tokens(entry);
  if (eTok.size === 0) return false;
  for (const c of covered) {
    const cTok = tokens(c);
    for (const t of eTok) if (cTok.has(t)) return true;
  }
  return false;
}

/** Computes endpoint + vuln-class coverage for a task's exploration. */
export async function computeCoverage(pool: Pool, store: ExplorationStore, taskId: number): Promise<Coverage> {
  const endpoints = await listAssets(pool, { taskId, type: "endpoint", limit: 5000 }).catch(() => []);

  let coveredIds = new Set<number>();
  if (endpoints.length > 0) {
    // An endpoint counts as "driven" if any node in THIS exploration anchors it and
    // that node is a confirmed fact/finding, or an intent that actually ran (or is
    // running). A merely-queued ('open') intent does not count — it hasn't been
    // executed yet.
    const rows = await query<{ asset_id: string }>(
      pool,
      `SELECT DISTINCT ea.asset_id
         FROM exploration_anchors ea
         JOIN exploration_nodes n ON n.id = ea.node_id
        WHERE n.exploration_id = $1
          AND (
                n.kind IN ('fact','finding')
             OR (n.kind = 'intent' AND n.state IN ('running','done','exhausted','blocked'))
          )`,
      [store.id],
    ).catch(() => [] as { asset_id: string }[]);
    coveredIds = new Set(rows.map((r) => toNum(r.asset_id)));
  }

  const untested: CoverageEndpoint[] = [];
  let coveredCount = 0;
  for (const e of endpoints) {
    if (coveredIds.has(e.id)) {
      coveredCount += 1;
    } else {
      untested.push({ id: e.id, url: e.url ?? "", method: e.method });
    }
  }

  let coveredClasses: string[] = [];
  try {
    const rows = await query<{ vulnclass: string | null }>(
      pool,
      `SELECT DISTINCT vulnclass FROM findings WHERE task_id = $1 AND coalesce(vulnclass,'') <> ''`,
      [taskId],
    );
    coveredClasses = rows.map((r) => String(r.vulnclass ?? "").trim()).filter((v) => v !== "");
  } catch {
    coveredClasses = [];
  }
  const missingClasses = VULN_CLASS_MATRIX.filter((m) => !classCovered(m, coveredClasses));

  const total = endpoints.length;
  return {
    endpoints_total: total,
    endpoints_covered: coveredCount,
    coverage_pct: total > 0 ? Math.round((coveredCount / total) * 100) : 0,
    untested,
    covered_vulnclasses: coveredClasses,
    missing_vulnclasses: missingClasses,
  };
}

/**
 * Deterministically seeds intents for up to `maxThisRound` currently-untested
 * endpoints (skipping any already targeted by an open/running intent so we never
 * double-queue). Returns how many were added. Each seeded intent is anchored to its
 * endpoint asset, so once a worker runs it the endpoint flips to "covered".
 */
export async function seedCoverageIntents(pool: Pool, store: ExplorationStore, taskId: number, maxThisRound: number): Promise<number> {
  const cov = await computeCoverage(pool, store, taskId);
  if (cov.untested.length === 0) return 0;

  // Endpoints already targeted by an in-flight (open/running) intent.
  const inflight = await query<{ asset_id: string }>(
    pool,
    `SELECT DISTINCT ea.asset_id
       FROM exploration_anchors ea
       JOIN exploration_nodes n ON n.id = ea.node_id
      WHERE n.exploration_id = $1 AND n.kind = 'intent' AND n.state IN ('open','running')`,
    [store.id],
  ).catch(() => [] as { asset_id: string }[]);
  const inflightSet = new Set(inflight.map((r) => toNum(r.asset_id)));

  const pending = cov.untested.filter((e) => e.url !== "" && !inflightSet.has(e.id));
  const batch = pending.slice(0, Math.max(1, maxThisRound));
  let added = 0;
  for (const e of batch) {
    const summary =
      `逐条深测已发现端点 ${e.url}：先用 vuln_playbook 取对应类别(SQLi/XXE/反序列化/SSTI/文件上传/SSRF/越权/业务逻辑/Actuator/Shiro 等可行项)的精确 payload，真实触发并按成功判据确认；本端点每个命中各自 report_finding(含 PoC)，命中后按利用链推进。`;
    try {
      await store.addIntent({ summary, coverage_seed: true }, 4, [e.id], "system");
      added += 1;
    } catch {
      /* skip individual failures */
    }
  }
  return added;
}

// A small set of high-value exploitation-chain triggers. When a worker yields a
// fact/finding whose text matches one of these, the engine deterministically seeds
// the matching follow-up intent (multi-step chaining) instead of relying on the LLM
// to remember to chain. Deduped by group key across a whole run.
interface ChainRule {
  key: string;
  re: RegExp;
  summary: string;
}

const CHAIN_RULES: ChainRule[] = [
  {
    key: "session",
    re: /(默认口令|默认弱口令|弱口令|默认密码|admin\s*\/\s*admin|登录成功|有效会话|取得.{0,6}会话|JSESSIONID|后台会话|管理员会话)/i,
    summary:
      "已获得有效登录态/管理员凭据：带该会话重新爬取全量模块与路由清单（含 /api/init.json、菜单、各模块页内联 JS/AJAX），把每个模块端点 insert_assets 登记后逐一用 vuln_playbook 验证，命中即 report_finding。",
  },
  {
    key: "secret",
    re: /(JWT.{0,6}(密钥|key)|签名密钥|HMAC|RSA 私钥|application\.yml|spring\.datasource\.password|明文口令|数据库口令|db.{0,4}password)/i,
    summary:
      "已泄露密钥/凭据(配置/JWT/DB)：用泄露的签名密钥离线伪造管理员 JWT 绕过登录，或直连数据库导出用户表；用 DB 口令尝试口令复用登录后台，再按利用链深挖。",
  },
  {
    key: "heapdump",
    re: /(heapdump|堆转储|堆 dump|在线用户|活动会话|session 劫持|会话劫持)/i,
    summary:
      "heapdump/会话泄露：解析堆转储提取明文数据库口令、密钥与在线 JSESSIONID，重放会话 ID 免口令接管后台，并据此枚举全量模块。",
  },
  {
    key: "upload",
    re: /(上传|upload|webshell|文件写入)/i,
    summary:
      "存在文件上传/写入点：上传可执行或可直接渲染的文件（jsp/html/svg，双扩展名/穿越/伪造 Content-Type）并访问触发，升级为 webshell/RCE 或存储型 XSS，命中后读凭据横向。",
  },
  {
    key: "sqli",
    re: /(SQL注入|SQLi|HQL注入|注入.{0,8}(凭据|口令|数据库)|dump.{0,6}数据库)/i,
    summary:
      "已确认注入/可访问数据库：dump 用户表口令与密钥，尝试口令复用/直连数据库横向，并把注入点在其它接口/参数上复测。",
  },
  {
    key: "actuator",
    re: /(actuator|env\b|configprops|springboot|管理端点暴露)/i,
    summary:
      "Actuator/管理端点暴露：逐端点拉取 env/configprops/heapdump/loggers 提取凭据与密钥，按成功判据确认后走伪造 JWT / 会话劫持利用链。",
  },
];

/**
 * Scans yielded fact/finding texts for chain triggers and seeds the matching
 * follow-up intent (deduped via `seen`). Returns how many intents were added.
 */
export async function seedChainIntents(
  pool: Pool,
  store: ExplorationStore,
  taskId: number,
  texts: string[],
  seen: Set<string>,
): Promise<number> {
  if (texts.length === 0) return 0;
  const blob = texts.join("\n");
  let added = 0;
  for (const rule of CHAIN_RULES) {
    if (seen.has(rule.key)) continue;
    if (!rule.re.test(blob)) continue;
    seen.add(rule.key);
    try {
      await store.addIntent({ summary: rule.summary, chain_seed: rule.key }, 5, [], "system");
      added += 1;
    } catch {
      /* skip */
    }
  }
  return added;
}
