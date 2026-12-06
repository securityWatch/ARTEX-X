import type { Pool } from "pg";
import type { ExplorationStore } from "../db/exploration.js";
import { listAssets } from "../db/assets.js";
import { query, toNum } from "../db/query.js";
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
