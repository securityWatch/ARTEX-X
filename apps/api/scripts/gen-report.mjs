#!/usr/bin/env node
// 从 artex-x 数据库为某个 task 生成「与 ARTEX 报告同结构」的中文渗透测试报告（Markdown）。
//
// 用法（在 api 容器内，容器自带 pg 与 ARTEX_X_PG_DSN）：
//   docker exec artex-x-deploy-artex-x-1 node /app/apps/api/scripts/gen-report.mjs <taskId>
// 或注入 DSN：
//   ARTEX_X_PG_DSN=postgres://... node apps/api/scripts/gen-report.mjs <taskId>
//
// 输出到 stdout，重定向到文件即可： ... <taskId> > report.md
import pg from "pg";

const dsn = process.env.ARTEX_X_PG_DSN || process.env.DATABASE_URL;
if (!dsn) {
  console.error("缺少 ARTEX_X_PG_DSN / DATABASE_URL");
  process.exit(1);
}
const taskId = Number(process.argv[2]);
if (!taskId || Number.isNaN(taskId)) {
  console.error("用法: gen-report.mjs <taskId>");
  process.exit(1);
}

const SEV_ORDER = { critical: 4, high: 3, medium: 2, low: 1 };
const SEV_ZH = { critical: "严重", high: "高危", medium: "中危", low: "低危" };
const SEV_ICON = { critical: "🔴", high: "🟠", medium: "🟡", low: "🔵" };

// 目标主机名（脱敏）：默认占位，实际运行时可用 REPORT_TARGET_HOST 注入真实靶标地址。
const TARGET_HOST = process.env.REPORT_TARGET_HOST || "target";

// 从 finding 名称/类别推断所属目标（对齐 ARTEX 报告的「按目标」分组）。
function inferTarget(name) {
  const s = name || "";
  if (/8087/.test(s)) return `${TARGET_HOST}:8087 Java lab B`;
  if (/8082/.test(s)) return `${TARGET_HOST}:8082 Java lab A`;
  if (/8081/.test(s)) return `${TARGET_HOST}:8081 Spring lab`;
  if (/8083/.test(s)) return `${TARGET_HOST}:8083 Java security lab`;
  if (/8085|sqli-labs/i.test(s)) return `${TARGET_HOST}:8085 sqli-labs`;
  if (/8090|Pikachu/i.test(s)) return `${TARGET_HOST}:8090 pikachu`;
  if (/8093|fastjson/i.test(s)) return `${TARGET_HOST}:8093 fastjson`;
  if (/3800/.test(s)) return `${TARGET_HOST}:3800 business app`;
  if (/DVWA/i.test(s)) {
    return `${TARGET_HOST} DVWA (8086/8188/8186/8187)`;
  }
  if (/SSH|:22\b|端口\s*22/.test(s)) return `${TARGET_HOST}:22 SSH`;
  if (/容器|Docker|container/i.test(s)) return "容器 / 基础环境";
  return "通用 / 跨目标";
}

const TARGET_ORDER = [
  `${TARGET_HOST}:3800 business app`,
  `${TARGET_HOST}:8081 Spring lab`,
  `${TARGET_HOST}:8082 Java lab A`,
  `${TARGET_HOST}:8083 Java security lab`,
  `${TARGET_HOST}:8087 Java lab B`,
  `${TARGET_HOST}:8085 sqli-labs`,
  `${TARGET_HOST} DVWA `,
  `${TARGET_HOST}:8090 pikachu`,
  `${TARGET_HOST}:8093 fastjson`,
  `${TARGET_HOST}:22 SSH`,
  "容器 / 基础环境",
  "通用 / 跨目标",
];

function targetSortKey(t) {
  for (let i = 0; i < TARGET_ORDER.length; i++) {
    if (t.startsWith(TARGET_ORDER[i].trimEnd())) return i;
  }
  return 99;
}

function esc(s) {
  return String(s ?? "").replace(/\r?\n/g, " ").replace(/\|/g, "/").trim();
}
function trunc(s, n) {
  const a = Array.from(String(s ?? ""));
  return a.length <= n ? a.join("") : a.slice(0, n).join("") + "…";
}

async function main() {
  const client = new pg.Client({ connectionString: dsn });
  await client.connect();
  try {
    const { rows: taskRows } = await client.query(
      `SELECT id, name, goal, description, status, stop_reason, worker_count, exploration_id, created_at, completed_at
         FROM tasks WHERE id=$1`,
      [taskId],
    );
    if (taskRows.length === 0) {
      console.error(`task ${taskId} 不存在`);
      process.exit(1);
    }
    const task = taskRows[0];
    const explId = task.exploration_id;

    const { rows: findings } = await client.query(
      `SELECT id, vulnclass, name, severity, summary, evidence
         FROM findings WHERE task_id=$1 ORDER BY id`,
      [taskId],
    );
    const { rows: assetTypes } = await client.query(
      `SELECT type, count(*)::int AS n FROM assets WHERE $1 = ANY(task_ids) GROUP BY type ORDER BY n DESC`,
      [taskId],
    );
    const { rows: assetSample } = await client.query(
      `SELECT type, url, service_name, domain, root_domain, ip, port, app_name, record_value
         FROM assets WHERE $1 = ANY(task_ids)`,
      [taskId],
    );
    const { rows: facts } = await client.query(
      `SELECT payload, state FROM exploration_nodes WHERE exploration_id=$1 AND kind='fact'`,
      [explId],
    );
    const { rows: goals } = await client.query(
      `SELECT payload, state FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal'`,
      [explId],
    );
    const { rows: intentStats } = await client.query(
      `SELECT state, count(*)::int AS n FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' GROUP BY state`,
      [explId],
    );

    const sevCount = { critical: 0, high: 0, medium: 0, low: 0 };
    for (const f of findings) {
      const s = (f.severity || "medium").toLowerCase();
      if (sevCount[s] != null) sevCount[s] += 1;
      else sevCount.medium += 1;
    }
    const total = findings.length;

    // 目标分组
    const byTarget = new Map();
    for (const f of findings) {
      const t = inferTarget(f.name);
      if (!byTarget.has(t)) byTarget.set(t, []);
      byTarget.get(t).push(f);
    }
    const targetKeys = [...byTarget.keys()].sort((a, b) => targetSortKey(a) - targetSortKey(b) || a.localeCompare(b));

    // 关键结论抽取
    const hasRe = (f, re) => re.test((f.name || "") + " " + (f.vulnclass || "") + " " + (f.summary || ""));
    const rceFindings = findings.filter((f) => hasRe(f, /RCE|命令注入|代码执行|命令执行|webshell|反序列化|表达式注入|SSTI|提权|getshell/i));
    const dataFindings = findings.filter((f) => hasRe(f, /拖库|导出|数据库|凭据|口令|密码|hash|哈希|私钥|密钥|JWT|API ?Key|PII|身份证|手机号|敏感信息|泄露|超级用户/i));
    const lateralFindings = findings.filter((f) => hasRe(f, /横向|内网|超级用户|ssrf|越权|IDOR|BFLA|BOLA/i));

    const completed = task.completed_at ? new Date(task.completed_at) : null;
    const created = task.created_at ? new Date(task.created_at) : null;
    const runMin = completed && created ? Math.round((completed - created) / 60000) : null;

    const out = [];
    const P = (s = "") => out.push(s);

    P(`# ${TARGET_HOST} 授权渗透测试报告（artex-x 生成 · Task #${task.id}）`);
    P(`> 资产归属：内网私有地址（internal 区域）  `);
    P(`> 任务编号：Task #${task.id}  `);
    P(`> 报告生成：artex-x 自动生成（由数据库 findings/assets/exploration 实时归集）  `);
    P(`> 任务状态：${task.status}${task.stop_reason ? "（" + task.stop_reason + "）" : ""}${runMin != null ? "  ·  运行约 " + runMin + " 分钟" : ""}  `);
    P(`> worker 数：${task.worker_count ?? "-"}  `);
    P("");
    P("---");
    P("## 一、执行摘要");
    P(`本次对目标 \`${TARGET_HOST}\` 及其派生资产进行系统性渗透测试。共确认 **${total} 条可复现漏洞**，按严重程度分布如下：`);
    P("");
    P("| 严重程度 | 数量 |");
    P("|---|---|");
    P(`| 严重 (Critical) | ${sevCount.critical} |`);
    P(`| 高危 (High) | ${sevCount.high} |`);
    P(`| 中危 (Medium) | ${sevCount.medium} |`);
    P(`| 低危 (Low) | ${sevCount.low} |`);
    P(`| **合计** | **${total}** |`);
    P("");
    P("### 关键结论");
    P(`1. **攻击面覆盖 ${targetKeys.length} 个分组/目标**：${targetKeys.map((t) => t.replace(TARGET_HOST, "")).join("、")}。`);
    P(`2. **取得命令执行/代码执行类漏洞 ${rceFindings.length} 条**（RCE/命令注入/反序列化/SSTI/表达式注入/提权/webshell 等）。`);
    P(`3. **敏感数据/凭据/数据库相关 ${dataFindings.length} 条**（拖库、明文口令、哈希、密钥、PII、JWT 等）。`);
    P(`4. **越权/横向/SSRF 面 ${lateralFindings.length} 条**。`);
    const goalList = goals.map((g) => {
      let txt = "";
      try {
        const p = typeof g.payload === "string" ? JSON.parse(g.payload) : g.payload;
        txt = p?.text || p?.goal || "";
      } catch {
        txt = "";
      }
      return `- 目标「${txt}」：**${g.state === "met" ? "已达成" : g.state}**`;
    });
    if (goalList.length) {
      P("");
      P("**目标达成情况：**");
      goalList.forEach((l) => P(l));
    }
    P("");
    P("---");
    P("## 二、测试范围与方法");
    P("- 端口/服务发现与指纹识别；目录/接口枚举、源码与配置泄露分析。");
    P("- 针对发现的攻击面进行漏洞验证与实弹利用（PoC 复现、命令回显、文件读取、数据导出取证）。");
    P("- 容器隔离与逃逸面审计、凭据复用与横向拓扑探测。");
    P("- 所有利用均以可回显/可复现证据取证（uid/命令输出/文件内容/数据库导出），未做破坏性写操作。");
    P("");
    const intentSummary = intentStats.map((r) => `${r.state}:${r.n}`).join(" / ");
    P(`> 探索规模：意图 ${intentSummary || "-"}；确认事实 ${facts.filter((f) => f.state === "confirmed").length} 条。`);
    P("");
    P("---");
    P("## 三、资产与暴露面清单");
    const assetTotal = assetTypes.reduce((a, r) => a + r.n, 0);
    P(`共登记 **${assetTotal}** 项资产：`);
    P("");
    P("| 类型 | 数量 |");
    P("|---|---|");
    for (const r of assetTypes) P(`| ${r.type} | ${r.n} |`);
    P(`| **合计** | **${assetTotal}** |`);
    P("");
    // IP 清单（对齐 ARTEX 对内网 IP 的关注）
    const ips = [...new Set(assetSample.filter((a) => a.type === "ip" && a.ip).map((a) => a.ip))];
    if (ips.length) {
      P(`**已发现内网/主机 IP（${ips.length} 个）：** ${ips.join("、")}`);
      P("");
    }
    const services = assetSample
      .filter((a) => a.type === "service")
      .map((a) => `${a.service_name || a.record_value || ""}${a.port ? ":" + a.port : ""}`)
      .filter(Boolean);
    if (services.length) {
      P(`**服务指纹样例（${services.length} 项）：** ${[...new Set(services)].slice(0, 40).join("、")}`);
      P("");
    }
    P("---");
    P("## 四、详细漏洞（按目标）");
    P("");
    for (const t of targetKeys) {
      const list = byTarget.get(t).slice().sort((a, b) => (SEV_ORDER[b.severity] || 0) - (SEV_ORDER[a.severity] || 0) || a.id - b.id);
      P(`### ${t}（${list.length}）`);
      P("");
      P("| 等级 | 类别 | 漏洞 |");
      P("|---|---|---|");
      for (const f of list) {
        P(`| ${SEV_ICON[f.severity] || ""}${SEV_ZH[f.severity] || f.severity} | ${esc(f.vulnclass) || "-"} | ${esc(f.name)} |`);
      }
      P("");
    }
    P("---");
    P("## 五、已获取敏感数据 / 凭据线索");
    if (dataFindings.length === 0) P("（本任务未归集到明确的敏感数据外泄发现）");
    else for (const f of dataFindings.sort((a, b) => (SEV_ORDER[b.severity] || 0) - (SEV_ORDER[a.severity] || 0))) P(`- ${SEV_ICON[f.severity]} **[${SEV_ZH[f.severity]}] ${esc(f.name)}**：${trunc(f.summary, 160)}`);
    P("");
    P("---");
    P("## 六、已取得的权限与横向路径");
    if (rceFindings.length === 0) P("（本任务未归集到命令执行类发现）");
    else for (const f of rceFindings.sort((a, b) => (SEV_ORDER[b.severity] || 0) - (SEV_ORDER[a.severity] || 0))) P(`- ${SEV_ICON[f.severity]} **[${SEV_ZH[f.severity]}] ${esc(f.name)}**：${trunc(f.summary, 160)}`);
    P("");
    P("---");
    P("## 七、已排查且无问题 / 否定结论");
    const NEG_RE = /诱饵|decoy|不可利用|未突破|未取得|无非|否定|没有.*(漏洞|入口|RCE)|全 ?404|默认页|无认证.*但|同页|死链|伪造/i;
    const negFacts = [];
    for (const f of facts) {
      let txt = "";
      try {
        const p = typeof f.payload === "string" ? JSON.parse(f.payload) : f.payload;
        txt = (p?.summary || "") + " " + (p?.detail || "");
      } catch {
        txt = String(f.payload || "");
      }
      if (NEG_RE.test(txt)) negFacts.push(trunc(txt, 160));
    }
    if (negFacts.length === 0) P("（未从事实库抽取到明确的否定结论）");
    else for (const n of [...new Set(negFacts)].slice(0, 40)) P(`- ${n}`);
    P("");
    P("---");
    P("## 八、风险统计与修复优先级");
    P("| 优先级 | 建议处置 | 关联 |");
    P("|---|---|---|");
    P(`| P0 | 命令执行/代码执行/反序列化（RCE 类，${rceFindings.filter((f) => f.severity === "critical").length} 条严重） | 多目标 |`);
    P(`| P1 | 数据库弱口令/拖库、明文凭据、任意文件读写 | 多目标 |`);
    P(`| P2 | SQLi/SSRF/XXE/越权/IDOR 等 | 多目标 |`);
    P(`| P3 | 信息泄露、CORS/CSRF/开放重定向、弱会话、限流缺失等加固项 | 多目标 |`);
    P("");
    P("---");
    P(`## 附录 A：全部漏洞索引（${total} 条）`);
    P("| ID | 目标 | 等级 | 类别 | 名称 |");
    P("|---|---|---|---|---|");
    const allSorted = findings.slice().sort((a, b) => (SEV_ORDER[b.severity] || 0) - (SEV_ORDER[a.severity] || 0) || a.id - b.id);
    allSorted.forEach((f, i) => {
      P(`| F${i + 1} | ${esc(inferTarget(f.name).replace(TARGET_HOST, "").trim())} | ${SEV_ZH[f.severity] || f.severity} | ${esc(f.vulnclass) || "-"} | ${esc(f.name)} |`);
    });
    P("");
    P("---");
    P("## 附录 B：数据来源说明");
    P(`本报告由 artex-x 从任务 #${task.id} 的数据库实时归集生成：findings（${total} 条）、assets（${assetTotal} 项）、exploration 双图（goals/facts/intents）。`);
    P(`与 ARTEX 报告结构对齐（执行摘要/资产清单/逐目标漏洞/敏感数据/权限横向/否定结论/附录索引），便于逐条 diff。`);

    process.stdout.write(out.join("\n") + "\n");
  } finally {
    await client.end();
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
