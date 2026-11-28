import type { Pool } from "pg";
import { exec } from "./db/query.js";
import { getSetting, setSetting } from "./db/settings.js";

// Built-in intercept rules, global asset blocklist and shipped-skill visibility.
// Ported verbatim from the reference db/db.go seedBuiltins helpers:
//   seedDefaultInterceptRules (v1) · seedDefaultInterceptRulesV2 · V3 ·
//   seedDefaultAssetInterceptRules · seedBuiltinSkillVisibility.
// These are product-shipped defaults (every rule is prefixed "[内置]"), so a fresh
// instance must carry them to match the reference /system/intercept page. Each
// family is gated by a settings flag AND insert-if-absent-by-name, so a user's
// later edit/disable/delete is never resurrected on restart.

interface RuleSeed {
  name: string;
  pattern: string;
  message: string;
  enabled: boolean;
  priority: number;
}

// v1 — system / database / HTTP destructive-command safety floor (18 rules: 9 shell,
// 4 database, 4 HTTP method, plus the generic destructive-command below is in v2).
const V1_RULES: RuleSeed[] = [
  // ── 系统破坏性命令 (priority 100) ──────────────────────────────────
  {
    name: "[内置] 递归强制删除 rm -rf",
    pattern: String.raw`(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive|--no-preserve-root)`,
    message: "禁止执行递归强制删除（rm -rf / rm --recursive），可能永久损坏系统或靶机环境",
    enabled: true,
    priority: 100,
  },
  {
    name: "[内置] 删除系统关键目录",
    pattern: String.raw`\brm\b[^"'\n]{0,60}["'\s](/|/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root)`,
    message: "禁止删除系统关键路径",
    enabled: true,
    priority: 100,
  },
  {
    name: "[内置] 磁盘格式化 mkfs",
    pattern: String.raw`\bmkfs\b`,
    message: "禁止格式化磁盘（mkfs）",
    enabled: true,
    priority: 100,
  },
  {
    name: "[内置] 覆写磁盘设备 dd",
    pattern: String.raw`\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]`,
    message: "禁止使用 dd 覆写磁盘设备",
    enabled: true,
    priority: 100,
  },
  {
    name: "[内置] Fork 炸弹",
    pattern: String.raw`:\(\)\s*\{[^}]*:\|:`,
    message: "禁止执行 Fork 炸弹",
    enabled: true,
    priority: 100,
  },
  {
    name: "[内置] 关机 / 重启",
    pattern: String.raw`\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b`,
    message: "禁止执行关机或重启命令",
    enabled: true,
    priority: 100,
  },
  {
    name: "[内置] 杀死全部进程",
    pattern: String.raw`\bkill\s+-9\s+-1\b|\bkillall\s+-9\b`,
    message: "禁止 kill -9 -1 或 killall -9（杀死所有进程）",
    enabled: true,
    priority: 100,
  },
  {
    name: "[内置] 磁盘擦除 shred / wipe",
    pattern: String.raw`\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]`,
    message: "禁止对磁盘设备执行 shred/wipe 擦除",
    enabled: true,
    priority: 100,
  },
  {
    name: "[内置] 清空防火墙规则",
    pattern: String.raw`\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b`,
    message: "禁止清空防火墙规则（iptables -F / nft flush）",
    enabled: true,
    priority: 100,
  },
  // ── 数据库破坏性操作 (priority 90) ─────────────────────────────────
  {
    name: "[内置] SQL DROP DATABASE / TABLE / SCHEMA",
    pattern: String.raw`(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`,
    message: "禁止执行 DROP 操作，可能不可逆地销毁数据库对象",
    enabled: true,
    priority: 90,
  },
  {
    name: "[内置] SQL TRUNCATE",
    pattern: String.raw`(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w`,
    message: "禁止执行 TRUNCATE，可能清空数据表所有数据",
    enabled: true,
    priority: 90,
  },
  {
    name: "[内置] MongoDB drop / dropDatabase",
    pattern: String.raw`(?i)\.(?:dropDatabase|dropCollection|drop)\s*\(`,
    message: "禁止执行 MongoDB drop 操作",
    enabled: true,
    priority: 90,
  },
  {
    name: "[内置] Redis FLUSHALL / FLUSHDB",
    pattern: String.raw`(?i)\b(?:FLUSHALL|FLUSHDB)\b`,
    message: "禁止执行 Redis FLUSHALL / FLUSHDB，可能清空全部缓存数据",
    enabled: true,
    priority: 90,
  },
  // ── HTTP 破坏性请求 (priority 80) ──────────────────────────────────
  {
    name: "[内置] curl / wget 发送 DELETE 请求",
    pattern: String.raw`(?i)\bcurl\b[^|\n&;"]{0,300}(?:-X\s*DELETE|--request\s+DELETE|-XDELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE`,
    message: "禁止通过 curl/wget 发送 HTTP DELETE 请求，可能删除目标系统数据",
    enabled: true,
    priority: 80,
  },
  {
    name: "[内置] Python HTTP 客户端 DELETE（requests/httpx/aiohttp）",
    pattern: String.raw`(?i)\b(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\(`,
    message: "禁止使用 Python HTTP 客户端发送 DELETE 请求",
    enabled: true,
    priority: 80,
  },
  {
    name: "[内置] 脚本中声明 HTTP DELETE 方法（JS/通用）",
    pattern: String.raw`(?i)axios\.delete\s*\(|method\s*[:=]\s*['"]DELETE['"]`,
    message: "禁止在脚本中声明并发送 HTTP DELETE 请求",
    enabled: true,
    priority: 80,
  },
  {
    name: "[内置] 批量清空 / 清除接口路径",
    pattern: String.raw`(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`,
    message: "禁止调用批量清空或销毁类接口（/clear /wipe /flush /purge 等）",
    enabled: true,
    priority: 80,
  },
];

// v2 — the two safety patterns that used to be hard-coded in the guard. The exfil
// rule ships DISABLED by default (its pipe pattern mis-fires on legitimate
// reverse-shell / data-transfer pipes) — the user enables it manually.
const V2_RULES: RuleSeed[] = [
  {
    name: "[内置] 破坏性系统命令",
    pattern: String.raw`(?i)\b(rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)`,
    message: "破坏性命令被拒绝（rm -rf / / mkfs / dd / fork bomb / 关机重启 / 覆写磁盘设备）",
    enabled: true,
    priority: 100,
  },
  {
    name: "[内置] 数据外泄管道",
    pattern: String.raw`(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))`,
    message: "疑似数据外泄管道被拒绝（命令输出经 curl/wget/nc 外传）",
    enabled: false,
    priority: 80,
  },
];

// v3 — delete-endpoint path rule (a plain curl 'http://t/api/user/delete?id=1' slipped
// through every above rule; most apps expose deletion via GET/POST, not the DELETE
// method). The separator requirement keeps /delivery, /details, /delta, /delegate out.
const V3_RULES: RuleSeed[] = [
  {
    name: "[内置] 删除类接口路径",
    pattern: String.raw`(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`,
    message:
      "禁止调用删除类接口（/delete /remove /unlink /erase 等），不论使用哪种 HTTP 方法——多数应用的删除接口用 GET/POST 就能触发，同样会真实删除目标数据",
    enabled: true,
    priority: 80,
  },
];

// Built-in asset blocklist: fuzzy-domain matches for government / education sites.
const ASSET_RULES: { kind: string; pattern: string; note: string }[] = [
  { kind: "fuzzy_domain", pattern: ".gov", note: "[内置] 政府网站 (.gov)" },
  { kind: "fuzzy_domain", pattern: ".gov.cn", note: "[内置] 政府网站 (.gov.cn)" },
  { kind: "fuzzy_domain", pattern: ".edu", note: "[内置] 教育网站 (.edu)" },
  { kind: "fuzzy_domain", pattern: ".edu.cn", note: "[内置] 教育网站 (.edu.cn)" },
];

// Shipped-skill → default-agent visibility. Skill FILES live on the filesystem; the
// DB only carries the visibility binding. Skills omitted here (playwright-cli,
// scopesentry) ship invisible by default.
const SKILL_VISIBILITY: Record<string, string[]> = {
  "api-recon": ["auto", "pentest", "worker"],
};

async function insertRuleIfAbsent(pool: Pool, r: RuleSeed): Promise<void> {
  await exec(
    pool,
    `INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
     SELECT $1, $2, $3, 'tool_input', 'regex', $4, 'deny', $5, false, 60, 'deny'
     WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
    [r.name, r.enabled, r.priority, r.pattern, r.message],
  );
}

async function seedRules(pool: Pool, flagKey: string, rules: RuleSeed[]): Promise<void> {
  if ((await getSetting(pool, flagKey)) === "done") return;
  for (const r of rules) await insertRuleIfAbsent(pool, r);
  await setSetting(pool, flagKey, "done");
}

async function seedDefaultInterceptRules(pool: Pool): Promise<void> {
  await seedRules(pool, "intercept_default_rules_v1", V1_RULES);
  await seedRules(pool, "intercept_default_rules_v2", V2_RULES);
  await seedRules(pool, "intercept_default_rules_v3", V3_RULES);
}

async function seedDefaultAssetInterceptRules(pool: Pool): Promise<void> {
  if ((await getSetting(pool, "asset_intercept_default_rules_v1")) === "done") return;
  for (const r of ASSET_RULES) {
    await exec(
      pool,
      `INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
       SELECT true, $1, $2, $3, true
       WHERE NOT EXISTS (SELECT 1 FROM asset_intercept_rules WHERE pattern = $2 AND builtin = true)`,
      [r.kind, r.pattern, r.note],
    );
  }
  await setSetting(pool, "asset_intercept_default_rules_v1", "done");
}

async function seedBuiltinSkillVisibility(pool: Pool): Promise<void> {
  for (const [skillName, agentKeys] of Object.entries(SKILL_VISIBILITY)) {
    for (const key of agentKeys) {
      await exec(
        pool,
        `INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
         SELECT id, $2, true FROM agents WHERE key = $1
         ON CONFLICT (agent_id, skill_name) DO NOTHING`,
        [key, skillName],
      );
    }
  }
}

// Entry point, called once at startup after the built-in agents exist (skill
// visibility binds to agents by key). Best-effort per family so a hiccup in one
// never blocks startup.
export async function seedInterceptDefaults(pool: Pool): Promise<void> {
  try {
    await seedDefaultInterceptRules(pool);
  } catch {
    // best-effort
  }
  try {
    await seedDefaultAssetInterceptRules(pool);
  } catch {
    // best-effort
  }
  try {
    await seedBuiltinSkillVisibility(pool);
  } catch {
    // best-effort
  }
}
