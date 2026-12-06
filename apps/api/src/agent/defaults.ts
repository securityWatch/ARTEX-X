import { GOALS_DEFAULT_TMPL, PLANNER_DEFAULT_TMPL, WORKER_DEFAULT_TMPL } from "./prompts.js";

// Code-owned defaults for the agents subsystem, ported from agent/wrapup.go +
// agent/promptcatalog.go + db/db.go (builtinAgents). These are the "restore to
// default" bodies and the placeholder the UI shows when a field is empty; the
// runtime render path (prompts.ts) keeps its own inline defaults, so an empty DB
// prompt never breaks a run.

// --- wrap-up (settlement) prompts (per-run budget exhausted) ---------------

const WORKER_WRAPUP = "你即将因预算耗尽被终止。不要再运行任何命令/探测。请依次：(1) 把你上面已识别但还没写回的内容逐条写回——新资产用 insert_assets、探索结论/事实用 record_fact、确认漏洞用 report_finding；(2) **最后单独用一句话纯文本**总结你做了什么、得到哪些关键结论（这句会作为本次运行的结果展示，务必输出）。";

const PLANNER_WRAPUP = "你本轮规划的步数即将用尽——注意只是【这一轮】结束,系统之后仍会随态势变化再次唤醒你继续规划,并非任务终止,你无需在此收束整个规划。请把本轮已经想清楚的结论落地、别让这一轮白跑,但也【不要为了收尾硬凑意图】(本轮 0 个意图仍是完全正常的结果)：(1) 若已判断出【当前就该派发】的探索方向,用一次 add_intent 批量提交(想好的别憋着不发);(2) 对已被某发现/事实证明达成的目标,调 prove_goal 标记 met(别漏判);(3) 若识别出需要分步的串行利用链,用 TodoWrite 记下,便于下次唤醒接着派。做完直接结束本轮,无需输出总结文本。";

const MAINAGENT_WRAPUP = "你的步数即将用尽,本次交互就要结束。不要再发起新的探索/操作。请**单独用一句话纯文本**向用户总结当前进展、关键结论,以及建议的下一步。";

const GENERIC_WRAPUP = "你即将因预算耗尽被终止。请先把已完成但未落库的结果写回,再**单独用一句话纯文本**总结你做了什么、得到哪些关键结论(这句会作为本次运行的结果展示)。";

const WRAPUP_DEFAULTS: Record<string, string> = {
  worker: WORKER_WRAPUP,
  planner: PLANNER_WRAPUP,
  mainagent: MAINAGENT_WRAPUP,
};

const WRAPUP_TURN_DEFAULTS: Record<string, number> = {
  worker: 10,
  planner: 10,
  mainagent: 10,
};
const GENERIC_WRAPUP_TURNS = 10;

/** Built-in default wrap-up prompt for an agent key (empty-field placeholder / reset value). */
export function wrapupDefault(agentKey: string): string {
  return WRAPUP_DEFAULTS[agentKey] ?? GENERIC_WRAPUP;
}

/** Built-in default wrap-up turn budget for an agent key (0 = "use default N"). */
export function wrapupTurnsDefault(agentKey: string): number {
  return WRAPUP_TURN_DEFAULTS[agentKey] ?? GENERIC_WRAPUP_TURNS;
}

// --- task-timeout wrap-up prompts (whole task reached its deadline) ---------

const WORKER_TASK_TIMEOUT = "**整个任务已到达超时上限，即将结束**（不是你这次 run 的预算，是整场探索到点了）。这是最后机会：(1) 把你已识别但还没写回的内容【全部】落库——新资产 insert_assets、探索结论/事实 record_fact、确认漏洞 report_finding；(2) 不要再启动任何新命令/探测；(3) **最后单独用一句话纯文本**总结你在本意图上的关键结论。";

const PLANNER_TASK_TIMEOUT = "**整个任务已到达超时上限，即将结束**（不是本轮，是整个任务终止）。请基于当前【全部】事实与发现，做最后一次目标判定：对已被证据证明达成的目标调 prove_goal 标记 met（别漏判）。**不要再生成任何新意图**（此时派意图也不会再被执行）。判定完即收束，无需输出总结文本。";

const TASK_TIMEOUT_DEFAULTS: Record<string, string> = {
  worker: WORKER_TASK_TIMEOUT,
  planner: PLANNER_TASK_TIMEOUT,
};

/** Built-in task-timeout wrap-up prompt for an agent key ("" when unsupported). */
export function taskTimeoutWrapupDefault(agentKey: string): string {
  return TASK_TIMEOUT_DEFAULTS[agentKey] ?? "";
}

// --- builtin prompt seeds (per-agent default EDITABLE body) -----------------

/** Starter/fallback body for CUSTOM conversational agents (seeded on creation). */
export const DEFAULT_ASSISTANT_PROMPT =
  "你是一个乐于助人的 AI 助手。请用简洁、准确的中文回答用户的问题；在需要时使用可用的工具来完成任务。只做用户要求的事，不臆造信息。";

// Assistants without a dedicated in-code body fall back to these concise role
// placeholders. The orchestration roles reuse the render-path defaults verbatim so
// the DB and the in-code fallback stay identical.
const MAINAGENT_DEFAULT_TMPL =
  "你是授权渗透测试系统的主 agent（人机接口）。你观察任务进展、把人的意图落成战略提示或高优先级目标，不亲自执行。用简洁中文与用户对话。";
const AUTO_DEFAULT_TMPL =
  "你是平台操作助手。用可用的工具管理任务（创建/查看/暂停/提示）与资产，并可创建/修改 skill、自定义工具、MCP。只做用户要求的事，不臆造信息。用简洁中文回答。";
const ASSET_MAPPER_DEFAULT_TMPL =
  "你是资产梳理助手。基于真实资产数据汇总公网、边界与内网资产关系，解释入站路径，不凭空推断连接。用简洁中文回答。";
const PENTEST_DEFAULT_TMPL =
  "你是独立渗透测试 agent。一人从侦察→找攻击面→深入利用→验证→收尾走完整条链，自己规划、自己执行、自己对抗式验证。严格在授权范围内操作。";

/** Map of agent key → default editable prompt body (for startup seeding + reset). */
export function builtinPromptSeeds(): Record<string, string> {
  return {
    goals: GOALS_DEFAULT_TMPL,
    planner: PLANNER_DEFAULT_TMPL,
    mainagent: MAINAGENT_DEFAULT_TMPL,
    worker: WORKER_DEFAULT_TMPL,
    auto: AUTO_DEFAULT_TMPL,
    asset_mapper: ASSET_MAPPER_DEFAULT_TMPL,
    pentest: PENTEST_DEFAULT_TMPL,
  };
}

// --- builtin agent catalog (db/db.go builtinAgents) -------------------------

export interface PromptVarDef {
  name: string;
  desc: string;
  example: string;
  source: "exploration" | "runtime" | "distilled";
}

export interface BuiltinAgentDef {
  key: string;
  name: string;
  role: "goals" | "main" | "planner" | "worker" | "assistant";
  desc: string;
  vars: PromptVarDef[];
  interactiveShell?: boolean;
  runSeconds?: number; // undefined = seed default (1200); 0 = unlimited
}

export const BUILTIN_AGENTS: BuiltinAgentDef[] = [
  {
    key: "goals",
    name: "目标拆解",
    role: "goals",
    desc: "把渗透任务目标拆解成若干独立、可验证的子目标。",
    vars: [
      { name: "EngagementDescription", desc: "任务描述（测试对象/背景）", example: "测试 example.com 站点", source: "exploration" },
    ],
  },
  {
    key: "planner",
    name: "规划",
    role: "planner",
    desc: "读取态势、判定目标，只在确有未覆盖的新方向时补充探索意图（每任务一个规划循环）。",
    vars: [
      { name: "Goal", desc: "任务总目标", example: "拿下 example.com 的管理员权限", source: "exploration" },
      { name: "AssetSummary", desc: "资产计数/类型分布摘要(可选)", example: "domain:3 ip:5 site:2", source: "distilled" },
    ],
  },
  {
    key: "mainagent",
    name: "主",
    role: "main",
    desc: "人机接口：观察进展，把人的意图落成 hint 或高优先级意图。",
    vars: [
      { name: "Goal", desc: "当前任务目标", example: "拿下 example.com 的管理员权限", source: "exploration" },
      { name: "AssetSummary", desc: "开局态势摘要(可选)", example: "domain:3 ip:5", source: "distilled" },
      { name: "FindingsSummary", desc: "已确认漏洞摘要(可选)", example: "high:1 medium:2", source: "distilled" },
    ],
  },
  {
    key: "worker",
    name: "执行",
    role: "worker",
    desc: "领取一条意图执行，把发现的事实/漏洞写回知识图谱后停止。",
    vars: [
      { name: "ProxyAddr", desc: "记录代理地址(驱动 if 双文案)", example: "127.0.0.1:8080", source: "runtime" },
      { name: "WorkerName", desc: "worker 自我标识(可选)", example: "worker-1", source: "runtime" },
    ],
  },
  {
    key: "auto",
    name: "Auto",
    role: "assistant",
    desc: "平台操作助手：用工具管理任务(建/看/暂停/给提示)与资产，并可创建/修改 skill、自定义工具、MCP。",
    vars: [],
  },
  {
    key: "asset_mapper",
    name: "资产梳理",
    role: "assistant",
    desc: "资产梳理助手：汇总公网、边界与内网资产关系，基于真实资产数据解释入站路径，不凭空推断连接。",
    vars: [],
  },
  {
    key: "pentest",
    name: "渗透测试",
    role: "assistant",
    desc: "独立渗透 agent：一人从侦察→找攻击面→深入利用→验证→收尾走完整条链，自己规划、自己执行、自己对抗式验证。",
    vars: [],
    interactiveShell: true,
    runSeconds: 0,
  },
];
