import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { isIP } from "node:net";
import type { Db } from "../db/pool.js";
import {
  createAssetInterceptRule,
  createInterceptRule,
  createTaskInterceptRule,
  deleteAssetInterceptRule,
  deleteInterceptRule,
  deleteTaskInterceptRule,
  getInterceptDetail,
  getInterceptExecution,
  getInterceptPending,
  isApprovalFilterEmpty,
  listAllIntercepts,
  listAssetInterceptRules,
  listInterceptRules,
  listInterceptsPage,
  listPendingIntercepts,
  listTaskInterceptRules,
  listTaskIntercepts,
  listTaskInterceptsPage,
  resolveIntercept,
  toggleAssetInterceptRule,
  toggleInterceptRule,
  toggleTaskInterceptRule,
  updateAssetInterceptRule,
  updateInterceptRule,
  updateTaskInterceptRule,
  type InterceptApprovalFilter,
} from "../db/intercept.js";
import { judgeUsageStats } from "../db/llmRecords.js";
import { getEnabledTools, getJudgeConfig, setEnabledTools, setJudgeConfig, validateJudgeRetry, DEFAULT_INCOMPLETE_SCRIPT_ACTION, type JudgeConfig } from "../subsystems/intercept/engine.js";
import { getConversation } from "../db/conversations.js";
import { activityDTO } from "../dto/activity.js";
import { queryInt, queryStr, writeErr, writeJSON } from "../http.js";

// Intercept surface (mirrors server/intercept.go, server/asset_intercept.go and
// server/task_intercept.go): global command/tool rules, the global asset
// blocklist, per-task block/allow rules, the ask-approval queue + history +
// execution navigation, and the tool/judge configuration. Rule enforcement on
// the live tool-call path is wired later; this milestone delivers the full
// CRUD/config/query contract.

export interface InterceptRoutesDeps {
  pool: Db;
}

// --- body helpers ----------------------------------------------------------

function bodyObj(req: FastifyRequest): Record<string, unknown> {
  return (req.body && typeof req.body === "object" ? req.body : {}) as Record<string, unknown>;
}
function sval(v: unknown): string {
  return typeof v === "string" ? v : "";
}
function bval(v: unknown): boolean {
  return v === true;
}
function ival(v: unknown): number {
  const n = typeof v === "number" ? v : Number(v);
  return Number.isFinite(n) ? Math.trunc(n) : 0;
}
function fval(v: unknown): number {
  const n = typeof v === "number" ? v : Number(v);
  return Number.isFinite(n) ? n : 0;
}

function intParam(req: FastifyRequest, name: string): number | null {
  const p = req.params as Record<string, string | undefined>;
  const n = Number.parseInt(p[name] ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

// --- intercept rule validation --------------------------------------------

interface InterceptRuleReq {
  name: string;
  enabled: boolean;
  priority: number;
  match_target: string;
  match_type: string;
  pattern: string;
  action: string;
  message: string;
  timeout_enabled: boolean;
  timeout_seconds: number;
  timeout_action: string;
}

function parseInterceptRuleReq(b: Record<string, unknown>): InterceptRuleReq {
  return {
    name: sval(b["name"]),
    enabled: bval(b["enabled"]),
    priority: ival(b["priority"]),
    match_target: sval(b["match_target"]),
    match_type: sval(b["match_type"]),
    pattern: sval(b["pattern"]),
    action: sval(b["action"]),
    message: sval(b["message"]),
    timeout_enabled: bval(b["timeout_enabled"]),
    timeout_seconds: ival(b["timeout_seconds"]),
    timeout_action: sval(b["timeout_action"]),
  };
}

function validateInterceptRuleReq(req: InterceptRuleReq): string | null {
  if (req.name === "") return "name 不能为空";
  if (req.match_target !== "tool_name" && req.match_target !== "tool_input") return "match_target 必须是 tool_name 或 tool_input";
  if (req.match_type !== "string" && req.match_type !== "regex") return "match_type 必须是 string 或 regex";
  if (req.pattern === "") return "pattern 不能为空";
  if (req.action !== "allow" && req.action !== "deny" && req.action !== "ask") return "action 必须是 allow、deny 或 ask";
  if (req.match_type === "regex") {
    try {
      new RegExp(req.pattern);
    } catch (e) {
      return `pattern 不是有效正则：${(e as Error).message}`;
    }
  }
  return null;
}

// --- asset rule validation -------------------------------------------------

function isCidr(s: string): boolean {
  const idx = s.lastIndexOf("/");
  if (idx < 0) return false;
  const addr = s.slice(0, idx);
  const pref = s.slice(idx + 1);
  const fam = isIP(addr);
  if (fam === 0) return false;
  if (!/^\d{1,3}$/.test(pref)) return false;
  const n = Number(pref);
  return n >= 0 && n <= (fam === 4 ? 32 : 128);
}

/** Validates an asset rule kind+pattern (already trimmed). Returns error string or null. */
function validateAssetRulePattern(kind: string, pattern: string): string | null {
  if (pattern === "") return "pattern 不能为空";
  switch (kind) {
    case "exact_domain":
    case "exact_url":
    case "fuzzy_domain":
    case "fuzzy_ip":
    case "fuzzy_url":
      return null;
    case "exact_ip":
      if (isIP(pattern) === 0) return `exact_ip 不是有效 IP 地址：${pattern}`;
      return null;
    case "cidr":
      if (!isCidr(pattern)) return `cidr 不是有效网段（形如 192.168.0.0/16）：${pattern}`;
      return null;
    default:
      return `kind 无效：${kind}`;
  }
}

// --- filter / paging -------------------------------------------------------

function interceptFilterParams(req: FastifyRequest): { filter: InterceptApprovalFilter; error?: string } {
  const filter: InterceptApprovalFilter = {
    status: queryStr(req, "status"),
    decision_source: queryStr(req, "decision_source"),
    search: queryStr(req, "q").trim(),
    createdFrom: queryStr(req, "from"),
    createdTo: queryStr(req, "to"),
  };
  const search = filter.search ?? "";
  if (Array.from(search).length > 200) return { filter, error: "q 不能超过 200 个字符" };
  if (search.startsWith("#")) {
    const id = Number.parseInt(search.slice(1), 10);
    if (Number.isNaN(id) || id <= 0) return { filter, error: "审批编号必须为 # 后接正整数" };
  }
  const dateRe = /^\d{4}-\d{2}-\d{2}$/;
  for (const [name, value] of [
    ["from", filter.createdFrom ?? ""],
    ["to", filter.createdTo ?? ""],
  ] as const) {
    if (value === "") continue;
    if (!dateRe.test(value) || Number.isNaN(Date.parse(value))) return { filter, error: `${name} 必须是 YYYY-MM-DD 日期` };
  }
  if (filter.createdFrom && filter.createdTo && filter.createdFrom > filter.createdTo) {
    return { filter, error: "from 不能晚于 to" };
  }
  if (filter.status && !["pending", "allowed", "denied", "timeout"].includes(filter.status)) {
    return { filter, error: "status 必须是 pending、allowed、denied 或 timeout" };
  }
  if (filter.decision_source && !["model", "rule", "manual", "unknown"].includes(filter.decision_source)) {
    return { filter, error: "decision_source 必须是 model、rule、manual 或 unknown" };
  }
  return { filter };
}

function interceptPageParams(req: FastifyRequest): { page: number; size: number } {
  let page = queryInt(req, "page", 1);
  let size = queryInt(req, "size", 20);
  if (page < 1) page = 1;
  if (size < 1) size = 20;
  if (size > 100) size = 100;
  return { page, size };
}

function rawMode(req: FastifyRequest, filter: InterceptApprovalFilter): boolean {
  return queryStr(req, "page") === "" && queryStr(req, "size") === "" && isApprovalFilterEmpty(filter);
}

export function interceptRoutes(app: FastifyInstance, deps: InterceptRoutesDeps): void {
  const pool = deps.pool;

  // --- global intercept rules ---------------------------------------------

  app.get("/api/intercept/rules", async (_req, reply) => {
    writeJSON(reply, 200, { rules: await listInterceptRules(pool) });
  });

  app.post("/api/intercept/rules", async (req, reply) => {
    const r = parseInterceptRuleReq(bodyObj(req));
    const err = validateInterceptRuleReq(r);
    if (err) return writeErr(reply, 400, err);
    writeJSON(reply, 200, await createInterceptRule(pool, r));
  });

  app.put("/api/intercept/rules/:id", async (req, reply) => {
    const id = intParam(req, "id");
    if (id === null) return writeErr(reply, 400, "bad rule id");
    const r = parseInterceptRuleReq(bodyObj(req));
    const err = validateInterceptRuleReq(r);
    if (err) return writeErr(reply, 400, err);
    writeJSON(reply, 200, await updateInterceptRule(pool, id, r));
  });

  app.delete("/api/intercept/rules/:id", async (req, reply) => {
    const id = intParam(req, "id");
    if (id === null) return writeErr(reply, 400, "bad rule id");
    await deleteInterceptRule(pool, id);
    writeJSON(reply, 200, { deleted: id });
  });

  app.post("/api/intercept/rules/:id/toggle", async (req, reply) => {
    const id = intParam(req, "id");
    if (id === null) return writeErr(reply, 400, "bad rule id");
    const enabled = bval(bodyObj(req)["enabled"]);
    await toggleInterceptRule(pool, id, enabled);
    writeJSON(reply, 200, { ok: true, enabled });
  });

  // --- global asset intercept rules ---------------------------------------

  app.get("/api/asset-intercept/rules", async (_req, reply) => {
    writeJSON(reply, 200, { rules: await listAssetInterceptRules(pool) });
  });

  app.post("/api/asset-intercept/rules", async (req, reply) => {
    const b = bodyObj(req);
    const kind = sval(b["kind"]);
    const pattern = sval(b["pattern"]).trim();
    const err = validateAssetRulePattern(kind, pattern);
    if (err) return writeErr(reply, 400, err);
    writeJSON(reply, 200, await createAssetInterceptRule(pool, kind, pattern, sval(b["note"]), bval(b["enabled"])));
  });

  app.put("/api/asset-intercept/rules/:id", async (req, reply) => {
    const id = intParam(req, "id");
    if (id === null) return writeErr(reply, 400, "bad rule id");
    const b = bodyObj(req);
    const kind = sval(b["kind"]);
    const pattern = sval(b["pattern"]).trim();
    const err = validateAssetRulePattern(kind, pattern);
    if (err) return writeErr(reply, 400, err);
    writeJSON(reply, 200, await updateAssetInterceptRule(pool, id, kind, pattern, sval(b["note"]), bval(b["enabled"])));
  });

  app.delete("/api/asset-intercept/rules/:id", async (req, reply) => {
    const id = intParam(req, "id");
    if (id === null) return writeErr(reply, 400, "bad rule id");
    await deleteAssetInterceptRule(pool, id);
    writeJSON(reply, 200, { deleted: id });
  });

  app.post("/api/asset-intercept/rules/:id/toggle", async (req, reply) => {
    const id = intParam(req, "id");
    if (id === null) return writeErr(reply, 400, "bad rule id");
    const enabled = bval(bodyObj(req)["enabled"]);
    await toggleAssetInterceptRule(pool, id, enabled);
    writeJSON(reply, 200, { ok: true, enabled });
  });

  // --- task-level intercept rules -----------------------------------------

  app.get("/api/tasks/:id/intercept-rules", async (req, reply) => {
    const taskID = intParam(req, "id");
    if (taskID === null) return writeErr(reply, 400, "bad task id");
    writeJSON(reply, 200, { rules: await listTaskInterceptRules(pool, taskID) });
  });

  app.post("/api/tasks/:id/intercept-rules", async (req, reply) => {
    const taskID = intParam(req, "id");
    if (taskID === null) return writeErr(reply, 400, "bad task id");
    const b = bodyObj(req);
    const action = sval(b["action"]) === "" ? "block" : sval(b["action"]);
    if (action !== "block" && action !== "allow") return writeErr(reply, 400, "action 必须是 block 或 allow");
    const kind = sval(b["kind"]);
    const pattern = sval(b["pattern"]).trim();
    const err = validateAssetRulePattern(kind, pattern);
    if (err) return writeErr(reply, 400, err);
    writeJSON(reply, 200, await createTaskInterceptRule(pool, taskID, action, kind, pattern, sval(b["note"]), bval(b["enabled"])));
  });

  app.put("/api/tasks/:id/intercept-rules/:rid", async (req, reply) => {
    const taskID = intParam(req, "id");
    if (taskID === null) return writeErr(reply, 400, "bad task id");
    const ruleID = intParam(req, "rid");
    if (ruleID === null) return writeErr(reply, 400, "bad rule id");
    const b = bodyObj(req);
    const action = sval(b["action"]) === "" ? "block" : sval(b["action"]);
    if (action !== "block" && action !== "allow") return writeErr(reply, 400, "action 必须是 block 或 allow");
    const kind = sval(b["kind"]);
    const pattern = sval(b["pattern"]).trim();
    const err = validateAssetRulePattern(kind, pattern);
    if (err) return writeErr(reply, 400, err);
    writeJSON(reply, 200, await updateTaskInterceptRule(pool, taskID, ruleID, action, kind, pattern, sval(b["note"]), bval(b["enabled"])));
  });

  app.delete("/api/tasks/:id/intercept-rules/:rid", async (req, reply) => {
    const taskID = intParam(req, "id");
    if (taskID === null) return writeErr(reply, 400, "bad task id");
    const ruleID = intParam(req, "rid");
    if (ruleID === null) return writeErr(reply, 400, "bad rule id");
    writeJSON(reply, 200, { deleted: await deleteTaskInterceptRule(pool, taskID, ruleID) });
  });

  app.post("/api/tasks/:id/intercept-rules/:rid/toggle", async (req, reply) => {
    const taskID = intParam(req, "id");
    if (taskID === null) return writeErr(reply, 400, "bad task id");
    const ruleID = intParam(req, "rid");
    if (ruleID === null) return writeErr(reply, 400, "bad rule id");
    const enabled = bval(bodyObj(req)["enabled"]);
    await toggleTaskInterceptRule(pool, taskID, ruleID, enabled);
    writeJSON(reply, 200, { ok: true, enabled });
  });

  // --- pending approvals ---------------------------------------------------

  app.get("/api/intercept/pending", async (_req, reply) => {
    writeJSON(reply, 200, { pending: await listPendingIntercepts(pool) });
  });

  app.get("/api/intercept/pending/:id", async (req, reply) => {
    const id = intParam(req, "id");
    if (id === null) return writeErr(reply, 400, "bad pending id");
    const p = await getInterceptPending(pool, id);
    if (!p) return writeErr(reply, 404, "not found");
    writeJSON(reply, 200, p);
  });

  app.post("/api/intercept/pending/:id/decide", async (req, reply) => {
    const id = intParam(req, "id");
    if (id === null) return writeErr(reply, 400, "bad pending id");
    const decision = sval(bodyObj(req)["decision"]);
    if (decision !== "allowed" && decision !== "denied") return writeErr(reply, 400, "decision 必须是 allowed 或 denied");
    const status = decision;
    const action = decision === "allowed" ? "allow" : "deny";
    const reason = decision === "allowed" ? "人工允许执行" : "人工拒绝执行";
    const resolved = await resolveIntercept(pool, id, status, action, reason, "manual");
    if (!resolved) return writeErr(reply, 409, "审批已处理或不存在，请刷新记录");
    writeJSON(reply, 200, { ok: true });
  });

  // --- history -------------------------------------------------------------

  app.get("/api/intercept/history", async (req, reply) => {
    const { filter, error } = interceptFilterParams(req);
    if (error) return writeErr(reply, 400, error);
    if (rawMode(req, filter)) {
      const items = await listAllIntercepts(pool, 200);
      return writeJSON(reply, 200, { items, total: items.length });
    }
    const { page, size } = interceptPageParams(req);
    const { items, total } = await listInterceptsPage(pool, "", page, size, filter);
    writeJSON(reply, 200, { items, total, page, page_size: size });
  });

  app.get("/api/intercept/history/:id", async (req, reply) => {
    const id = intParam(req, "id");
    if (id === null) return writeErr(reply, 400, "bad approval id");
    const detail = await getInterceptDetail(pool, id);
    if (!detail) return writeErr(reply, 404, "not found");
    writeJSON(reply, 200, detail);
  });

  app.get("/api/intercept/history/:id/execution", async (req, reply) => {
    const id = intParam(req, "id");
    if (id === null) return writeErr(reply, 400, "bad approval id");
    const result = await getInterceptExecution(pool, id);
    if (result.kind === "ok") {
      const e = result.exec;
      return writeJSON(reply, 200, {
        conversation_id: e.conversation_id,
        task_id: e.task_id,
        session: e.session,
        seq: e.seq,
        items: e.items.map(activityDTO),
      });
    }
    if (result.kind === "error") return writeErr(reply, result.status, result.message);
    // Approval record gone: a stale ?conversation= link lets us distinguish a
    // deleted conversation from a merely-out-of-range approval id.
    const convID = Number.parseInt(queryStr(req, "conversation"), 10);
    if (Number.isFinite(convID) && convID > 0) {
      const conv = await getConversation(pool, convID);
      if (!conv) return writeErr(reply, 410, "对话已被删除");
    }
    writeErr(reply, 404, "审批记录已被删除或不存在");
  });

  // --- task items ----------------------------------------------------------

  app.get("/api/intercept/task/:taskID", async (req, reply) => {
    const p = req.params as { taskID?: string };
    const taskID = p.taskID ?? "";
    if (taskID === "") return writeErr(reply, 400, "bad task id");
    const { filter, error } = interceptFilterParams(req);
    if (error) return writeErr(reply, 400, error);
    if (rawMode(req, filter)) {
      const items = await listTaskIntercepts(pool, taskID);
      return writeJSON(reply, 200, { items, total: items.length });
    }
    const { page, size } = interceptPageParams(req);
    const { items, total } = await listTaskInterceptsPage(pool, taskID, page, size, filter);
    writeJSON(reply, 200, { items, total, page, page_size: size });
  });

  // --- tool config ---------------------------------------------------------

  app.get("/api/intercept/tool-config", async (_req, reply) => {
    writeJSON(reply, 200, { enabled_tools: await getEnabledTools(pool) });
  });

  app.put("/api/intercept/tool-config", async (req, reply) => {
    const raw = bodyObj(req)["enabled_tools"];
    const tools = Array.isArray(raw) ? raw.filter((x): x is string => typeof x === "string") : [];
    await setEnabledTools(pool, tools);
    writeJSON(reply, 200, { ok: true });
  });

  // --- LLM fallback judge config ------------------------------------------

  app.get("/api/intercept/judge", async (_req, reply) => {
    writeJSON(reply, 200, await getJudgeConfig(pool));
  });

  app.put("/api/intercept/judge", async (req, reply) => {
    const b = bodyObj(req);
    const cfg: JudgeConfig = {
      enabled: bval(b["enabled"]),
      profile_id: ival(b["profile_id"]),
      prompt: sval(b["prompt"]),
      timeout_seconds: ival(b["timeout_seconds"]),
      retry_count: ival(b["retry_count"]),
      retry_interval_ms: ival(b["retry_interval_ms"]),
      fail_action: sval(b["fail_action"]),
      ask_timeout_seconds: ival(b["ask_timeout_seconds"]),
      ask_timeout_action: sval(b["ask_timeout_action"]),
      incomplete_script_action: sval(b["incomplete_script_action"]),
      confidence_threshold: 0.55,
    };
    if ("confidence_threshold" in b) {
      cfg.confidence_threshold = fval(b["confidence_threshold"]);
      if (cfg.confidence_threshold < 0 || cfg.confidence_threshold > 1) {
        return writeErr(reply, 400, "confidence_threshold 必须在 0 到 1 之间");
      }
    }
    if (cfg.fail_action !== "allow" && cfg.fail_action !== "ask" && cfg.fail_action !== "deny") {
      return writeErr(reply, 400, "fail_action 必须是 allow、ask 或 deny");
    }
    if (cfg.ask_timeout_action !== "allow" && cfg.ask_timeout_action !== "deny") {
      return writeErr(reply, 400, "ask_timeout_action 必须是 allow 或 deny");
    }
    if (cfg.incomplete_script_action === "") {
      cfg.incomplete_script_action = DEFAULT_INCOMPLETE_SCRIPT_ACTION;
    } else if (cfg.incomplete_script_action !== "ask" && cfg.incomplete_script_action !== "model") {
      return writeErr(reply, 400, "incomplete_script_action 必须是 ask 或 model");
    }
    try {
      validateJudgeRetry(cfg);
    } catch (e) {
      return writeErr(reply, 400, (e as Error).message);
    }
    try {
      await setJudgeConfig(pool, cfg);
    } catch (e) {
      const msg = (e as Error).message;
      return writeErr(reply, msg.includes("confidence_threshold") ? 400 : 500, msg);
    }
    writeJSON(reply, 200, { ok: true });
  });

  app.get("/api/intercept/judge/usage", async (req, reply) => {
    const days = queryInt(req, "days", 30);
    writeJSON(reply, 200, await judgeUsageStats(pool, days));
  });
}
