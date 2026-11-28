import type { QueryResultRow } from "pg";
import type { Activity } from "./exploration.js";
import { exec, query, queryOne, toNum, type Queryable } from "./query.js";

// Intercept repository: the command/tool intercept rules (§K intercept_rules),
// the ask-approval queue (intercept_pending) with its lazy-loaded audit detail,
// the global asset blocklist (asset_intercept_rules), and per-task asset
// block/allow rules (task_intercept_rules). Ported from db/intercept.go,
// db/intercept_detail.go, db/intercept_execution.go, db/asset_intercept.go and
// db/task_intercept.go. Rule matching / enforcement lives in
// subsystems/intercept/engine.ts; this layer only persists and reads rows.

// --- intercept_rules -------------------------------------------------------

export interface InterceptRule {
  id: number;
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
  created_at: Date;
  updated_at: Date;
}

interface InterceptRuleRow extends QueryResultRow {
  id: string;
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
  created_at: Date;
  updated_at: Date;
}

const INTERCEPT_RULE_COLS = `id, name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action, created_at, updated_at`;

function mapInterceptRule(r: InterceptRuleRow): InterceptRule {
  return {
    id: toNum(r.id),
    name: r.name,
    enabled: r.enabled,
    priority: r.priority,
    match_target: r.match_target,
    match_type: r.match_type,
    pattern: r.pattern,
    action: r.action,
    message: r.message,
    timeout_enabled: r.timeout_enabled,
    timeout_seconds: r.timeout_seconds,
    timeout_action: r.timeout_action,
    created_at: r.created_at,
    updated_at: r.updated_at,
  };
}

/** Returns all rules ordered by priority DESC then id. */
export async function listInterceptRules(q: Queryable): Promise<InterceptRule[]> {
  const rows = await query<InterceptRuleRow>(q, `SELECT ${INTERCEPT_RULE_COLS} FROM intercept_rules ORDER BY priority DESC, id`);
  return rows.map(mapInterceptRule);
}

export interface InterceptRuleInput {
  name: string;
  match_target: string;
  match_type: string;
  pattern: string;
  action: string;
  message: string;
  priority: number;
  enabled: boolean;
  timeout_enabled: boolean;
  timeout_seconds: number;
  timeout_action: string;
}

export async function createInterceptRule(q: Queryable, r: InterceptRuleInput): Promise<InterceptRule> {
  const row = await queryOne<InterceptRuleRow>(
    q,
    `INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
     RETURNING ${INTERCEPT_RULE_COLS}`,
    [r.name, r.enabled, r.priority, r.match_target, r.match_type, r.pattern, r.action, r.message, r.timeout_enabled, r.timeout_seconds, r.timeout_action],
  );
  return mapInterceptRule(row!);
}

export async function updateInterceptRule(q: Queryable, id: number, r: InterceptRuleInput): Promise<InterceptRule> {
  const row = await queryOne<InterceptRuleRow>(
    q,
    `UPDATE intercept_rules
        SET name=$2, enabled=$3, priority=$4, match_target=$5,
            match_type=$6, pattern=$7, action=$8, message=$9,
            timeout_enabled=$10, timeout_seconds=$11, timeout_action=$12
      WHERE id=$1
      RETURNING ${INTERCEPT_RULE_COLS}`,
    [id, r.name, r.enabled, r.priority, r.match_target, r.match_type, r.pattern, r.action, r.message, r.timeout_enabled, r.timeout_seconds, r.timeout_action],
  );
  return mapInterceptRule(row!);
}

export async function deleteInterceptRule(q: Queryable, id: number): Promise<void> {
  await exec(q, `DELETE FROM intercept_rules WHERE id=$1`, [id]);
}

export async function toggleInterceptRule(q: Queryable, id: number, enabled: boolean): Promise<void> {
  await exec(q, `UPDATE intercept_rules SET enabled=$2 WHERE id=$1`, [id, enabled]);
}

// --- intercept_pending -----------------------------------------------------

export interface InterceptPending {
  id: number;
  rule_id: number | null;
  conversation_id: number | null;
  task_id: string | null;
  agent_name: string;
  tool_name: string;
  tool_input: unknown;
  status: string;
  decision_source: string;
  reason: string;
  decided_at: Date | null;
  created_at: Date;
}

interface InterceptPendingRow extends QueryResultRow {
  id: string;
  rule_id: string | null;
  conversation_id: string | null;
  task_id: string | null;
  agent_name: string;
  tool_name: string;
  tool_input: unknown;
  status: string;
  reason: string;
  decided_at: Date | null;
  created_at: Date;
  decision_source: string;
}

const INTERCEPT_PENDING_COLS = `id, rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, status, reason, decided_at, created_at, decision_source`;

function mapInterceptPending(r: InterceptPendingRow): InterceptPending {
  return {
    id: toNum(r.id),
    rule_id: r.rule_id === null ? null : toNum(r.rule_id),
    conversation_id: r.conversation_id === null ? null : toNum(r.conversation_id),
    task_id: r.task_id,
    agent_name: r.agent_name,
    tool_name: r.tool_name,
    tool_input: r.tool_input,
    status: r.status,
    decision_source: r.decision_source,
    reason: r.reason,
    decided_at: r.decided_at,
    created_at: r.created_at,
  };
}

function interceptSource(ruleID: number, reason: string): string {
  if (ruleID !== 0) return "rule";
  if (reason.startsWith("[模型]")) return "model";
  return "unknown";
}

/** Inserts a pending approval record (status='pending') and returns its id. */
export async function createInterceptPending(
  q: Queryable,
  ruleID: number,
  convID: number,
  taskID: string,
  agentName: string,
  toolName: string,
  input: unknown,
  reason: string,
  audit?: unknown,
): Promise<number> {
  const row = await queryOne<{ id: string }>(
    q,
    `INSERT INTO intercept_pending(rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, reason, decision_source, audit)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`,
    [
      ruleID !== 0 ? ruleID : null,
      convID !== 0 ? convID : null,
      taskID !== "" ? taskID : null,
      agentName,
      toolName,
      input ?? {},
      reason,
      interceptSource(ruleID, reason),
      audit ?? null,
    ],
  );
  return toNum(row?.id);
}

/** Inserts an intercept_pending row already in a final (allowed/denied) state. */
export async function createDecidedIntercept(
  q: Queryable,
  ruleID: number,
  convID: number,
  taskID: string,
  agentName: string,
  toolName: string,
  input: unknown,
  status: string,
  reason: string,
  audit?: unknown,
): Promise<number> {
  const row = await queryOne<{ id: string }>(
    q,
    `INSERT INTO intercept_pending(rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, status, reason, decided_at, decision_source, audit)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW(), $9, $10) RETURNING id`,
    [
      ruleID !== 0 ? ruleID : null,
      convID !== 0 ? convID : null,
      taskID !== "" ? taskID : null,
      agentName,
      toolName,
      input ?? {},
      status,
      reason,
      interceptSource(ruleID, reason),
      audit ?? null,
    ],
  );
  return toNum(row?.id);
}

/** Returns all unresolved approval requests, newest first. */
export async function listPendingIntercepts(q: Queryable): Promise<InterceptPending[]> {
  const rows = await query<InterceptPendingRow>(
    q,
    `SELECT ${INTERCEPT_PENDING_COLS} FROM intercept_pending WHERE status='pending' ORDER BY created_at DESC`,
  );
  return rows.map(mapInterceptPending);
}

/** Returns one pending record, or null. */
export async function getInterceptPending(q: Queryable, id: number): Promise<InterceptPending | null> {
  const row = await queryOne<InterceptPendingRow>(
    q,
    `SELECT ${INTERCEPT_PENDING_COLS} FROM intercept_pending WHERE id=$1`,
    [id],
  );
  return row ? mapInterceptPending(row) : null;
}

// --- approval rows (pending joined with conversation + rule info) ----------

export interface InterceptApprovalRow extends InterceptPending {
  conv_title: string;
  conv_agent_key: string;
  rule_name: string;
}

interface InterceptApprovalRowRow extends InterceptPendingRow {
  conv_title: string;
  conv_agent_key: string;
  rule_name: string;
}

function mapApprovalRow(r: InterceptApprovalRowRow): InterceptApprovalRow {
  return {
    ...mapInterceptPending(r),
    conv_title: r.conv_title,
    conv_agent_key: r.conv_agent_key,
    rule_name: r.rule_name,
  };
}

// Keep legacy rows without decision_source consistent with their displayed source.
const APPROVAL_DECISION_SOURCE = `CASE
 WHEN ip.audit->>'decision_reason' LIKE '人工允许%' OR ip.audit->>'decision_reason' LIKE '人工拒绝%' THEN 'manual'
 ELSE COALESCE(NULLIF(ip.decision_source,''), CASE
   WHEN ip.rule_id IS NOT NULL THEN 'rule'
   WHEN ip.reason LIKE '[模型]%' THEN 'model' ELSE 'unknown' END)
 END`;

const APPROVAL_ROW_COLUMNS = `ip.id, ip.rule_id, ip.conversation_id, ip.task_id, ip.agent_name,
       ip.tool_name, ip.tool_input, ip.status, ip.reason, ip.decided_at, ip.created_at,
       (${APPROVAL_DECISION_SOURCE}) AS decision_source,
       COALESCE(c.title,'') AS conv_title,
       COALESCE(c.agent_key,'') AS conv_agent_key,
       COALESCE(ir.name,'') AS rule_name`;

const APPROVAL_ROW_JOINS = `
FROM intercept_pending ip
LEFT JOIN conversations c ON c.id = ip.conversation_id
LEFT JOIN tasks t ON t.id::text = ip.task_id
LEFT JOIN intercept_rules ir ON ir.id = ip.rule_id`;

const APPROVAL_ROW_SELECT = `SELECT ${APPROVAL_ROW_COLUMNS}${APPROVAL_ROW_JOINS}`;
const APPROVAL_ROW_SELECT_WITH_AUDIT = `SELECT ${APPROVAL_ROW_COLUMNS}, ip.audit${APPROVAL_ROW_JOINS}`;

/** Returns up to `limit` approval rows (newest first). */
export async function listAllIntercepts(q: Queryable, limit: number): Promise<InterceptApprovalRow[]> {
  const rows = await query<InterceptApprovalRowRow>(q, `${APPROVAL_ROW_SELECT} ORDER BY ip.created_at DESC LIMIT $1`, [limit]);
  return rows.map(mapApprovalRow);
}

export interface InterceptApprovalFilter {
  status?: string;
  decision_source?: string;
  search?: string;
  createdFrom?: string; // inclusive UTC calendar date YYYY-MM-DD
  createdTo?: string; // inclusive UTC calendar date YYYY-MM-DD
}

export function emptyApprovalFilter(): InterceptApprovalFilter {
  return { status: "", decision_source: "", search: "", createdFrom: "", createdTo: "" };
}

export function isApprovalFilterEmpty(f: InterceptApprovalFilter): boolean {
  return !f.status && !f.decision_source && !f.search && !f.createdFrom && !f.createdTo;
}

/** One 1-based page of approval rows scoped by task ("" = all) plus the total. */
export async function listInterceptsPage(
  q: Queryable,
  taskID: string,
  page: number,
  size: number,
  filter: InterceptApprovalFilter,
): Promise<{ items: InterceptApprovalRow[]; total: number }> {
  if (page < 1) page = 1;
  if (size <= 0) size = 20;
  if (size > 100) size = 100;
  const offset = (page - 1) * size;

  const conditions: string[] = [];
  const args: unknown[] = [];
  const add = (column: string, value: string): void => {
    if (value !== "") {
      args.push(value);
      conditions.push(`${column}=$${args.length}`);
    }
  };
  add("ip.task_id", taskID);
  add("ip.status", filter.status ?? "");
  add(APPROVAL_DECISION_SOURCE, filter.decision_source ?? "");
  if (filter.createdFrom) {
    args.push(filter.createdFrom);
    conditions.push(`ip.created_at >= $${args.length}::date`);
  }
  if (filter.createdTo) {
    args.push(filter.createdTo);
    conditions.push(`ip.created_at < ($${args.length}::date + INTERVAL '1 day')`);
  }
  const search = (filter.search ?? "").trim();
  let likeSearch = false;
  if (search.startsWith("#")) {
    const id = Number.parseInt(search.slice(1), 10);
    if (Number.isNaN(id) || id <= 0) throw new Error("审批编号必须为 # 后接正整数");
    add("ip.id", String(id));
  } else if (search !== "") {
    likeSearch = true;
    // Treat SQL LIKE metacharacters literally, including URL percent escapes.
    const pattern = search.replaceAll("\\", "\\\\").replaceAll("%", "\\%").replaceAll("_", "\\_");
    args.push("%" + pattern + "%");
    const like = `$${args.length}`;
    conditions.push(`(
      ip.id::text ILIKE ${like}
      OR ip.conversation_id::text ILIKE ${like}
      OR COALESCE(ip.task_id, '') ILIKE ${like}
      OR COALESCE(ip.agent_name, '') ILIKE ${like}
      OR COALESCE(ip.tool_name, '') ILIKE ${like}
      OR COALESCE(ip.tool_input::text, '') ILIKE ${like}
      OR COALESCE(ip.reason, '') ILIKE ${like}
      OR COALESCE(ip.audit::text, '') ILIKE ${like}
      OR COALESCE(c.title, '') ILIKE ${like}
      OR COALESCE(c.agent_key, '') ILIKE ${like}
      OR COALESCE(t.name, '') ILIKE ${like}
      OR COALESCE(t.description, '') ILIKE ${like}
      OR COALESCE(t.goal, '') ILIKE ${like}
      OR COALESCE(ir.name, '') ILIKE ${like}
    )`);
  }
  const where = conditions.length > 0 ? " WHERE " + conditions.join(" AND ") : "";
  const countFrom = likeSearch ? APPROVAL_ROW_JOINS : "FROM intercept_pending ip";
  const totalRow = await queryOne<{ c: string }>(q, `SELECT COUNT(*) AS c ${countFrom}${where}`, args);
  const total = toNum(totalRow?.c);

  const limitArg = args.length + 1;
  const offsetArg = limitArg + 1;
  const dataQ = `${APPROVAL_ROW_SELECT}${where} ORDER BY ip.created_at DESC, ip.id DESC LIMIT $${limitArg} OFFSET $${offsetArg}`;
  const rows = await query<InterceptApprovalRowRow>(q, dataQ, [...args, size, offset]);
  return { items: rows.map(mapApprovalRow), total };
}

/** Returns all approval rows for a specific task (newest first). */
export async function listTaskIntercepts(q: Queryable, taskID: string): Promise<InterceptApprovalRow[]> {
  const rows = await query<InterceptApprovalRowRow>(q, `${APPROVAL_ROW_SELECT} WHERE ip.task_id=$1 ORDER BY ip.created_at DESC`, [taskID]);
  return rows.map(mapApprovalRow);
}

/** Paginated variant of listTaskIntercepts. */
export async function listTaskInterceptsPage(
  q: Queryable,
  taskID: string,
  page: number,
  size: number,
  filter: InterceptApprovalFilter,
): Promise<{ items: InterceptApprovalRow[]; total: number }> {
  return listInterceptsPage(q, taskID, page, size, filter);
}

// --- detail (approval row + audit) -----------------------------------------

export interface InterceptContextEntry {
  kind: string;
  tool?: string;
  tool_use_id?: string;
  text: string;
  is_error?: boolean;
  truncated?: boolean;
}

export interface InterceptAudit {
  run_id?: string;
  tool_use_id?: string;
  correlation: string; // exact | ambiguous | unavailable
  input_digest: string;
  user_message: string;
  user_truncated?: boolean;
  context: InterceptContextEntry[];
  context_truncated?: boolean;
  captured_at: Date;
  model_fallback?: boolean;
  model_input?: unknown;
  model_input_digest?: string;
  initial_action: string;
  initial_reason: string;
  effective_action?: string;
  decision_reason?: string;
  rule_name?: string;
  config_digest?: string;
  profile_id?: number;
  execution_status: string;
  output?: string;
  output_truncated?: boolean;
  execution_ended_at?: Date;
}

export interface InterceptDetail extends InterceptApprovalRow {
  audit: InterceptAudit | null;
}

export async function getInterceptDetail(q: Queryable, id: number): Promise<InterceptDetail | null> {
  const row = await queryOne<InterceptApprovalRowRow & { audit: InterceptAudit | null }>(
    q,
    `${APPROVAL_ROW_SELECT_WITH_AUDIT} WHERE ip.id=$1`,
    [id],
  );
  if (!row) return null;
  return { ...mapApprovalRow(row), audit: row.audit ?? null };
}

// --- resolve / complete ----------------------------------------------------

/** Atomically settles a pending request. Returns whether a row transitioned. */
export async function resolveIntercept(
  q: Queryable,
  id: number,
  status: string,
  action: string,
  reason: string,
  source = "",
): Promise<boolean> {
  if (source !== "" && source !== "manual") {
    throw new Error(`无效审批来源 ${JSON.stringify(source)}`);
  }
  const execution = action === "allow" ? "awaiting_result" : "not_executed";
  const patch = JSON.stringify({ effective_action: action, decision_reason: reason, execution_status: execution });
  return (
    (await exec(
      q,
      `UPDATE intercept_pending SET status=$2, decided_at=NOW(),
          decision_source=CASE WHEN $5 <> '' THEN $5 ELSE decision_source END,
          audit=CASE WHEN audit IS NULL THEN NULL ELSE audit || $3::jsonb ||
          CASE WHEN $4='allow' AND audit->>'correlation' IS DISTINCT FROM 'exact'
          THEN '{"execution_status":"unknown"}'::jsonb ELSE '{}'::jsonb END END
       WHERE id=$1 AND status='pending'`,
      [id, status, patch, action, source],
    )) === 1
  );
}

/** Records the executed result of an allowed call (never for a blocked call). */
export async function completeIntercept(
  q: Queryable,
  id: number,
  runID: string,
  toolUseID: string,
  status: string,
  output: string,
  truncated: boolean,
): Promise<void> {
  const patch = JSON.stringify({ execution_status: status, output, output_truncated: truncated, execution_ended_at: new Date().toISOString() });
  await exec(
    q,
    `UPDATE intercept_pending SET audit=audit || $4::jsonb
      WHERE id=$1 AND audit->>'run_id'=$2 AND audit->>'tool_use_id'=$3
      AND audit->>'effective_action'='allow' AND audit->>'execution_status'='awaiting_result'`,
    [id, runID, toolUseID, patch],
  );
}

// --- execution navigation --------------------------------------------------

export const ERR_INTERCEPT_TASK_DELETED = "任务已被删除或归档";
export const ERR_INTERCEPT_SESSION_DELETED = "对应会话或执行记录已被删除或不存在";
export const ERR_INTERCEPT_EXECUTION_UNAVAILABLE = "未找到可唯一关联的原始工具调用；记录可能已删除，或旧审批没有保存关联 ID";

export interface InterceptExecution {
  conversation_id: number | null;
  task_id: string | null;
  session: string;
  seq: number;
  items: Activity[];
}

export type InterceptExecutionResult =
  | { kind: "ok"; exec: InterceptExecution }
  | { kind: "missing" }
  | { kind: "error"; message: string; status: number };

function mkActivity(id: number, nodeId: number | null, worker: string, kind: string, tool: string, toolUseId: string | null, isError: boolean, summary: string, createdAt: Date, mainSeg: number | null): Activity {
  return {
    id,
    nodeId,
    worker,
    kind,
    tool,
    toolUseId,
    isError,
    summary,
    metadata: {},
    inputTokens: null,
    outputTokens: null,
    cacheReadTokens: null,
    cacheWriteTokens: null,
    mainSeg,
    createdAt,
  };
}

/**
 * Resolves the original tool_use/tool_result pair for an approved intercept so
 * the UI can jump to it. Mirrors db.GetInterceptExecution: only an exact
 * correlation with a recorded tool_use_id is navigateable.
 */
export async function getInterceptExecution(q: Queryable, id: number): Promise<InterceptExecutionResult> {
  const approval = await getInterceptDetail(q, id);
  if (!approval) return { kind: "missing" };
  const audit = approval.audit;
  if (!audit || audit.correlation !== "exact" || !audit.tool_use_id) {
    return { kind: "error", message: ERR_INTERCEPT_EXECUTION_UNAVAILABLE, status: 409 };
  }

  let sql: string;
  let scope: unknown;
  if (approval.conversation_id !== null) {
    scope = approval.conversation_id;
    sql = `SELECT id, NULL::bigint AS node_id, COALESCE(worker,'') AS worker, kind, COALESCE(tool,'') AS tool, tool_use_id, is_error, COALESCE(summary,'') AS summary, created_at, NULL::integer AS main_seg FROM conversation_activities WHERE conversation_id=$1`;
  } else if (approval.task_id !== null) {
    const taskID = Number.parseInt(approval.task_id, 10);
    if (Number.isNaN(taskID) || taskID <= 0) {
      return { kind: "error", message: ERR_INTERCEPT_EXECUTION_UNAVAILABLE, status: 409 };
    }
    const exists = await queryOne<{ exists: boolean }>(
      q,
      `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND archived_at IS NULL AND deleted_at IS NULL) AS exists`,
      [taskID],
    );
    if (!exists?.exists) return { kind: "error", message: ERR_INTERCEPT_TASK_DELETED, status: 410 };
    scope = taskID;
    sql = `SELECT id, node_id, COALESCE(worker,'') AS worker, kind, COALESCE(tool,'') AS tool, tool_use_id, is_error, COALESCE(summary,'') AS summary, created_at, main_seg FROM activity WHERE exploration_id=(SELECT exploration_id FROM tasks WHERE id=$1 AND archived_at IS NULL AND deleted_at IS NULL)`;
  } else {
    return { kind: "error", message: ERR_INTERCEPT_EXECUTION_UNAVAILABLE, status: 409 };
  }

  // Three matches suffice to detect duplicate IDs without loading a transcript.
  interface ExecRow extends QueryResultRow {
    id: string;
    node_id: string | null;
    worker: string;
    kind: string;
    tool: string;
    tool_use_id: string | null;
    is_error: boolean;
    summary: string;
    created_at: Date;
    main_seg: number | null;
  }
  const rows = await query<ExecRow>(
    q,
    `${sql} AND tool_use_id=$2 AND kind IN ('tool_use','tool_result') ORDER BY id LIMIT 3`,
    [scope, audit.tool_use_id],
  );
  const items = rows.map((r) =>
    mkActivity(toNum(r.id), r.node_id === null ? null : toNum(r.node_id), r.worker, r.kind, r.tool, r.tool_use_id, r.is_error, r.summary, r.created_at, r.main_seg),
  );
  if (items.length === 0) return { kind: "error", message: ERR_INTERCEPT_SESSION_DELETED, status: 410 };
  if (items.length > 2) return { kind: "error", message: ERR_INTERCEPT_EXECUTION_UNAVAILABLE, status: 409 };

  const call = items[0]!;
  if (call.kind !== "tool_use" || call.tool !== approval.tool_name) {
    return { kind: "error", message: ERR_INTERCEPT_EXECUTION_UNAVAILABLE, status: 409 };
  }
  if (items.length === 2) {
    const result = items[1]!;
    const sameNode = (call.nodeId === null && result.nodeId === null) || (call.nodeId !== null && result.nodeId !== null && call.nodeId === result.nodeId);
    const callSeg = call.mainSeg ?? 0;
    const resultSeg = result.mainSeg ?? 0;
    if (
      result.kind !== "tool_result" ||
      result.worker !== call.worker ||
      (result.tool !== "" && result.tool !== call.tool) ||
      !sameNode ||
      callSeg !== resultSeg
    ) {
      return { kind: "error", message: ERR_INTERCEPT_EXECUTION_UNAVAILABLE, status: 409 };
    }
  }

  let session = "";
  if (approval.conversation_id === null) {
    if (call.worker === "mainagent") {
      session = `main:${call.mainSeg ?? 0}`;
    } else if (call.worker === "planner") {
      session = "plan";
    } else if (call.nodeId !== null) {
      session = `intent:${call.nodeId}`;
    } else {
      return { kind: "error", message: ERR_INTERCEPT_EXECUTION_UNAVAILABLE, status: 409 };
    }
  }
  return {
    kind: "ok",
    exec: {
      conversation_id: approval.conversation_id,
      task_id: approval.task_id,
      session,
      seq: call.id,
      items,
    },
  };
}

// --- asset_intercept_rules (global asset blocklist) -----------------------

export type AssetInterceptKind =
  | "exact_domain"
  | "exact_ip"
  | "exact_url"
  | "fuzzy_domain"
  | "fuzzy_ip"
  | "fuzzy_url"
  | "cidr";

export const ASSET_INTERCEPT_KINDS: readonly AssetInterceptKind[] = [
  "exact_domain",
  "exact_ip",
  "exact_url",
  "fuzzy_domain",
  "fuzzy_ip",
  "fuzzy_url",
  "cidr",
];

export interface AssetInterceptRule {
  id: number;
  enabled: boolean;
  kind: string;
  pattern: string;
  note: string;
  builtin: boolean;
  action?: string; // task-level only: block | allow (empty on global rules)
  created_at: Date;
  updated_at: Date;
}

interface AssetInterceptRuleRow extends QueryResultRow {
  id: string;
  enabled: boolean;
  kind: string;
  pattern: string;
  note: string;
  builtin: boolean;
  created_at: Date;
  updated_at: Date;
}

const ASSET_INTERCEPT_RULE_COLS = `id, enabled, kind, pattern, note, builtin, created_at, updated_at`;

function mapAssetInterceptRule(r: AssetInterceptRuleRow): AssetInterceptRule {
  return {
    id: toNum(r.id),
    enabled: r.enabled,
    kind: r.kind,
    pattern: r.pattern,
    note: r.note,
    builtin: r.builtin,
    created_at: r.created_at,
    updated_at: r.updated_at,
  };
}

/** Returns all global asset rules, built-ins first then newest first. */
export async function listAssetInterceptRules(q: Queryable): Promise<AssetInterceptRule[]> {
  const rows = await query<AssetInterceptRuleRow>(q, `SELECT ${ASSET_INTERCEPT_RULE_COLS} FROM asset_intercept_rules ORDER BY builtin DESC, id DESC`);
  return rows.map(mapAssetInterceptRule);
}

export async function createAssetInterceptRule(q: Queryable, kind: string, pattern: string, note: string, enabled: boolean): Promise<AssetInterceptRule> {
  const row = await queryOne<AssetInterceptRuleRow>(
    q,
    `INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
     VALUES ($1, $2, $3, $4, false)
     RETURNING ${ASSET_INTERCEPT_RULE_COLS}`,
    [enabled, kind, pattern, note],
  );
  return mapAssetInterceptRule(row!);
}

export async function updateAssetInterceptRule(q: Queryable, id: number, kind: string, pattern: string, note: string, enabled: boolean): Promise<AssetInterceptRule> {
  const row = await queryOne<AssetInterceptRuleRow>(
    q,
    `UPDATE asset_intercept_rules
        SET enabled=$2, kind=$3, pattern=$4, note=$5
      WHERE id=$1
      RETURNING ${ASSET_INTERCEPT_RULE_COLS}`,
    [id, enabled, kind, pattern, note],
  );
  return mapAssetInterceptRule(row!);
}

export async function deleteAssetInterceptRule(q: Queryable, id: number): Promise<void> {
  await exec(q, `DELETE FROM asset_intercept_rules WHERE id=$1`, [id]);
}

export async function toggleAssetInterceptRule(q: Queryable, id: number, enabled: boolean): Promise<void> {
  await exec(q, `UPDATE asset_intercept_rules SET enabled=$2 WHERE id=$1`, [id, enabled]);
}

// --- task_intercept_rules (per-task block/allow) --------------------------

interface TaskInterceptRuleRow extends QueryResultRow {
  id: string;
  enabled: boolean;
  action: string;
  kind: string;
  pattern: string;
  note: string;
  created_at: Date;
  updated_at: Date;
}

const TASK_INTERCEPT_RULE_COLS = `id, enabled, action, kind, pattern, note, created_at, updated_at`;

function mapTaskInterceptRule(r: TaskInterceptRuleRow): AssetInterceptRule {
  return {
    id: toNum(r.id),
    enabled: r.enabled,
    action: r.action,
    kind: r.kind,
    pattern: r.pattern,
    note: r.note,
    builtin: false,
    created_at: r.created_at,
    updated_at: r.updated_at,
  };
}

function normalizeRuleAction(action: string): string {
  return action === "allow" ? "allow" : "block";
}

/** Returns a task's rules (both block and allow), ordered by action then id. */
export async function listTaskInterceptRules(q: Queryable, taskID: number): Promise<AssetInterceptRule[]> {
  if (taskID <= 0) return [];
  const rows = await query<TaskInterceptRuleRow>(
    q,
    `SELECT ${TASK_INTERCEPT_RULE_COLS} FROM task_intercept_rules WHERE task_id=$1 ORDER BY action, id`,
    [taskID],
  );
  return rows.map(mapTaskInterceptRule);
}

/** Loads a task's rules and splits them into block and allow sets. */
export async function taskInterceptRulesSplit(q: Queryable, taskID: number): Promise<{ block: AssetInterceptRule[]; allow: AssetInterceptRule[] }> {
  const rules = await listTaskInterceptRules(q, taskID);
  const block: AssetInterceptRule[] = [];
  const allow: AssetInterceptRule[] = [];
  for (const r of rules) {
    if (r.action === "allow") allow.push(r);
    else block.push(r);
  }
  return { block, allow };
}

export async function createTaskInterceptRule(
  q: Queryable,
  taskID: number,
  action: string,
  kind: string,
  pattern: string,
  note: string,
  enabled: boolean,
): Promise<AssetInterceptRule> {
  const row = await queryOne<TaskInterceptRuleRow>(
    q,
    `INSERT INTO task_intercept_rules(task_id, enabled, action, kind, pattern, note)
     VALUES ($1,$2,$3,$4,$5,$6)
     RETURNING ${TASK_INTERCEPT_RULE_COLS}`,
    [taskID, enabled, normalizeRuleAction(action), kind, pattern, note],
  );
  return mapTaskInterceptRule(row!);
}

export async function updateTaskInterceptRule(
  q: Queryable,
  taskID: number,
  ruleID: number,
  action: string,
  kind: string,
  pattern: string,
  note: string,
  enabled: boolean,
): Promise<AssetInterceptRule> {
  const row = await queryOne<TaskInterceptRuleRow>(
    q,
    `UPDATE task_intercept_rules
        SET enabled=$3, action=$4, kind=$5, pattern=$6, note=$7
      WHERE id=$1 AND task_id=$2
      RETURNING ${TASK_INTERCEPT_RULE_COLS}`,
    [ruleID, taskID, enabled, normalizeRuleAction(action), kind, pattern, note],
  );
  return mapTaskInterceptRule(row!);
}

/** Removes a task's rule. Returns false if not found. */
export async function deleteTaskInterceptRule(q: Queryable, taskID: number, ruleID: number): Promise<boolean> {
  return (await exec(q, `DELETE FROM task_intercept_rules WHERE id=$1 AND task_id=$2`, [ruleID, taskID])) > 0;
}

export async function toggleTaskInterceptRule(q: Queryable, taskID: number, ruleID: number, enabled: boolean): Promise<void> {
  await exec(q, `UPDATE task_intercept_rules SET enabled=$3 WHERE id=$1 AND task_id=$2`, [ruleID, taskID, enabled]);
}
