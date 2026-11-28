import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import { query, queryOne } from "../db/query.js";
import { assetsByIds, type Asset } from "../db/assets.js";
import {
  distinctFindingStats,
  findingCaseEvents,
  findingCaseListContexts,
  findingCaseMembers,
  findingCaseSummary,
  findingCaseSuggestions,
  FindingCaseError,
  getFindingCase,
  listFindingCases,
  matchingFindingReportCount,
  mergeFindingCase,
  removeFindingCaseMember,
  resolveFindingCaseSuggestion,
  updateFindingCaseReport,
  type FindingCase,
} from "../db/findingCases.js";
import type { FindingFilter } from "../db/findings.js";
import { findingAssetDTOs, findingFromDB } from "../dto/finding.js";
import { queryInt, queryStr, writeErr, writeJSON } from "../http.js";
import { resolveTask } from "./resolveTask.js";

// Finding-case (漏洞组) surface: case detail + events, paged members, pending
// merge suggestions, the unified-report save (optimistic version) and member
// detach (mirrors server/finding_cases.go). Merge / suggestion-resolve / list
// land with the remaining write-side chunk.

interface FindingCaseRoutesDeps {
  pool: Db;
}

// findingPaginationParam clamps page/size (mirrors server/findings_groups.go).
function pageParam(raw: number, fallback: number, upperBound: number): number {
  let v = raw;
  if (!Number.isFinite(v) || v <= 0) v = fallback;
  if (upperBound > 0 && v > upperBound) v = upperBound;
  return v;
}

const REPORT_SECTION_ALIASES: string[][] = [
  ["概述", "overview", "summary"],
  ["影响", "impact"],
  ["前置", "prerequisite", "precondition"],
  ["复现", "reproduction", "reproduce"],
  ["证据", "evidence"],
  ["poc", "完整脚本", "验证脚本", "proof of concept"],
  ["根因", "root cause"],
  ["修复", "remediation", "recommendation", "fix"],
];
const REPORT_SECTION_NAMES = ["概述", "影响", "前置条件", "复现步骤", "证据", "PoC", "根因分析", "修复建议"];

// Requires substantive sections and balanced fenced blocks (mirrors
// validateUnifiedFindingReport). Validates completeness, not claim truth.
// Returns an error message, or null when the report is acceptable.
function validateUnifiedFindingReport(report: string): string | null {
  const found = new Array<boolean>(REPORT_SECTION_ALIASES.length).fill(false);
  let current = -1;
  let hasContent = false;
  let fence = "";
  const finish = (): void => {
    if (current >= 0 && hasContent) found[current] = true;
  };
  for (const line of report.split("\n")) {
    const t = line.trim();
    if (t.startsWith("```") || t.startsWith("~~~")) {
      const marker = t.slice(0, 3);
      if (fence === "") fence = marker;
      else if (fence === marker) fence = "";
      continue;
    }
    if (fence !== "") {
      if (t !== "") hasContent = true;
      continue;
    }
    if (t.startsWith("#")) {
      const heading = t.replace(/^#+/, "");
      if (heading.length === t.length || !heading.startsWith(" ")) continue;
      // Subheadings belong to the current section unless they start another one.
      let next = -1;
      const lower = heading.toLowerCase();
      for (let i = 0; i < REPORT_SECTION_ALIASES.length; i++) {
        const words = REPORT_SECTION_ALIASES[i] ?? [];
        for (const word of words) {
          if (lower.includes(word)) {
            next = i;
            break;
          }
        }
        if (next >= 0) break;
      }
      if (next >= 0) {
        finish();
        current = next;
        hasContent = false;
      }
      continue;
    }
    if (t !== "" && t !== "---" && t !== "***" && t !== ">") hasContent = true;
  }
  finish();
  if (fence !== "") return "统一报告代码块未闭合，可能截断；请补全后再保存";
  const missing: string[] = [];
  for (let i = 0; i < found.length; i++) if (!found[i]) missing.push(REPORT_SECTION_NAMES[i] ?? "");
  if (missing.length > 0) return `统一报告缺少有内容的章节：${missing.join("、")}；请补全后保存`;
  return null;
}

/** Parses a JSON scalar id (number or numeric string) to an int, 0 when invalid. */
function parseID(raw: unknown): number {
  if (typeof raw === "number" && Number.isFinite(raw)) return Math.trunc(raw);
  if (typeof raw === "string") {
    const n = Number.parseInt(raw.trim(), 10);
    return Number.isFinite(n) ? n : 0;
  }
  return 0;
}

/** Renders a case write error (mirrors caseHTTPError: conflict -> 409, else 400). */
function caseErr(reply: FastifyReply, err: unknown): void {
  if (err instanceof FindingCaseError) {
    writeErr(reply, err.status, err.message);
    return;
  }
  writeErr(reply, 400, err instanceof Error ? err.message : String(err));
}

async function resolveAssetMap(pool: Db, ids: number[]): Promise<Map<number, Asset>> {
  const uniq = [...new Set(ids.filter((n) => n > 0))];
  const map = new Map<number, Asset>();
  if (uniq.length === 0) return map;
  for (const a of await assetsByIds(pool, uniq)) map.set(a.id, a);
  return map;
}

/** Combined task id for `context_task` (provenance), or null when unresolvable. */
async function contextTaskId(req: FastifyRequest, pool: Db): Promise<{ id: number } | { missing: true } | null> {
  const raw = queryStr(req, "context_task").trim();
  if (raw === "") return null;
  const task = await resolveTask(pool, raw);
  return task ? { id: task.id } : { missing: true };
}

// Resolves a case for the request, honoring the optional context_task provenance
// guard. A mutation is rejected (403) when the case is inherited from a source
// task rather than owned by the context task. Returns null after writing the
// error response.
async function accessCase(
  req: FastifyRequest,
  reply: FastifyReply,
  pool: Db,
  mutation = false,
): Promise<FindingCase | null> {
  const id = Number.parseInt(String((req.params as { id?: string }).id ?? ""), 10);
  const c = Number.isFinite(id) && id > 0 ? await getFindingCase(pool, id) : null;
  if (!c) {
    writeErr(reply, 404, "漏洞组不存在");
    return null;
  }
  const ctx = await contextTaskId(req, pool);
  if (ctx && "missing" in ctx) {
    writeErr(reply, 404, "任务中没有该漏洞组");
    return null;
  }
  if (ctx && "id" in ctx) {
    const caseTask = c.task_id === null ? 0 : Number.parseInt(c.task_id, 10);
    const link = await queryOne<{ ok: boolean }>(
      pool,
      `SELECT $1::bigint=$2::bigint OR EXISTS(SELECT 1 FROM task_relations WHERE task_id=$1 AND source_task_id=$2) AS ok`,
      [ctx.id, caseTask],
    );
    if (!link?.ok) {
      writeErr(reply, 404, "任务中没有该漏洞组");
      return null;
    }
    if (mutation && caseTask !== ctx.id) {
      writeErr(reply, 403, "继承漏洞组只读");
      return null;
    }
  }
  return c;
}

function normFilter(v: string): string {
  return v === "all" ? "" : v;
}

/** Builds the richer global findings filter from query params (shared shape
 * with findings_groups.go findingFilterFromQuery; task_id kept as a string so
 * the `__unassigned__` sentinel is expressible). */
function globalFindingFilterFromQuery(req: FastifyRequest): FindingFilter {
  const f: FindingFilter = {};
  const sev = normFilter(queryStr(req, "severity"));
  if (sev) f.severity = sev;
  const status = normFilter(queryStr(req, "status"));
  if (status) f.status = status;
  const vc = normFilter(queryStr(req, "vulnclass"));
  if (vc) f.vulnclass = vc;
  const tid = normFilter(queryStr(req, "task_id"));
  if (tid) f.taskId = tid;
  const q = queryStr(req, "q");
  if (q) f.query = q;
  const sort = queryStr(req, "sort");
  if (sort) f.sort = sort;
  const td = queryStr(req, "time_direction");
  if (td) f.timeDirection = td;
  const from = queryStr(req, "from").trim();
  if (from) f.from = from;
  const to = queryStr(req, "to").trim();
  if (to) f.to = to;
  return f;
}

export function findingCaseRoutes(app: FastifyInstance, deps: FindingCaseRoutesDeps): void {
  const { pool } = deps;

  // GET /api/exploration/finding-cases?page=&limit=&<filters> →
  //   {items, total, matching_reports, page, page_size, stats}
  // The global finding-cases (漏洞组) list: case folders + ungrouped findings
  // (mirrors finding_cases.go listFindingCases). Individual rows omit report and
  // (unless original_rows=1) evidence; folder rows are compact.
  app.get("/api/exploration/finding-cases", async (req: FastifyRequest, reply: FastifyReply) => {
    const rawPage = queryInt(req, "page", 1);
    const page = rawPage <= 0 ? 1 : rawPage;
    const rawLimit = queryInt(req, "limit", 20);
    const size = rawLimit <= 0 ? 20 : Math.min(rawLimit, 100);
    const filter = globalFindingFilterFromQuery(req);
    const { rows, total } = await listFindingCases(pool, filter, page, size);
    const caseIDs: number[] = [];
    for (const r of rows) if (r.case) caseIDs.push(Number.parseInt(r.case.id, 10));
    const contexts = await findingCaseListContexts(pool, caseIDs);
    const original = queryStr(req, "original_rows") === "1";
    const summaries = new Map<number, Awaited<ReturnType<typeof findingCaseSummary>>>();
    const assetIDs: number[] = [];
    for (const c of contexts.values()) assetIDs.push(...c.asset_ids);
    for (const r of rows) {
      if (r.finding_id > 0) {
        const f = await findingCaseSummary(pool, r.finding_id, original);
        summaries.set(r.finding_id, f);
        if (f) assetIDs.push(...f.assetIds);
      }
    }
    const assetMap = await resolveAssetMap(pool, assetIDs);
    const items: Record<string, unknown>[] = [];
    for (const r of rows) {
      const v: Record<string, unknown> = { case: r.case, matched_ids: r.matched_ids };
      if (r.case) {
        const c = contexts.get(Number.parseInt(r.case.id, 10));
        if (c) {
          v.task_name = c.task_name;
          v.task_description = c.task_description;
          v.last_found_at = c.last_found_at;
          v.asset_count = c.asset_count;
          v.assets = findingAssetDTOs(c.asset_ids, assetMap);
        }
      }
      if (r.finding_id > 0) {
        const f = summaries.get(r.finding_id);
        if (!f) continue;
        f.report = "";
        v.finding = findingFromDB(f, assetMap);
      }
      items.push(v);
    }
    const [stats, matchingReports] = await Promise.all([
      distinctFindingStats(pool, queryStr(req, "task_id")),
      matchingFindingReportCount(pool, filter),
    ]);
    return writeJSON(reply, 200, { items, total, matching_reports: matchingReports, page, page_size: size, stats });
  });

  // GET /api/exploration/finding-cases/:id → {case, events}
  app.get("/api/exploration/finding-cases/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const c = await accessCase(req, reply, pool);
    if (!c) return;
    const events = await findingCaseEvents(pool, Number.parseInt(c.id, 10));
    reply.header("Cache-Control", "no-store");
    writeJSON(reply, 200, { case: c, events });
  });

  // GET /api/exploration/finding-cases/:id/members → {items, total, page, page_size}
  app.get("/api/exploration/finding-cases/:id/members", async (req: FastifyRequest, reply: FastifyReply) => {
    const c = await accessCase(req, reply, pool);
    if (!c) return;
    const page = pageParam(queryInt(req, "page", 1), 1, 0);
    const size = pageParam(queryInt(req, "limit", 20), 20, 100);
    const { items, total } = await findingCaseMembers(pool, Number.parseInt(c.id, 10), page, size);
    const assetMap = await resolveAssetMap(pool, items.flatMap((f) => f.assetIds));
    const ctx = await contextTaskId(req, pool);
    const contextId = ctx && "id" in ctx ? ctx.id : 0;
    const dtos = items.map((f) => {
      const dto = findingFromDB(f, assetMap);
      if (contextId > 0) {
        dto.source_task_id = String(f.taskId ?? 0);
        dto.inherited = (f.taskId ?? 0) !== contextId;
      }
      return dto;
    });
    reply.header("Cache-Control", "no-store");
    writeJSON(reply, 200, { items: dtos, total, page, page_size: size });
  });

  // GET /api/exploration/finding-case-suggestions?task_id= → FindingCaseSuggestion[]
  app.get("/api/exploration/finding-case-suggestions", async (req: FastifyRequest, reply: FastifyReply) => {
    const taskId = queryInt(req, "task_id", 0);
    const items = await findingCaseSuggestions(pool, taskId > 0 ? taskId : 0);
    reply.header("Cache-Control", "no-store");
    writeJSON(reply, 200, items);
  });

  // PUT /api/exploration/finding-cases/:id/report → {ok:true}
  // Saves the unified report with optimistic versioning; the version must come
  // from a fresh case read.
  app.put("/api/exploration/finding-cases/:id/report", async (req: FastifyRequest, reply: FastifyReply) => {
    const c = await accessCase(req, reply, pool, true);
    if (!c) return;
    const body = req.body;
    if (body === null || typeof body !== "object" || Array.isArray(body)) {
      writeErr(reply, 400, "无效请求正文");
      return;
    }
    const b = body as { version?: unknown; title?: unknown; report?: unknown; severity?: unknown; severity_reason?: unknown };
    const report = typeof b.report === "string" ? b.report : "";
    const verr = validateUnifiedFindingReport(report);
    if (verr !== null) {
      writeErr(reply, 400, verr);
      return;
    }
    const res = await updateFindingCaseReport(
      pool,
      Number.parseInt(c.id, 10),
      Math.trunc(Number(b.version) || 0),
      typeof b.title === "string" ? b.title : "",
      report,
      typeof b.severity === "string" ? b.severity : "",
      typeof b.severity_reason === "string" ? b.severity_reason : "",
    );
    if (res === "invalid") {
      writeErr(reply, 400, "完整报告、名称、有效等级和评级依据必填");
      return;
    }
    if (res === "conflict") {
      writeErr(reply, 409, "漏洞组已变更，请重新读取证据后再操作");
      return;
    }
    writeJSON(reply, 200, { ok: true });
  });

  // DELETE /api/exploration/finding-cases/:id/members/:fid → {ok:true}
  // Detaches one finding (records a block against the rest, re-sweeps suggestions).
  app.delete("/api/exploration/finding-cases/:id/members/:fid", async (req: FastifyRequest, reply: FastifyReply) => {
    const c = await accessCase(req, reply, pool, true);
    if (!c) return;
    const fid = Number.parseInt(String((req.params as { fid?: string }).fid ?? ""), 10);
    if (!Number.isFinite(fid) || fid <= 0) {
      writeErr(reply, 400, "无效漏洞编号");
      return;
    }
    const body = req.body;
    if (body === null || typeof body !== "object" || Array.isArray(body)) {
      writeErr(reply, 400, "无效请求正文");
      return;
    }
    const rawReason = (body as { reason?: unknown }).reason;
    const reason = typeof rawReason === "string" && rawReason.trim() !== "" ? rawReason : "人工移出归并组";
    const res = await removeFindingCaseMember(pool, Number.parseInt(c.id, 10), fid, reason);
    if (res === "notfound") {
      writeErr(reply, 400, "归并组不存在");
      return;
    }
    if (res === "conflict") {
      writeErr(reply, 409, "漏洞组已变更，请重新读取证据后再操作");
      return;
    }
    if (res === "invalid") {
      writeErr(reply, 400, "无效漏洞编号");
      return;
    }
    writeJSON(reply, 200, { ok: true });
  });

  // POST /api/exploration/finding-cases {task_id, finding_ids, title, reason} → {case_id}
  // Collapses same-task findings that describe one defect into a single case.
  app.post("/api/exploration/finding-cases", async (req: FastifyRequest, reply: FastifyReply) => {
    const body = req.body;
    if (body === null || typeof body !== "object" || Array.isArray(body)) {
      writeErr(reply, 400, "无效请求正文");
      return;
    }
    const b = body as { task_id?: unknown; finding_ids?: unknown; title?: unknown; reason?: unknown };
    const taskID = parseID(b.task_id);
    const rawIds = Array.isArray(b.finding_ids) ? b.finding_ids : [];
    const ids = rawIds.map((x) => parseID(x));
    try {
      const cid = await mergeFindingCase(
        pool,
        taskID,
        ids,
        typeof b.title === "string" ? b.title : "",
        typeof b.reason === "string" ? b.reason : "",
        "human",
      );
      writeJSON(reply, 200, { case_id: String(cid) });
    } catch (err) {
      caseErr(reply, err);
    }
  });

  // POST /api/exploration/finding-case-suggestions/:id {accept, exclude_ids} → {case_id}
  // Accept merges the kept members (marks the card accepted); reject vetoes it.
  app.post("/api/exploration/finding-case-suggestions/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = parseID((req.params as { id?: string }).id);
    const body = req.body;
    if (body === null || typeof body !== "object" || Array.isArray(body)) {
      writeErr(reply, 400, "无效请求正文");
      return;
    }
    const b = body as { accept?: unknown; exclude_ids?: unknown };
    const accept = b.accept === true;
    const rawEx = Array.isArray(b.exclude_ids) ? b.exclude_ids : [];
    const exclude: number[] = [];
    for (const x of rawEx) {
      const n = parseID(x);
      if (!Number.isFinite(n) || n <= 0) {
        writeErr(reply, 400, "无效的排除记录编号");
        return;
      }
      exclude.push(n);
    }
    try {
      const cid = await resolveFindingCaseSuggestion(pool, id, accept, exclude);
      writeJSON(reply, 200, { case_id: String(cid) });
    } catch (err) {
      caseErr(reply, err);
    }
  });

  // GET /api/exploration/finding-case-review → recent review runs
  // (mirrors server/finding_cases.go caseReviewRuns). Reads the persisted run
  // table so the findings page can show queued/running "Reporter" jobs.
  app.get("/api/exploration/finding-case-review", async (_req: FastifyRequest, reply: FastifyReply) => {
    try {
      const rows = await query<{ conversation_id: string; task_id: string | null; state: string; error: string }>(
        pool,
        `SELECT conversation_id, task_id, state, error FROM finding_case_review_runs
         ORDER BY conversation_id DESC LIMIT 50`,
      );
      const items = rows.map((r) => ({
        conversation_id: Number(r.conversation_id),
        task_id: r.task_id === null ? "" : String(r.task_id),
        state: r.state,
        error: r.error,
      }));
      writeJSON(reply, 200, items);
    } catch (err) {
      caseErr(reply, err);
    }
  });

  // POST /api/exploration/finding-case-review → enqueue case-review runs.
  // The Reporter agent + trigger queue are not wired in this build, so we
  // accept the request and report no runs rather than 404. The findings page
  // treats an empty run list as "nothing queued" and renders normally.
  app.post("/api/exploration/finding-case-review", async (_req: FastifyRequest, reply: FastifyReply) => {
    writeJSON(reply, 202, { runs: [] });
  });
}
