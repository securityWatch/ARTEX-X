import type { Pool } from "pg";
import type { CoreTool, ToolContext, ToolResult } from "@artex-x/norma";
import type { Traffic } from "../subsystems/traffic/store.js";
import { builtinTools } from "@artex-x/norma";
import type { ExplorationStore, Node } from "../db/exploration.js";
import { countAssets, insertAssets, listAssets, type AssetInput, type AssetType } from "../db/assets.js";
import { insertFinding, listFindings } from "../db/findings.js";
import { addTaskScope, listTaskScope, type ScopeKind } from "../db/scope.js";
import { addConstraint, type ConstraintKind } from "../db/constraints.js";
import { checkDiscoveryScope, reportAssetDiscoveries } from "../db/discovery.js";
import { reportDiscovery } from "../db/discovery.js";
import { listBlackboard, writeBlackboard } from "../db/blackboard.js";
import { createTaskWithExploration, getTask, inheritTaskContext } from "../db/tasks.js";
import { findPlaybook, renderAllPlaybooks, renderPlaybook, renderPlaybookIndex } from "./playbooks.js";
import { computeCoverage } from "./coverage.js";
import { nucleiScan } from "./checks/nuclei.js";
import { iisPathEquivDisclose } from "./checks/iisDisclose.js";
import { iis2bleedProbe } from "./checks/iis2bleed.js";
import {
  buildRequestPolicy,
  checkBashRequest,
  extractHiddenDecoyPaths,
  extractHttpUrls,
  extendPolicyWithEgress,
  looksLikeDecoyFinding,
  looksLikeHoneypotShellEvidence,
  matchDecoyPathInEvidence,
  urlAllowed,
  type RequestPolicy,
} from "./request-policy.js";
import { tarpitDetector } from "./tarpit.js";
import { verifyFindingEvidence } from "./finding-verification.js";
import { getOastService } from "../subsystems/oast/service.js";
import { compareIdentityExchanges } from "./diff-identity.js";
import { recallMemories, saveMemory } from "../db/memory.js";
import { searchVulnIntel, VULN_CATALOG_VERSION } from "./vuln-lookup.js";
import { noiseGovernor } from "./noise.js";
import { resolveEgressApproval } from "../db/egressApprovals.js";
import { flagHoneypotRoot, getHoneypotFlag } from "../db/honeypotFlags.js";
import { analyzeDeception, matchQuarantinedRouteInText } from "./deception.js";
import { listDeceptionRoutes, upsertDeceptionRoutes } from "../db/deceptionRoutes.js";
import type { EvidenceStore } from "../subsystems/evidence/store.js";
import { decodeHttpBody, proofTextsFromExchanges } from "./traffic-proof.js";
import {
  normalizeFactOutcome,
  normalizeFactScope,
  scopeObservation,
  verifiedScopeFor,
} from "./fact-scope.js";
import { buildEndpointStateDigests } from "./state-digest.js";

// Dual-graph write-back tools (ported from agent/toolset + tools.go/tools_insert.go).
// A ToolSet is bound to one task's exploration store; every tool call writes to the
// reasoning graph (exploration_nodes/edges/anchors) and/or the global asset graph,
// and records counters so the engine can tell "explored but wrote nothing" apart
// from "done". Roles (planner/worker/goals) select disjoint tool subsets.

export interface WriteCounts {
  intents: number;
  facts: number;
  findings: number;
  assets: number;
  goals: number;
}

export interface ToolSetDeps {
  pool: Pool;
  store: ExplorationStore;
  taskId: number;
  worker: string; // role/origin tag: "planner" | "goals" | worker session id
  ownerNode: number; // default anchor target (task root / intent id)
  /** Optional seed origin (e.g. the task target URL) used to resolve relative
   *  route paths discovered in tool output into absolute endpoints. */
  targetUrl?: string;
  coverageEnabled?: boolean;
  notify?: () => void;
  notifyFinding?: (intentId: number, summary: string) => void;
  notifyGoal?: (texts: string[]) => void;
  notifyHint?: (texts: string[]) => void;
  resumeTask?: () => void;
  /** Recorded-traffic store for diff_identity. */
  traffic?: Traffic | null;
  /** Copies matched traffic into immutable finding evidence snapshots. */
  evidence?: EvidenceStore | null;
  /** Starts a delegated child task (Engine passes Manager.start). */
  startTask?: (id: number) => Promise<boolean>;
}

function text(content: string): ToolResult {
  return { content };
}
function errText(content: string): ToolResult {
  return { content, isError: true, platform: true };
}
function jsonResult(v: unknown): ToolResult {
  return { content: JSON.stringify(v) };
}

const str = (description: string): Record<string, unknown> => ({ type: "string", description });
const intp = (description: string): Record<string, unknown> => ({ type: "integer", description });
const arrOfInt = (description: string): Record<string, unknown> => ({ type: "array", items: { type: "integer" }, description });
function objectSchema(props: Record<string, unknown>, required: string[] = []): Record<string, unknown> {
  return { type: "object", properties: props, required };
}

function asRecord(input: unknown): Record<string, unknown> {
  return input && typeof input === "object" ? (input as Record<string, unknown>) : {};
}
function strField(o: Record<string, unknown>, k: string): string {
  const v = o[k];
  return typeof v === "string" ? v.trim() : "";
}
function numArray(o: Record<string, unknown>, k: string): number[] {
  const v = o[k];
  if (!Array.isArray(v)) return [];
  return v.map((x) => (typeof x === "number" ? x : Number(x))).filter((n) => Number.isFinite(n) && n > 0);
}

function stringArray(o: Record<string, unknown>, k: string): string[] {
  const v = o[k];
  if (!Array.isArray(v)) return [];
  return [...new Set(v.filter((x): x is string => typeof x === "string").map((x) => x.trim()).filter(Boolean))];
}

// Deterministic IPv4 asset capture. The reference run consistently records ~19 ip
// assets; ours varied wildly (2~15) because it relied entirely on the model choosing
// to call insert_assets for IPs it stumbled on. To close that breadth gap we scan
// every worker observation (Bash/Read/Grep/LS output) for IPv4 literals and upsert
// the plausible ones as `type:"ip"` assets — independent of model behaviour. This
// is additive + best-effort: it never alters the tool result or blocks the agent.
const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
export function isPlausibleAssetIp(ip: string): boolean {
  const parts = ip.split(".").map((x) => Number(x));
  if (parts.length !== 4) return false;
  if (parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
  const a = parts[0] ?? -1;
  const b = parts[1] ?? -1;
  if (a === 0 || a === 127) return false; // this-network / loopback
  if (a === 169 && b === 254) return false; // link-local
  if (a >= 224) return false; // multicast / reserved / broadcast
  return true;
}
export function extractIpv4(s: string): string[] {
  if (!s) return [];
  const out = new Set<string>();
  let m: RegExpExecArray | null;
  IPV4_RE.lastIndex = 0;
  while ((m = IPV4_RE.exec(s)) !== null) {
    if (isPlausibleAssetIp(m[0])) out.add(m[0]);
  }
  return Array.from(out);
}

export class ToolSet {
  readonly writes: WriteCounts = { intents: 0, facts: 0, findings: 0, assets: 0, goals: 0 };
  goalMet = false;
  reason = "";
  /** IPs already auto-captured by this ToolSet instance (dedupes within one worker). */
  private capturedIps = new Set<string>();
  /** Endpoints already auto-captured (dedupes across tool calls within this ToolSet). */
  private capturedEndpoints = new Set<string>();
  /** Base origin for resolving relative route tokens (memoized; "" = unresolved). */
  private endpointBase: string | null | undefined = undefined;
  /** Root task id / per-host scope verdict cache for capture filtering. */
  private rootTaskIdCache: number | null = null;
  /** Hard egress/write policy, derived once from user-authored task text + scope. */
  private requestPolicyCache: Promise<RequestPolicy> | null = null;
  private readonly hostScopeCache = new Map<string, boolean>();

  constructor(private readonly d: ToolSetDeps) {
    if (d.targetUrl) {
      try {
        this.endpointBase = new URL(d.targetUrl).origin;
      } catch {
        /* leave unresolved; derived later from assets / observed URLs */
      }
    }
  }

  get store(): ExplorationStore {
    return this.d.store;
  }

  /** Returns true when `host` is inside the root task's authorized scope. */
  private async hostInScope(host: string): Promise<boolean> {
    const h = host.trim().toLowerCase().replace(/^\[|\]$/g, "");
    if (h === "") return false;
    const cached = this.hostScopeCache.get(h);
    if (cached !== undefined) return cached;
    let allowed = true;
    try {
      if (this.rootTaskIdCache === null) {
        const task = await getTask(this.d.pool, this.d.taskId);
        this.rootTaskIdCache = task ? (task.rootTaskId ?? task.id) : this.d.taskId;
      }
      const verdict = await checkDiscoveryScope(
        this.d.pool,
        this.rootTaskIdCache,
        h,
        /^\d{1,3}(?:\.\d{1,3}){3}$/.test(h) ? "ip" : "subdomain",
      );
      allowed = verdict !== "out_of_scope";
    } catch {
      allowed = true; // scope lookup failure must not stop legitimate work
    }
    this.hostScopeCache.set(h, allowed);
    return allowed;
  }

  private hostOfAsset(a: AssetInput): string {
    if (a.type === "endpoint" && a.url) {
      try {
        return new URL(a.url).hostname;
      } catch {
        return "";
      }
    }
    if (a.type === "service" && a.url) {
      try {
        return new URL(a.url).hostname;
      } catch {
        /* fall through */
      }
    }
    return (a.ip || a.domain || "").trim();
  }

  /** Drops assets whose host is outside the root task's authorized scope. */
  private async filterInScopeAssets(inputs: AssetInput[]): Promise<{ kept: AssetInput[]; skipped: number }> {
    const kept: AssetInput[] = [];
    let skipped = 0;
    for (const a of inputs) {
      const host = this.hostOfAsset(a);
      if (host !== "" && !(await this.hostInScope(host))) {
        skipped += 1;
        continue;
      }
      kept.push(a);
    }
    return { kept, skipped };
  }

  // --- graph overview -------------------------------------------------------

  async graphOverviewData(): Promise<Record<string, unknown>> {
    const s = this.d.store;
    const [root, goals, frontier, running, done, facts, findings] = await Promise.all([
      s.root(),
      s.listByKind("goal", 200),
      s.frontier(50),
      s.listByKind("intent", 500).then((ns) => ns.filter((n) => n.state === "running")),
      s
        .listByKind("intent", 500)
        .then((ns) => ns.filter((n) => ["done", "blocked", "exhausted", "stopped"].includes(n.state)).slice(-15)),
      s.listByKind("fact", 500),
      listFindings(this.d.pool, { taskId: this.d.taskId, limit: 500 }).catch(() => []),
    ]);
    const totalAssets = await countAssets(this.d.pool, { taskId: this.d.taskId }).catch(() => 0);
    const byType: Record<string, number> = {};
    for (const t of ["root_domain", "subdomain", "ip", "app", "service", "endpoint"] as AssetType[]) {
      byType[t] = await countAssets(this.d.pool, { taskId: this.d.taskId, type: t }).catch(() => 0);
    }
    const digestNodes = await s.listByKind("digest", 50).catch(() => []);
    // Coverage accounting: the distinct vuln classes already confirmed on this task
    // (so the planner can compare against the vuln-class matrix and fill gaps) plus
    // a severity tally. Without this the planner re-plans blind to what categories
    // it has already hit and converges early.
    const covered = Array.from(
      new Set(findings.map((f) => String(f.vulnclass ?? "").trim()).filter((v) => v !== "")),
    );
    const severity = { critical: 0, high: 0, medium: 0, low: 0 } as Record<string, number>;
    for (const f of findings) {
      const k = String(f.severity ?? "").toLowerCase();
      if (k in severity) severity[k] = (severity[k] ?? 0) + 1;
    }
    // Discovery coverage: how many discovered endpoints have actually been driven,
    // which remain untested, and which vuln classes are still uncovered. The planner
    // uses this to steer breadth; the engine uses it as a termination gate.
    let coverage: Record<string, unknown> | undefined;
    try {
      const cov = await computeCoverage(this.d.pool, this.d.store, this.d.taskId);
      coverage = {
        endpoints_total: cov.endpoints_total,
        endpoints_covered: cov.endpoints_covered,
        coverage_pct: cov.coverage_pct,
        untested_endpoints: cov.untested.slice(0, 60),
        missing_vulnclasses: cov.missing_vulnclasses,
      };
    } catch {
      coverage = undefined;
    }
    const intentLite = (n: Node): Record<string, unknown> => ({ id: n.id, summary: n.payload.summary ?? "", state: n.state });
    const recentFacts = facts.slice(-15);
    const olderFactDigests = buildEndpointStateDigests(
      facts.slice(0, Math.max(0, facts.length - 15)).map((n) => ({ id: n.id, payload: n.payload })),
    );
    return {
      task: { goal: root.goal, description: root.description },
      assets: { total: totalAssets, by_type: byType },
      goals: goals.map((n) => ({ id: n.id, text: n.payload.text ?? "", vulnclass: n.payload.vulnclass ?? "", state: n.state })),
      frontier_open: frontier.map(intentLite),
      running_intents: running.map(intentLite),
      recent_done: done.map(intentLite),
      facts: facts.length,
      recent_facts: recentFacts.map((n) => ({
        id: n.id,
        summary: n.payload.summary ?? "",
        confidence: n.payload.confidence ?? "",
        outcome: n.payload.outcome ?? "observed",
        observation_scope: n.payload.observation_scope ?? undefined,
        verified_scope: n.payload.verified_scope ?? undefined,
      })),
      older_fact_digests: olderFactDigests,
      findings_total: findings.length,
      findings_by_severity: severity,
      covered_vulnclasses: covered,
      digests: digestNodes.filter((n) => n.state === "active").slice(-5).map((n) => ({
        id: n.id,
        summary: n.payload.summary ?? "",
        classes: n.payload.classes ?? [],
      })),
      coverage,
    };
  }

  private async allGoalsMet(): Promise<boolean> {
    const open = await this.d.store.listByKind("goal", 500).then((ns) => ns.filter((n) => n.state === "open"));
    const met = await this.d.store.listByKind("goal", 500).then((ns) => ns.filter((n) => n.state === "met"));
    return open.length === 0 && met.length > 0;
  }

  // --- read tools -----------------------------------------------------------

  private graphOverview(): CoreTool {
    return {
      name: "graph_overview",
      description: "返回本任务当前的完整探索态势快照（goals/意图/事实/发现/资产计数），一次看清全局。",
      inputSchema: objectSchema({}),
      isReadOnly: true,
      call: async (): Promise<ToolResult> => {
        return jsonResult(await this.graphOverviewData());
      },
    };
  }

  private listFindingsTool(): CoreTool {
    return {
      name: "list_findings",
      description: "列出本任务已确认的全部漏洞发现（id/名称/漏洞类/严重度/摘要）。",
      inputSchema: objectSchema({}),
      isReadOnly: true,
      call: async (): Promise<ToolResult> => {
        const found = await listFindings(this.d.pool, { taskId: this.d.taskId, limit: 500 });
        return jsonResult(
          found.map((f) => ({ id: f.id, name: f.name, vulnclass: f.vulnclass, severity: f.severity, summary: f.summary, state: "confirmed" })),
        );
      },
    };
  }

  private listFactsTool(): CoreTool {
    return {
      name: "list_facts",
      description: "列出本任务探索事实（分页，最新在前）。可用 q 过滤。",
      inputSchema: objectSchema({ q: str("可选，按摘要子串过滤"), limit: intp("返回条数，默认 20") }),
      isReadOnly: true,
      call: async (input: unknown): Promise<ToolResult> => {
        const o = asRecord(input);
        const q = strField(o, "q").toLowerCase();
        const limit = typeof o.limit === "number" && o.limit > 0 ? o.limit : 20;
        let facts = await this.d.store.listByKind("fact", 500);
        if (q) facts = facts.filter((n) => String(n.payload.summary ?? "").toLowerCase().includes(q));
        const latest = facts.slice(-limit).reverse();
        return jsonResult({ total: facts.length, has_more: facts.length > limit, facts: latest.map((n) => ({ id: n.id, ...n.payload })) });
      },
    };
  }

  private nodeDetail(): CoreTool {
    return {
      name: "node_detail",
      description: "按 id 取某个探索节点的完整载荷/状态/来源。",
      inputSchema: objectSchema({ id: intp("节点 id") }, ["id"]),
      isReadOnly: true,
      call: async (input: unknown): Promise<ToolResult> => {
        const id = Number(asRecord(input).id);
        if (!Number.isFinite(id)) return errText("id 必填");
        const n = await this.d.store.getNode(id);
        if (!n) return errText("节点不存在");
        return jsonResult({ id: n.id, kind: n.kind, state: n.state, origin: n.origin, payload: n.payload });
      },
    };
  }

  private listGoalsTool(): CoreTool {
    return {
      name: "list_goals",
      description: "列出本任务的探索目标及状态（open/met/abandoned）。",
      inputSchema: objectSchema({}),
      isReadOnly: true,
      call: async (): Promise<ToolResult> => {
        const goals = await this.d.store.listByKind("goal", 200);
        return jsonResult(goals.map((n) => ({ id: n.id, text: n.payload.text ?? "", vulnclass: n.payload.vulnclass ?? "", state: n.state })));
      },
    };
  }

  private listAssetsTool(): CoreTool {
    return {
      name: "list_assets",
      description: "列出本任务关联的资产（可按 type 过滤）。",
      inputSchema: objectSchema({ type: str("可选：root_domain/subdomain/ip/app/service/endpoint"), limit: intp("条数，默认 200") }),
      isReadOnly: true,
      call: async (input: unknown): Promise<ToolResult> => {
        const o = asRecord(input);
        const type = strField(o, "type") as AssetType;
        const limit = typeof o.limit === "number" && o.limit > 0 ? o.limit : 200;
        const list = await listAssets(this.d.pool, { taskId: this.d.taskId, type: limit > 0 ? (type || undefined) : undefined, limit });
        return jsonResult(
          list.map((a) => ({
            id: a.id,
            type: a.type,
            domain: a.domain,
            ip: a.ip,
            url: a.url,
            service_name: a.serviceName,
            app_name: a.appName,
            status_code: a.statusCode,
            technologies: a.technologies,
          })),
        );
      },
    };
  }

  // --- planner write tools --------------------------------------------------

  private addIntent(): CoreTool {
    return {
      name: "add_intent",
      description:
        "批量提交新的探索意图（一句话探索方向）。优先用 intents 数组一次提交多个；单条则省略 intents 直接给顶层 summary/asset_ids/parent_ids。返回 ids 与之等长同序。",
      inputSchema: objectSchema({
        intents: {
          type: "array",
          description: "要新增的意图数组，每项含 summary(必填)/asset_ids/parent_ids",
          items: objectSchema({
            summary: str("一句话自然语言描述该方向（测试目标完整地址 + 做什么 + 为什么）"),
            asset_ids: arrOfInt("本方向围绕的目标资产 id（尽量传）"),
            parent_ids: arrOfInt("上游锚点（可选）：只能填已存在的【事实(fact)/发现(finding)】节点 id，用来说明本方向由哪些已确认知识综合得出；不能填意图/目标/提示。顶层全新方向留空，会自动挂到任务起点 origin。"),
          }, ["summary"]),
        },
        summary: str("[单条] 一句话探索方向"),
        asset_ids: arrOfInt("[单条] 目标资产 id"),
        parent_ids: arrOfInt("[单条] 上游锚点：只能填 fact/finding 节点 id；顶层留空自动挂起点"),
      }),
      call: async (input: unknown): Promise<ToolResult> => {
        const o = asRecord(input);
        const batch = Array.isArray(o.intents) && o.intents.length > 0;
        const items = batch ? (o.intents as Record<string, unknown>[]) : [o];
        const ids: number[] = [];
        const errors: Record<string, string> = {};
        for (let i = 0; i < items.length; i += 1) {
          const it = items[i] ?? {};
          const summary = strField(it, "summary").trim();
          if (!summary) {
            ids.push(0);
            errors[String(i)] = "summary 不能为空";
            continue;
          }
          const assetIds = numArray(it, "asset_ids");
          const parentIds = numArray(it, "parent_ids");
          // 意图只能锚在已确认的【事实(fact)/发现(finding)】上：先校验锚点，
          // 避免坏锚点留下孤儿意图（对齐参考 addOneIntent）。
          let badParent = "";
          for (const p of parentIds) {
            const n = await this.d.store.getNode(p);
            if (!n) {
              badParent = `parent_id ${p} 不存在于本任务：parent_ids 必须是已存在的事实(fact)/发现(finding)节点 id；顶层全新方向请留空 parent_ids`;
              break;
            }
            if (n.kind !== "fact" && n.kind !== "finding") {
              badParent = `parent_id ${p} 是 ${n.kind} 节点，不能作为意图锚点：意图只能锚在事实(fact)/发现(finding)上，不能挂意图/目标/提示；顶层全新方向请留空 parent_ids`;
              break;
            }
          }
          if (badParent) {
            ids.push(0);
            errors[String(i)] = badParent;
            continue;
          }
          const payload: Record<string, unknown> = { summary };
          if (assetIds.length) payload.asset_ids = assetIds;
          if (parentIds.length) payload.parent_ids = parentIds;
          const id = await this.d.store.addIntent(payload, assetIds.length ? 5 : 3, assetIds, "planner");
          // 上游血缘：每个（已校验的）fact/finding 父节点 → 本意图，rel=derived_from。
          for (const p of parentIds) await this.d.store.link(p, "derived_from", id);
          // 顶层意图（无显式父节点）挂到 origin fact，使每条意图都能回溯到事实节点、
          // 且整张图只有一个干净起点（对齐参考）。
          if (parentIds.length === 0) {
            const origin = await this.d.store.originFactId();
            if (origin > 0) await this.d.store.link(origin, "derived_from", id);
          }
          ids.push(id);
          this.writes.intents += 1;
        }
        if (this.writes.intents > 0) {
          this.d.notify?.();
          this.d.resumeTask?.();
        }
        if (!batch) {
          const e = errors["0"];
          if (e) return errText(e);
          return text(`intent added: ${ids[0] ?? 0}`);
        }
        const out: Record<string, unknown> = { ids };
        if (Object.keys(errors).length) out.errors = errors;
        return jsonResult(out);
      },
    };
  }

  private proveGoal(): CoreTool {
    return {
      name: "prove_goal",
      description:
        "把某个未达成的目标标记为 met（需给出证据节点）。当你标记的恰是最后一个未完成目标时，系统自动判定整个任务完成。",
      inputSchema: objectSchema(
        {
          goal_id: intp("目标节点 id"),
          evidence_id: intp("证明该目标已达成的事实/发现节点 id"),
          reason: str("一句话说明证据如何证明目标达成"),
        },
        ["goal_id", "evidence_id"],
      ),
      call: async (input: unknown): Promise<ToolResult> => {
        const o = asRecord(input);
        const goalId = Number(o.goal_id);
        const evidenceId = Number(o.evidence_id);
        const reason = strField(o, "reason");
        if (!Number.isFinite(goalId)) return errText("goal_id 必填");
        const goal = await this.d.store.getNode(goalId);
        if (!goal || goal.kind !== "goal") return errText("目标不存在");
        if (goal.state === "met") return text("目标已是 met");
        await this.d.store.setNodeState(goalId, "met");
        if (Number.isFinite(evidenceId) && evidenceId > 0) await this.d.store.link(evidenceId, "proves", goalId);
        if (reason) await this.d.store.appendActivity({ nodeId: goalId, worker: this.d.worker, kind: "text", summary: "goal met: " + reason });
        if (await this.allGoalsMet()) {
          this.goalMet = true;
          this.reason = "全部目标达成";
          this.d.notify?.();
        }
        return text(`goal ${goalId} marked met`);
      },
    };
  }

  private setGoals(): CoreTool {
    return {
      name: "set_goals",
      description:
        "给本任务新增探索目标(goal)。目标=最终可交付/可核验的结果，不是攻击步骤。优先批量：goals 数组一次提交；单条则给顶层 text/vulnclass。",
      inputSchema: objectSchema({
        goals: { type: "array", description: "要新增的目标数组，每项 text(必填)+vulnclass(可选)", items: objectSchema({ text: str("最终目标"), vulnclass: str("漏洞类，可空") }, ["text"]) },
        text: str("[单条] 一个独立可验证的最终目标"),
        vulnclass: str("[单条] 漏洞类，可空"),
      }),
      call: async (input: unknown): Promise<ToolResult> => {
        const o = asRecord(input);
        const batch = Array.isArray(o.goals) && o.goals.length > 0;
        const items = batch ? (o.goals as Record<string, unknown>[]) : [o];
        const ids: number[] = [];
        const texts: string[] = [];
        const origin = this.d.worker || "system";
        const root = await this.d.store.originFactId();
        for (const it of items) {
          const t = strField(it, "text");
          if (!t) {
            ids.push(0);
            continue;
          }
          const vc = strField(it, "vulnclass");
          const payload: Record<string, unknown> = { text: t };
          if (vc) payload.vulnclass = vc;
          const id = await this.d.store.addGoal(payload, origin);
          if (root > 0 && id > 0) await this.d.store.link(root, "spawns", id);
          ids.push(id);
          texts.push(t);
          this.writes.goals += 1;
        }
        if (texts.length) {
          if (this.d.notifyGoal) this.d.notifyGoal(texts);
          else this.d.notify?.();
          this.d.resumeTask?.();
        }
        if (!batch) return text(`goal added: ${ids[0] ?? 0}`);
        return jsonResult({ ids });
      },
    };
  }

  private setConstraints(): CoreTool {
    return {
      name: "set_constraints",
      description:
        "给本任务新增操作约束，框定探索边界：type=allow(允许) 或 deny(禁止)。优先批量：constraints 数组一次提交；单条给顶层 text/type。",
      inputSchema: objectSchema({
        constraints: { type: "array", description: "约束数组，每项 text(必填)+type(allow|deny)", items: objectSchema({ text: str("约束内容"), type: str("allow 或 deny") }, ["text"]) },
        text: str("[单条] 一条操作约束"),
        type: str("[单条] allow 或 deny；缺省按 deny"),
      }),
      call: async (input: unknown): Promise<ToolResult> => {
        const o = asRecord(input);
        const batch = Array.isArray(o.constraints) && o.constraints.length > 0;
        const items = batch ? (o.constraints as Record<string, unknown>[]) : [o];
        const ids: number[] = [];
        const origin = this.d.worker || "system";
        for (const it of items) {
          const t = strField(it, "text");
          if (!t) {
            ids.push(0);
            continue;
          }
          let kind = strField(it, "type").toLowerCase();
          if (kind !== "allow" && kind !== "deny") kind = "deny";
          const id = await addConstraint(this.d.pool, this.d.store.id, kind as ConstraintKind, t, origin);
          ids.push(id);
        }
        if (!batch) return text(`constraint added: ${ids[0] ?? 0}`);
        return jsonResult({ ids });
      },
    };
  }

  private addHint(): CoreTool {
    return {
      name: "add_hint",
      description: "把人类/主 agent 的战略提示挂到探索图，规划者下次会读到。优先批量：hints 数组。",
      inputSchema: objectSchema({
        hints: { type: "array", description: "提示数组，每项 text+asset_ids", items: objectSchema({ text: str("提示内容"), asset_ids: arrOfInt("锚定资产 id") }, ["text"]) },
        text: str("[单条] 提示内容"),
        asset_ids: arrOfInt("锚定资产 id"),
      }),
      call: async (input: unknown): Promise<ToolResult> => {
        const o = asRecord(input);
        const batch = Array.isArray(o.hints) && o.hints.length > 0;
        const items = batch ? (o.hints as Record<string, unknown>[]) : [o];
        const ids: number[] = [];
        const texts: string[] = [];
        for (const it of items) {
          const t = strField(it, "text");
          if (!t) {
            ids.push(0);
            continue;
          }
          const assetIds = numArray(it, "asset_ids");
          const id = await this.d.store.addNode("hint", { text: t }, assetIds.length ? 6 : 4, "active", this.d.worker || "human", assetIds);
          ids.push(id);
          texts.push(t);
        }
        if (texts.length) {
          if (this.d.notifyHint) this.d.notifyHint(texts);
          else this.d.notify?.();
        }
        if (!batch) return text(`hint added: ${ids[0] ?? 0}`);
        return jsonResult({ ids });
      },
    };
  }

  // --- worker write tools ---------------------------------------------------

  private recordFact(): CoreTool {
    return {
      name: "record_fact",
      description:
        "把探索结论/事实写回探索图（传 intent_id）。默认写【一条】汇总事实（summary 一句总结 + detail 展开），只记本次新得到的、真实看到的：给 evidence、标 confidence(observed/inferred)。否定结论必须传 outcome=negative 和 scope{host,route,method,principal,mode}；无 scope 的否定结论会被降级为 inconclusive，防止把一次未命中泛化成全站不存在。预算收尾时可用 outcome=incomplete + checkpoint 记录未完成工作。",
      inputSchema: objectSchema({
        facts: { type: "array", description: "事实数组（极少数彼此独立时才分条），每项 summary/detail/evidence/confidence/outcome/scope/checkpoint/asset_ids", items: objectSchema({ summary: str("一句总结"), detail: str("对总结的拓展"), evidence: str("命令+关键输出"), confidence: str("observed 或 inferred"), outcome: str("observed / negative / inconclusive / incomplete"), scope: { type: "object", description: "已验证此结论的实际观测条件", properties: { host: str("host"), route: str("route/path"), method: str("HTTP method"), status: intp("HTTP status"), principal: str("anonymous / authenticated / 具体身份"), mode: str("sequential / race / raw_desync") } }, checkpoint: str("incomplete 时的检查点：已完成、文件、运行中命令、下一步"), asset_ids: arrOfInt("关联资产 id") }, ["summary"]) },
        summary: str("[单条] 一句总结"),
        detail: str("[单条] 展开"),
        evidence: str("[单条] 证据"),
        confidence: str("[单条] observed 或 inferred"),
        outcome: str("[单条] observed / negative / inconclusive / incomplete"),
        scope: { type: "object", description: "[单条] 已验证此结论的实际观测条件", properties: { host: str("host"), route: str("route/path"), method: str("HTTP method"), status: intp("HTTP status"), principal: str("anonymous / authenticated / 具体身份"), mode: str("sequential / race / raw_desync") } },
        checkpoint: str("[单条] incomplete 时的检查点"),
        asset_ids: arrOfInt("[单条] 关联资产 id"),
        intent_id: intp("产生该事实的意图 id（worker 必传）"),
      }),
      call: async (input: unknown): Promise<ToolResult> => {
        const o = asRecord(input);
        const intentId = Number(o.intent_id) > 0 ? Number(o.intent_id) : this.d.ownerNode;
        const batch = Array.isArray(o.facts) && o.facts.length > 0;
        const items = batch ? (o.facts as Record<string, unknown>[]) : [o];
        const ids: number[] = [];
        for (const it of items) {
          const summary = strField(it, "summary");
          if (!summary) {
            ids.push(0);
            continue;
          }
          const assetIds = numArray(it, "asset_ids");
          const payload: Record<string, unknown> = { summary };
          const detail = strField(it, "detail");
          const evidence = strField(it, "evidence");
          const confidence = strField(it, "confidence") || "observed";
          if (detail) payload.detail = detail;
          if (evidence) payload.evidence = evidence;
          payload.confidence = confidence;
          const requested = normalizeFactOutcome(it.outcome, summary);
          const scope = normalizeFactScope(it.scope ?? it.observation_scope);
          const observed = scopeObservation(requested, scope);
          payload.outcome = observed.outcome;
          if (observed.scope) payload.observation_scope = observed.scope;
          if (observed.warning) payload.scope_warning = observed.warning;
          if (observed.outcome === "negative" && observed.scope) {
            const vs = verifiedScopeFor(observed.scope);
            if (vs) payload.verified_scope = vs;
          }
          const checkpoint = strField(it, "checkpoint");
          if (checkpoint) payload.checkpoint = checkpoint;
          const id = await this.d.store.addNode("fact", payload, 3, "confirmed", this.d.worker || "worker", assetIds);
          if (intentId > 0) await this.d.store.link(intentId, "yields", id);
          ids.push(id);
          this.writes.facts += 1;
        }
        if (ids.some((i) => i > 0)) this.d.notify?.();
        if (!batch) return text(`fact recorded: ${ids[0] ?? 0}`);
        return jsonResult({ ids });
      },
    };
  }

  private reportFinding(): CoreTool {
    return {
      name: "report_finding",
      description:
        "报告一个已确认漏洞（含可复现 PoC，传 intent_id）。只有本次真实触发过、拿到可复现证据才用；隐患用 record_fact。提供 traffic_ids 且 proof_quote 能在已录制响应中逐字匹配（服务端会先解 gzip/deflate/br）时才标记 verified（poe_level 3）；只给 evidence 最多是 quote_matched。**同一漏洞类别在不同目标实例/端口/接口(URL)/参数/模块/关卡上命中的，各算一条单独提交**（name 精确到「路径/参数/模块/实例」），不要把多个点合并进一条。",
      inputSchema: objectSchema(
        {
          name: str("漏洞简短名称"),
          vulnclass: str("漏洞类别，如 SQLi/IDOR/RCE"),
          severity: str("critical/high/medium/low"),
          summary: str("一句话摘要"),
          evidence: str("可复现证据：请求/响应或命令输出"),
          proof_quote: str("可选：从 evidence 或已录制响应中逐字摘录的片段。仅匹配 evidence 时是 quote_matched；配合 traffic_ids 且命中已录制响应才是 verified"),
          traffic_ids: {
            type: "array",
            items: { type: "string" },
            description: "可选：已核实、支持当前漏洞的录制流量 ID 列表；提供后 proof_quote 会与实际录制的响应体比对，匹配才标记 verified 并自动绑定证据。",
          },
          verification_note: str("可选：验证说明"),
          intent_id: intp("产生该发现的意图 id"),
          asset_ids: arrOfInt("受影响的资产 id"),
        },
        ["name", "summary"],
      ),
      call: async (input: unknown): Promise<ToolResult> => {
        const o = asRecord(input);
        const name = strField(o, "name");
        const summary = strField(o, "summary");
        if (!name || !summary) return errText("name 与 summary 必填");
        const vulnclass = strField(o, "vulnclass");
        const severity = strField(o, "severity") || "medium";
        const evidence = strField(o, "evidence");
        const proofQuote = strField(o, "proof_quote");
        const trafficIds = stringArray(o, "traffic_ids");
        if (Array.isArray(o.traffic_refs)) {
          for (const ref of o.traffic_refs as Record<string, unknown>[]) {
            if (ref && typeof ref === "object" && typeof ref.traffic_id === "string" && ref.traffic_id.trim()) {
              trafficIds.push(ref.traffic_id.trim());
            }
          }
        }
        const uniqueTrafficIds = [...new Set(trafficIds)];
        let recordedTexts: ReturnType<typeof proofTextsFromExchanges> | undefined;
        if (uniqueTrafficIds.length > 0) {
          if (!this.d.traffic) return errText("traffic store 不可用，无法做 traffic-bound proof");
          try {
            const exchanges = this.d.traffic.readEvidence(uniqueTrafficIds);
            for (const e of exchanges) {
              let host = "";
              try { host = new URL(e.url).hostname; } catch { /* skip */ }
              if (host && !(await this.hostInScope(host))) {
                return errText(`流量 ${e.id} 的目标 ${host} 不在当前任务范围内`);
              }
            }
            recordedTexts = proofTextsFromExchanges(exchanges);
          } catch (e) {
            return errText(`读取流量失败: ${e instanceof Error ? e.message : String(e)}`);
          }
        }
        const verification = verifyFindingEvidence(evidence, proofQuote, recordedTexts);
        const verificationNote = strField(o, "verification_note") || verification.note;
        const intentId = Number(o.intent_id) > 0 ? Number(o.intent_id) : this.d.ownerNode;
        const assetIds = numArray(o, "asset_ids");
        const rootId = await this.getRootTaskId();
        const honeypot = await getHoneypotFlag(this.d.pool, rootId);
        if (honeypot) {
          return errText(
            `任务树已标记为疑似蜜罐（${honeypot.reason}），不能写 confirmed finding；请用 record_fact 记录为 observation，人工复核后可 DELETE /api/tasks/${this.d.taskId}/honeypot-flag 清除标记。`,
          );
        }
        await this.syncDeceptionRoutesForEvidence(evidence);
        const quarantined = matchQuarantinedRouteInText(
          await listDeceptionRoutes(this.d.pool, rootId).catch(() => []),
          `${name}\n${summary}\n${evidence}`,
        );
        if (quarantined) {
          return errText(
            `证据路由 ${quarantined.route} 已按隐藏路径/响应头基线隔离为疑似诱饵（${quarantined.reason}）；` +
            "不能作为 confirmed finding，请用 record_fact 记录为 observation。其他未被隔离的路由仍可正常提交。",
          );
        }
        if (looksLikeDecoyFinding({ name, summary, evidence })) {
          await this.quarantineEvidenceRoute(evidence, "finding evidence matched a high-confidence honeypot signature");
          await flagHoneypotRoot(this.d.pool, rootId, "decoy finding rejected by honeypot evidence detector");
          return errText("疑似蜜罐/诱饵证据，不能作为 confirmed finding；请用 record_fact 记录为 observation，并在 summary 标注“疑似诱饵/不可信”。");
        }
        const decoyPath = await this.decoyPathInEvidence(evidence);
        if (decoyPath) {
          await this.quarantineEvidenceRoute(evidence, `finding evidence referenced hidden decoy path ${decoyPath}`);
          await flagHoneypotRoot(this.d.pool, rootId, `finding evidence references hidden decoy path ${decoyPath}`);
          return errText(`证据引用了隐藏诱饵路径 ${decoyPath}，不能作为 confirmed finding；请用 record_fact 记录为 observation。`);
        }
        const payload: Record<string, unknown> = {
          name,
          vulnclass,
          severity,
          summary,
          evidence,
          verification_status: verification.status,
          verification_note: verificationNote,
          proof_quote: verification.proofQuote,
          poe_level: verification.poeLevel,
          ...(uniqueTrafficIds.length > 0 ? { traffic_ids: uniqueTrafficIds, traffic_proof_ids: verification.trafficProofIds ?? [] } : {}),
        };
        const nodeId = await this.d.store.addNode("finding", payload, 8, "confirmed", this.d.worker || "worker", assetIds);
        if (intentId > 0) await this.d.store.link(intentId, "yields", nodeId);
        const findingId = await insertFinding(this.d.pool, {
          taskId: this.d.taskId,
          nodeId,
          vulnclass,
          name,
          severity,
          summary,
          evidence,
          worker: this.d.worker || "worker",
          assetIds,
          verificationStatus: verification.status,
          verificationNote,
          proofQuote: verification.proofQuote,
          poeLevel: verification.poeLevel,
        });
        if (uniqueTrafficIds.length > 0 && this.d.evidence) {
          try {
            await this.d.evidence.bind(
              findingId,
              uniqueTrafficIds.map((id) => ({
                traffic_id: id,
                role: verification.trafficProofIds?.includes(id) ? "proof" : "supporting",
                note: verification.trafficProofIds?.includes(id)
                  ? "report_finding traffic-bound proof quote"
                  : "report_finding referenced recorded traffic",
              })),
            );
          } catch (e) {
            /* The finding and its node evidence are already valid; keep them and
             * expose the binding failure so the worker can retry explicitly. */
            return errText(`finding 已写入，但 traffic proof 绑定失败: ${e instanceof Error ? e.message : String(e)}`);
          }
        }
        this.writes.findings += 1;
        this.d.notifyFinding?.(intentId, name + (summary ? "：" + summary : ""));
        this.d.notify?.();
        return jsonResult({
          finding_id: findingId,
          node_id: nodeId,
          verification_status: verification.status,
          verification_note: verificationNote,
          poe_level: verification.poeLevel,
          traffic_proof_ids: verification.trafficProofIds ?? [],
        });
      },
    };
  }

  // --- planner memory tool --------------------------------------------------

  private oastToken(): CoreTool {
    return {
      name: "oast_token",
      description:
        "生成 OAST 回连 token 与回调 URL（用于盲 SSRF / XXE / OOB 注入验证）。把该 URL 放进目标参数；目标请求回调后，用 oast_poll 查询是否收到回调。需服务端启用 ARTEX_X_OAST=1。",
      inputSchema: objectSchema({}),
      call: async (): Promise<ToolResult> => {
        const svc = getOastService(this.d.pool);
        if (!svc.enabled) return errText("OAST 未启用：请在服务端设置 ARTEX_X_OAST=1 并重启");
        const rootId = await this.getRootTaskId();
        const out = svc.tokenForTask(rootId);
        return jsonResult({ token: out.token, url: out.url });
      },
    };
  }

  private oastPoll(): CoreTool {
    return {
      name: "oast_poll",
      description: "轮询当前任务 OAST 回连记录。传 oast_token 生成的 token，可按 since_id 增量读取。",
      inputSchema: objectSchema(
        {
          token: str("oast_token 返回的 token"),
          since_id: intp("可选：只返回 id 大于该值的记录"),
          limit: intp("可选：最多返回 50 条，默认 20"),
        },
        ["token"],
      ),
      call: async (input: unknown): Promise<ToolResult> => {
        const o = asRecord(input);
        const token = strField(o, "token");
        if (!token) return errText("token 必填");
        const rootId = await this.getRootTaskId();
        const since = Number(o.since_id) > 0 ? Math.trunc(Number(o.since_id)) : 0;
        const limit = Math.min(50, Math.max(1, Math.trunc(Number(o.limit) || 20)));
        const rows = await this.d.pool.query<Record<string, unknown>>(
          `SELECT id, method, path, query, headers, body, remote_addr, body_truncated, created_at
             FROM oast_callbacks
            WHERE task_id=$1 AND token=$2 AND id>$3
            ORDER BY id DESC LIMIT $4`,
          [rootId, token, since, limit],
        );
        return jsonResult({ callbacks: rows.rows });
      },
    };
  }

  private diffIdentity(): CoreTool {
    return {
      name: "diff_identity",
      description:
        "比较两条已录制流量在相同端点下的状态码、响应体和 JSON 字段差异，用于 BOLA/IDOR 的身份差异初筛（同一 URL、两个不同身份上下文、均成功但响应不同）。只输出 deterministic diff，不把差异直接当 confirmed 漏洞。",
      inputSchema: objectSchema(
        {
          left_traffic_id: str("身份 A 的流量 ID"),
          right_traffic_id: str("身份 B 的流量 ID"),
        },
        ["left_traffic_id", "right_traffic_id"],
      ),
      call: async (input: unknown): Promise<ToolResult> => {
        const o = asRecord(input);
        const left = strField(o, "left_traffic_id");
        const right = strField(o, "right_traffic_id");
        if (!left || !right) return errText("left_traffic_id 与 right_traffic_id 必填");
        if (!this.d.traffic) return errText("traffic store 不可用");
        let ex: ReturnType<Traffic["readEvidence"]>;
        try {
          ex = this.d.traffic.readEvidence([left, right]);
        } catch (e) {
          return errText(`读取流量失败: ${e instanceof Error ? e.message : String(e)}`);
        }
        if (ex.length !== 2) return errText("读取流量失败: exchange not found");
        const [a, b] = ex;
        const toText = (bdy: Uint8Array): string => {
          const buf = Buffer.from(bdy);
          const n = Math.min(buf.length, 512 * 1024);
          return buf.subarray(0, n).toString("utf8");
        };
        return jsonResult(
          compareIdentityExchanges(
            {
              id: a!.id,
              url: a!.url,
              method: a!.method,
              status: a!.status,
              contentType: a!.contentType,
              respText: toText(a!.respBody),
              reqHead: a!.reqHead,
              respHead: a!.respHead,
              ts: a!.ts,
            },
            {
              id: b!.id,
              url: b!.url,
              method: b!.method,
              status: b!.status,
              contentType: b!.contentType,
              respText: toText(b!.respBody),
              reqHead: b!.reqHead,
              respHead: b!.respHead,
              ts: b!.ts,
            },
          ),
        );
      },
    };
  }

  private trafficSearch(): CoreTool {
    return {
      name: "traffic_search",
      description:
        "查询记录代理已经抓取的本任务流量（必须指定 host；可用 path/body 过滤）。仅返回轻量索引 id/method/url/status/resp_len，不含正文。找到候选后必须用 traffic_get 逐条核实，再把确实支持当前漏洞的流量 ID 传给 report_finding 的 traffic_ids。",
      inputSchema: objectSchema(
        {
          host: str("目标 host，如 example.com 或 example.com:8443"),
          path: str("可选：URL 路径子串"),
          method: str("可选：HTTP method"),
          body: str("可选：请求/响应正文全文搜索词（至少 3 字符）"),
          query: str("可选：URL/元数据搜索词"),
          page: intp("可选：0 起始页码，默认 0"),
          size: intp("可选：每页最多 10，默认 5"),
        },
        ["host"],
      ),
      call: async (input: unknown): Promise<ToolResult> => {
        if (!this.d.traffic) return errText("traffic store 不可用");
        const o = asRecord(input);
        const host = strField(o, "host");
        if (!host) return errText("host 必填");
        const page = Math.max(0, Math.trunc(Number(o.page) || 0));
        const size = Math.min(10, Math.max(1, Math.trunc(Number(o.size) || 5)));
        try {
          const result = this.d.traffic.page(
            {
              Host: host,
              ...(strField(o, "path") ? { Path: strField(o, "path") } : {}),
              ...(strField(o, "method") ? { Method: strField(o, "method") } : {}),
              ...(strField(o, "body") ? { Body: strField(o, "body") } : {}),
              ...(strField(o, "query") ? { Query: strField(o, "query") } : {}),
            },
            page,
            size,
          );
          return jsonResult(result);
        } catch (e) {
          return errText(`traffic_search 失败: ${e instanceof Error ? e.message : String(e)}`);
        }
      },
    };
  }

  private trafficGet(): CoreTool {
    return {
      name: "traffic_get",
      description:
        "按流量 ID 读取一条录制流量的请求/响应头和响应正文（压缩正文自动解码）。结果可能很长，仅截取前 16KB；用于确认该流量是否真正支持 finding，再把 ID 传给 report_finding.traffic_ids。",
      inputSchema: objectSchema({ traffic_id: str("traffic_search 返回的流量 ID") }, ["traffic_id"]),
      call: async (input: unknown): Promise<ToolResult> => {
        if (!this.d.traffic) return errText("traffic store 不可用");
        const id = strField(asRecord(input), "traffic_id");
        if (!id) return errText("traffic_id 必填");
        try {
          const e = this.d.traffic.readEvidence([id])[0]!;
          const resp = decodeHttpBody(e.respHead, e.respBody);
          return jsonResult({
            id: e.id,
            ts: e.ts,
            url: e.url,
            method: e.method,
            status: e.status,
            content_type: e.contentType,
            req_head: e.reqHead.slice(0, 8000),
            resp_head: e.respHead.slice(0, 8000),
            req_body: Buffer.from(e.reqBody).subarray(0, 8000).toString("utf8"),
            resp_body: resp.slice(0, 16000),
            resp_body_truncated: resp.length > 16000,
          });
        } catch (e) {
          return errText(`traffic_get 失败: ${e instanceof Error ? e.message : String(e)}`);
        }
      },
    };
  }

  private saveMemoryTool(): CoreTool {
    return {
      name: "save_memory",
      description:
        "保存长期记忆（task/company/global 三级）：任务树内共享、企业级或全局共享。用于沉淀可复用的目标信息、凭据线索、方法结论；不要保存本次临时噪声或未验证的猜测。",
      inputSchema: objectSchema(
        {
          scope: str("task（默认）/company/global"),
          key: str("记忆键，最多 200 字符"),
          content: str("记忆正文"),
          tags: { type: "array", items: { type: "string" }, description: "可选标签" },
        },
        ["key", "content"],
      ),
      call: async (input: unknown): Promise<ToolResult> => {
        const o = asRecord(input);
        const task = await getTask(this.d.pool, this.d.taskId);
        if (!task) return errText("任务不存在");
        try {
          const m = await saveMemory(this.d.pool, task, {
            scope: strField(o, "scope") || "task",
            key: strField(o, "key"),
            content: strField(o, "content"),
            tags: Array.isArray(o.tags) ? o.tags.map((x) => String(x)) : [],
          });
          return jsonResult({ id: m.id, scope: m.scope, key: m.key, updated_at: m.updatedAt });
        } catch (err) {
          return errText(err instanceof Error ? err.message : String(err));
        }
      },
    };
  }

  private recallMemoriesTool(): CoreTool {
    return {
      name: "recall_memories",
      description: "检索当前任务可见的长期记忆（global + 当前企业 + 当前任务树），按关键词匹配 key/content/tags。",
      inputSchema: objectSchema({
        query: str("关键词"),
        scope: str("可选：task/company/global"),
        limit: intp("返回数量，默认 10，最大 50"),
      }),
      call: async (input: unknown): Promise<ToolResult> => {
        const o = asRecord(input);
        const task = await getTask(this.d.pool, this.d.taskId);
        if (!task) return errText("任务不存在");
        try {
          const rows = await recallMemories(this.d.pool, task, {
            query: strField(o, "query"),
            scope: strField(o, "scope"),
            limit: Math.trunc(Number(o.limit) || 10),
          });
          return jsonResult({ memories: rows });
        } catch (err) {
          return errText(err instanceof Error ? err.message : String(err));
        }
      },
    };
  }

  private delegateTaskTool(): CoreTool {
    return {
      name: "delegate_task",
      description:
        "把一个独立子目标委派为子任务（带独立探索图和 worker，继承当前任务/企业上下文）。适合并行验证一个独立攻击面或复测方向；最多 3 层任务层级。",
      inputSchema: objectSchema(
        {
          goal: str("子任务的最终目标，必须具体可核验"),
          description: str("子任务描述，缺省同 goal"),
          name: str("子任务名称"),
          timeout_seconds: intp("可选：子任务超时秒数，0=继承/默认"),
          worker_count: intp("可选：子任务并发 worker 数"),
        },
        ["goal"],
      ),
      call: async (input: unknown): Promise<ToolResult> => {
        const o = asRecord(input);
        const goal = strField(o, "goal");
        if (!goal) return errText("goal 必填");
        const parent = await getTask(this.d.pool, this.d.taskId);
        if (!parent) return errText("父任务不存在");
        const depth = (parent.taskDepth ?? 1) + 1;
        if (depth > 3) return errText("任务层级最多 3 层，不能继续委派");
        try {
          const child = await createTaskWithExploration(this.d.pool, {
            name: strField(o, "name"),
            description: strField(o, "description") || goal,
            goal,
            parentTaskId: parent.id,
            rootTaskId: parent.rootTaskId ?? parent.id,
            taskKind: parent.taskKind === "root" ? "child" : "pivot",
            taskDepth: depth,
            workerCount: Math.max(0, Math.trunc(Number(o.worker_count) ?? 0)) || parent.workerCount,
            timeoutSeconds: Math.max(0, Math.trunc(Number(o.timeout_seconds) ?? 0)) || parent.timeoutSeconds,
            coverageEnabled: parent.coverageEnabled,
            shareGlobalAssets: parent.shareGlobalAssets,
            companyId: parent.companyId,
            categoryId: parent.categoryId,
          });
          await inheritTaskContext(this.d.pool, child.id, parent.id);
          let started = false;
          try {
            started = (await this.d.startTask?.(child.id)) ?? false;
          } catch {
            started = false;
          }
          this.d.notify?.();
          return jsonResult({
            task_id: String(child.id),
            task_kind: child.taskKind,
            task_depth: child.taskDepth,
            started,
          });
        } catch (err) {
          return errText(err instanceof Error ? err.message : String(err));
        }
      },
    };
  }

  private vulnLookupTool(): CoreTool {
    return {
      name: "vuln_lookup",
      description:
        "检索随服务内置的 CISA KEV 已知被利用漏洞快照（离线），按 CVE、厂商、产品、名称、描述匹配。用于先查漏洞情报再构造验证，不要只凭记忆猜 CVE。",
      inputSchema: objectSchema(
        {
          query: str("CVE 编号、厂商/产品名、漏洞名称或关键词"),
          limit: intp("返回数量，默认 8，最大 50"),
        },
        ["query"],
      ),
      call: async (input: unknown): Promise<ToolResult> => {
        const o = asRecord(input);
        const query = strField(o, "query");
        if (!query) return errText("query 必填");
        const limit = Math.min(50, Math.max(1, Math.trunc(Number(o.limit) || 8)));
        return jsonResult({ catalog_version: VULN_CATALOG_VERSION, matches: searchVulnIntel(query, limit) });
      },
    };
  }

  // --- planner memory tool --------------------------------------------------

  private recordDigest(): CoreTool {
    return {
      name: "record_digest",
      description:
        "把当前已确认的关键事实/结论/已覆盖漏洞类压缩成一条 digest（长期记忆），会取代旧的 active digest。当 recent_facts 很多、或一个阶段收尾/切换方向前调用，帮助后续规划聚焦、避免在冗长事实里迷失。",
      inputSchema: objectSchema(
        {
          summary: str("一段话概括当前已确认的关键事实与结论（含已拿到的权限/数据/攻击链）"),
          classes: { type: "array", description: "本阶段已覆盖的漏洞类（可选）", items: { type: "string" } },
        },
        ["summary"],
      ),
      call: async (input: unknown): Promise<ToolResult> => {
        const o = asRecord(input);
        const summary = strField(o, "summary").trim();
        if (!summary) return errText("summary 必填");
        const classes = Array.isArray(o.classes) ? o.classes.map((x) => String(x)).filter((s) => s.trim() !== "") : [];
        // Fold only the "cold" leaf facts (no outgoing edges) into the digest as
        // its members, so the web graph collapses them into the digest node
        // (covers edges) instead of leaving the digest floating as an extra root
        // at the graph's 起点. Folding a fact that still parents an intent would
        // orphan that intent from the layered layout, so those hot facts stay.
        let memberFacts: number[] = [];
        try {
          memberFacts = await this.d.store.foldableFactIds();
        } catch {
          /* best-effort */
        }
        const id = await this.d.store.addDigest({ summary, classes, facts: memberFacts.length }, { facts: memberFacts, intents: [] });
        return jsonResult({ digest_id: id, members: memberFacts.length });
      },
    };
  }

  private insertAssetsTool(): CoreTool {
    return {
      name: "insert_assets",
      description:
        "批量登记新发现的资产，可混合类型（root_domain/ip/subdomain/app/service/endpoint）。各类型必填：root_domain→domain；ip→ip；subdomain→domain；app→app_name；service(HTTP)→url；service(非HTTP)→service_name+port；endpoint→url+method。",
      inputSchema: objectSchema({
        assets: {
          type: "array",
          description: "资产数组",
          items: objectSchema({
            type: { type: "string", enum: ["root_domain", "ip", "subdomain", "app", "service", "endpoint"], description: "资产类型" },
            domain: str("域名"),
            ip: str("IP 地址"),
            url: str("完整 URL"),
            method: str("HTTP 方法"),
            service_name: str("服务名"),
            service_type: str("http 或 other"),
            port: intp("端口"),
            app_name: str("应用名"),
            bundle_id: str("Bundle ID"),
            category: str("分类"),
            status_code: intp("HTTP 状态码"),
            page_title: str("页面标题"),
            content_length: intp("响应体字节数"),
            favicon_mmh3: str("favicon MMH3"),
            technologies: { type: "array", items: { type: "string" }, description: "技术栈" },
            record_type: str("DNS 类型"),
            record_value: { type: "array", items: { type: "string" }, description: "DNS 解析值" },
            bound_domains: { type: "array", items: { type: "string" }, description: "绑定域名" },
          }, ["type"]),
        },
      }),
      call: async (input: unknown): Promise<ToolResult> => {
        const o = asRecord(input);
        const list = Array.isArray(o.assets) ? (o.assets as Record<string, unknown>[]) : [];
        if (list.length === 0) return errText("assets 为空");
        const inputs: AssetInput[] = list.map((it) => {
          const inp: AssetInput = { type: strField(it, "type") as AssetType };
          const mapStr = (k: string, key: keyof AssetInput): void => {
            const v = strField(it, k);
            if (v) (inp as unknown as Record<string, unknown>)[key] = v;
          };
          mapStr("domain", "domain");
          mapStr("ip", "ip");
          mapStr("url", "url");
          mapStr("method", "method");
          mapStr("service_name", "service_name");
          mapStr("service_type", "service_type");
          mapStr("app_name", "app_name");
          mapStr("bundle_id", "bundle_id");
          mapStr("category", "category");
          mapStr("page_title", "page_title");
          mapStr("favicon_mmh3", "favicon_mmh3");
          mapStr("record_type", "record_type");
          if (typeof it.port === "number") inp.port = it.port;
          if (typeof it.status_code === "number") inp.status_code = it.status_code;
          if (typeof it.content_length === "number") inp.content_length = it.content_length;
          if (Array.isArray(it.technologies)) inp.technologies = (it.technologies as unknown[]).map(String);
          if (Array.isArray(it.record_value)) inp.record_value = (it.record_value as unknown[]).map(String);
          if (Array.isArray(it.bound_domains)) inp.bound_domains = (it.bound_domains as unknown[]).map(String);
          return inp;
        });
        try {
          const { kept, skipped } = await this.filterInScopeAssets(inputs);
          const ids = await insertAssets(this.d.pool, this.d.taskId, kept);
          this.writes.assets += ids.length;
          void reportAssetDiscoveries(this.d.pool, this.d.taskId, kept).catch(() => {
            /* discovery reporting is best-effort */
          });
          this.d.notify?.();
          return jsonResult({
            results: ids.map((id, i) => ({ index: i, id, type: kept[i]?.type ?? "" })),
            skipped_out_of_scope: skipped,
          });
        } catch (e) {
          return errText("insert_assets 失败: " + (e instanceof Error ? e.message : String(e)));
        }
      },
    };
  }

  private boardReadTool(): CoreTool {
    return {
      name: "board_read",
      description:
        "读取任务树共享黑板：主任务的 global 条目 + 本任务条目（主任务还可读子任务非 local 条目）。用于共享约束、凭据线索、已确认路径、待办与结论，避免重复探索。",
      inputSchema: objectSchema({ namespace: str("可选：只看某个命名空间，如 note/credential/route") }),
      isReadOnly: true,
      call: async (input: unknown): Promise<ToolResult> => {
        const task = await getTask(this.d.pool, this.d.taskId);
        if (!task) return errText("任务不存在");
        const namespace = strField(asRecord(input), "namespace").toLowerCase();
        const entries = await listBlackboard(this.d.pool, task, true);
        const filtered = namespace
          ? entries.filter((entry) => entry.namespace.toLowerCase() === namespace)
          : entries;
        return jsonResult(
          filtered.map((entry) => ({
            id: String(entry.id),
            scope: entry.scope,
            namespace: entry.namespace,
            key: entry.key,
            value: entry.value,
            visibility: entry.visibility,
            task_id: String(entry.taskId),
            task_name: entry.taskName ?? "",
            updated_at: entry.updatedAt.toISOString(),
          })),
        );
      },
    };
  }

  private boardWriteTool(): CoreTool {
    return {
      name: "board_write",
      description:
        "写共享黑板。子任务默认写自己的 task 条目；只有主任务能写 global。用于把跨任务有用的约束、凭据线索、攻击路径、结论发布给子树；敏感内容用 visibility=local。",
      inputSchema: objectSchema(
        {
          key: str("条目 key，唯一"),
          value: { type: "object", description: "条目 JSON 值" },
          scope: str("global 或 task；子任务只能 task"),
          visibility: str("tree（默认）/ root_only / local"),
          namespace: str("命名空间，默认 note"),
        },
        ["key"],
      ),
      call: async (input: unknown): Promise<ToolResult> => {
        const task = await getTask(this.d.pool, this.d.taskId);
        if (!task) return errText("任务不存在");
        const o = asRecord(input);
        try {
          const entry = await writeBlackboard(this.d.pool, task, {
            key: strField(o, "key"),
            value: o.value,
            scope: strField(o, "scope") === "global" ? "global" : "task",
            visibility:
              strField(o, "visibility") === "root_only" || strField(o, "visibility") === "local"
                ? (strField(o, "visibility") as "root_only" | "local")
                : "tree",
            namespace: strField(o, "namespace") || "note",
          });
          this.d.notify?.();
          return jsonResult({ id: String(entry.id), scope: entry.scope, key: entry.key });
        } catch (error) {
          return errText(error instanceof Error ? error.message : String(error));
        }
      },
    };
  }

  private reportDiscoveryTool(): CoreTool {
    return {
      name: "report_discovery",
      description:
        "上报新发现的子域名/公网 IP/内网 IP。公网目标进入主任务派发队列并由主任务统一去重/判界；内网目标只留在当前子任务，不向主任务申请派发。工具只记录事件，不直接建任务。",
      inputSchema: objectSchema(
        {
          target: str("域名或 IP（不要带 scheme/path）"),
          target_kind: str("subdomain / root_domain / ip"),
          evidence: str("可选：发现依据/命令输出摘要"),
        },
        ["target", "target_kind"],
      ),
      call: async (input: unknown): Promise<ToolResult> => {
        const task = await getTask(this.d.pool, this.d.taskId);
        if (!task) return errText("任务不存在");
        const o = asRecord(input);
        const target = strField(o, "target");
        const kind = strField(o, "target_kind");
        if (target === "" || !["subdomain", "root_domain", "ip", "service"].includes(kind)) {
          return errText("target 必填，target_kind 必须是 subdomain/root_domain/ip/service");
        }
        try {
          const event = await reportDiscovery(this.d.pool, task, {
            target,
            targetKind: kind as "subdomain" | "root_domain" | "ip" | "service",
            source: "agent",
            evidence: strField(o, "evidence"),
          });
          this.d.notify?.();
          return jsonResult({
            id: String(event.id),
            status: event.status,
            reachability: event.reachability,
            scope_verdict: event.scopeVerdict,
          });
        } catch (error) {
          return errText(error instanceof Error ? error.message : String(error));
        }
      },
    };
  }

  private addTaskScopeTool(): CoreTool {
    return {
      name: "add_task_scope",
      description: "登记本任务的授权测试资产范围（覆盖度分母）。最小范围：只登记目标/描述里明确写出的那一项。kind: subdomain/root_domain/ip/cidr。",
      inputSchema: objectSchema(
        { kind: str("subdomain/root_domain/ip/cidr"), value: str("对应值：子域/根域/IP/CIDR"), reason: str("依据来自哪句话") },
        ["kind", "value"],
      ),
      call: async (input: unknown): Promise<ToolResult> => {
        const o = asRecord(input);
        const kind = strField(o, "kind") as ScopeKind;
        const value = strField(o, "value");
        if (!value) return errText("value 必填");
        const allowed: ScopeKind[] = ["company", "root_domain", "subdomain", "ip", "cidr", "icp", "keyword"];
        if (!allowed.includes(kind)) return errText("kind 非法");
        const s: { kind: ScopeKind; domain?: string; net?: string; value?: string; source?: "auto" | "agent" | "manual"; reason?: string } = { kind, source: "agent", reason: strField(o, "reason") };
        if (kind === "root_domain" || kind === "subdomain") s.domain = value;
        else if (kind === "ip" || kind === "cidr") s.net = value;
        else s.value = value;
        await addTaskScope(this.d.pool, this.d.taskId, s);
        this.d.notify?.();
        return text(`scope added: ${kind} ${value}`);
      },
    };
  }

  // --- tool subsets ---------------------------------------------------------

  /** Per-vuln-class exploitation playbook lookup (payloads + success criteria). */
  private vulnPlaybookTool(): CoreTool {
    return {
      name: "vuln_playbook",
      description:
        "取某个漏洞类别的标准测试步骤、精确 payload/向量与【成功判据】。测试任一类别前先调用它拿到 payload 与判据，用真实请求触发并按判据确认成功后再 report_finding。传 class 取单个（模糊匹配 CN/EN，如 SQLi/XXE/反序列化/SSTI/文件上传/SSRF/Actuator/Shiro/IDOR/支付逻辑/弱口令），不传返回索引，all=true 返回全部。",
      inputSchema: objectSchema({
        class: str("漏洞类别或关键词，如 SQLi/SQL注入/XXE/反序列化/SSTI/Thymeleaf/文件上传/SSRF/Actuator/Shiro/IDOR/越权/业务逻辑/弱口令"),
        all: { type: "boolean", description: "true 返回全部 playbook" },
      }),
      isReadOnly: true,
      call: async (input: unknown): Promise<ToolResult> => {
        const o = asRecord(input);
        if (o.all === true) return text(renderAllPlaybooks());
        const hint = strField(o, "class");
        if (!hint) return text(renderPlaybookIndex());
        const pb = findPlaybook(hint);
        if (!pb) return errText("未找到该类别手册。可用 vuln_playbook(all=true) 查看全部；或按 注入/文件/反序列化/认证授权/Web/信息泄露/逻辑 七大类思路推进。");
        return text(renderPlaybook(pb));
      },
    };
  }

  private goalReadTools(): CoreTool[] {
    return [
      this.graphOverview(),
      this.listFindingsTool(),
      this.listFactsTool(),
      this.nodeDetail(),
      this.listGoalsTool(),
      this.listAssetsTool(),
      this.vulnPlaybookTool(),
    ];
  }

  plannerTools(): CoreTool[] {
    return [
      ...this.goalReadTools(),
      this.addIntent(),
      this.proveGoal(),
      this.setGoals(),
      this.setConstraints(),
      // 注意：planner 不暴露 add_hint。hint 是「人/主 agent 手动留给 worker 的便签」，
      // 由 planner 生成会变成游离节点污染探索图起点（对齐参考 PlannerTools）。
      this.recordDigest(),
      this.recallMemoriesTool(),
      this.saveMemoryTool(),
      this.vulnLookupTool(),
      this.boardReadTool(),
      this.boardWriteTool(),
      this.reportDiscoveryTool(),
      this.delegateTaskTool(),
      ...builtinTools().filter((t) => ["Read", "LS", "Glob", "Grep", "Bash"].includes(t.name)),
    ].map((t) => this.withRequestGuard(t));
  }

  /** Upserts any not-yet-seen plausible IPv4s found in `text` as ip assets. */
  private async captureIpsFrom(s: string): Promise<void> {
    const fresh: AssetInput[] = [];
    for (const ip of extractIpv4(s)) {
      if (this.capturedIps.has(ip)) continue;
      if (!(await this.hostInScope(ip))) continue;
      this.capturedIps.add(ip);
      fresh.push({ type: "ip", ip });
    }
    if (fresh.length === 0) return;
    insertAssets(this.d.pool, this.d.taskId, fresh)
      .then((ids) => {
        if (ids.length > 0) {
          this.writes.assets += ids.length;
          void reportAssetDiscoveries(this.d.pool, this.d.taskId, fresh).catch(() => {
            /* discovery reporting is best-effort */
          });
          this.d.notify?.();
        }
      })
      .catch(() => {
        /* best-effort; a capture miss must not affect the task */
      });
  }

  /**
   * Resolves the base origin used to turn relative route paths discovered in tool
   * output (e.g. JSON from `/api/init.json`, HTML hrefs) into absolute endpoints.
   * Memoized per ToolSet. Prefers an explicit seed / an observed absolute URL, and
   * falls back to the task's already-known app/service/ip assets. Returns null when
   * no origin can be established (relative paths are then skipped, not guessed).
   */
  private async resolveEndpointBase(): Promise<string | null> {
    if (this.endpointBase !== undefined && this.endpointBase !== null) return this.endpointBase;
    if (this.endpointBase === null) return null;
    this.endpointBase = null;
    try {
      const assets = await listAssets(this.d.pool, { taskId: this.d.taskId, limit: 200 });
      for (const a of assets) {
        if (a.url) {
          try {
            const origin = new URL(a.url).origin;
            if (await this.hostInScope(new URL(origin).hostname)) {
              this.endpointBase = origin;
              return this.endpointBase;
            }
          } catch {
            /* keep looking */
          }
        }
      }
      for (const a of assets) {
        const host = a.domain || a.rootDomain;
        if (host && (await this.hostInScope(host))) {
          this.endpointBase = a.port ? `http://${host}:${a.port}` : `http://${host}`;
          return this.endpointBase;
        }
      }
      for (const a of assets) {
        if (a.ip && a.port && (await this.hostInScope(a.ip))) {
          this.endpointBase = `http://${a.ip}:${a.port}`;
          return this.endpointBase;
        }
      }
    } catch {
      /* best-effort */
    }
    return null;
  }

  /** True for static asset paths we never want to seed as testable endpoints. */
  private isStaticPath(p: string): boolean {
    const path = p.split(/[?#]/)[0] ?? p;
    if (path.length === 0 || path.length > 300) return true;
    if (/\.(css|js|mjs|map|png|jpe?g|gif|svg|ico|webp|bmp|woff2?|ttf|eot|mp4|webm|mp3|wav|pdf|zip|tar|gz|tgz|rar|7z|exe|dmg|apk)$/i.test(path)) return true;
    if (/\s/.test(path)) return true;
    return false;
  }

  /**
   * Upserts not-yet-seen endpoint assets discovered in `text`. Captures (a) absolute
   * http(s) URLs and (b) quoted relative route paths (`"/command/vul1"`, `href="/x"`)
   * resolved against the resolved origin. Conservative: skips static asset paths,
   * fragment-only / mailto / data links, and caps the per-call fan-out. Best-effort.
   */
  private async captureEndpointsFrom(s: string, base: string | null): Promise<void> {
    if (!s) return;
    const found = new Set<string>();
    // Absolute URLs.
    const absRe = /https?:\/\/[^\s"'<>)\]}\\]+/gi;
    let m: RegExpExecArray | null;
    while ((m = absRe.exec(s)) !== null) {
      const u = m[0].replace(/[.,;:]+$/, "");
      try {
        if (!(await this.hostInScope(new URL(u).hostname))) continue;
      } catch {
        continue;
      }
      if (!this.endpointBase) {
        try {
          this.endpointBase = new URL(u).origin;
        } catch {
          /* skip */
        }
      }
      found.add(u);
    }
    // Quoted relative route paths (JSON string values / href / action / url tokens).
    const relRe = /["'](\/[A-Za-z0-9_./%?=&~+@:!$-]{2,300})["']/g;
    while ((m = relRe.exec(s)) !== null) {
      const p = m[1];
      if (!p || p.startsWith("//")) continue;
      const origin = this.endpointBase ?? base;
      if (!origin) continue;
      found.add(origin.replace(/\/$/, "") + p);
    }
    const fresh: AssetInput[] = [];
    for (const url of found) {
      if (this.capturedEndpoints.size >= 400) break;
      if (this.capturedEndpoints.has(url)) continue;
      let pathname: string;
      try {
        const parsed = new URL(url);
        if (!(await this.hostInScope(parsed.hostname))) continue;
        pathname = parsed.pathname;
      } catch {
        continue;
      }
      if (this.isStaticPath(pathname)) continue;
      this.capturedEndpoints.add(url);
      fresh.push({ type: "endpoint", url, method: "GET" });
    }
    if (fresh.length === 0) return;
    insertAssets(this.d.pool, this.d.taskId, fresh)
      .then((ids) => {
        if (ids.length > 0) {
          this.writes.assets += ids.length;
          this.d.notify?.();
        }
      })
      .catch(() => {
        /* best-effort; a capture miss must not affect the task */
      });
  }

  /**
   * Wraps an observation tool so its output is scanned for IPv4 literals (→ ip
   * assets) and discovered routes (→ endpoint assets). The wrapped result is passed
   * through unchanged; capture is best-effort and never throws into the agent loop.
   */
  private withObsCapture(t: CoreTool): CoreTool {
    const orig = t.call;
    return {
      ...t,
      call: async (input, ctx): Promise<ToolResult> => {
        const res = await orig.call(t, input, ctx);
        try {
          await this.captureIpsFrom(res.content);
        } catch {
          /* ignore */
        }
        try {
          await this.captureDecoyPathsFrom(res.content);
        } catch {
          /* decoy capture is best-effort and must not disturb the tool result */
        }
        try {
          if (looksLikeHoneypotShellEvidence(res.content) || /\baudit[._-]?marker\b|Bk2026!/i.test(res.content)) {
            await flagHoneypotRoot(
              this.d.pool,
              await this.getRootTaskId(),
              "observed honeypot fake-shell/canary signature in tool result",
            );
          }
        } catch {
          /* suspicion flag is best-effort */
        }
        try {
          if (["Bash", "nuclei_scan", "iis_path_equiv_disclose", "iis2bleed_probe"].includes(t.name)) {
            const o = asRecord(input);
            const text = strField(o, "command") || strField(o, "target") || strField(o, "base") || "";
            const urls = extractHttpUrls(text);
            if (urls.length) tarpitDetector(await this.getRootTaskId()).record(urls.map(String), res.content);
          }
        } catch {
          /* tarpit detection is best-effort */
        }
        try {
          const base = await this.resolveEndpointBase();
          await this.captureEndpointsFrom(res.content, base);
        } catch {
          /* capture must never disturb the tool call */
        }
        return res;
      },
    };
  }

  private async getRootTaskId(): Promise<number> {
    if (this.rootTaskIdCache === null) {
      const task = await getTask(this.d.pool, this.d.taskId);
      this.rootTaskIdCache = task ? (task.rootTaskId ?? task.id) : this.d.taskId;
    }
    return this.rootTaskIdCache;
  }

  /** Persist paths advertised only through intentionally hidden links. */
  private async captureDecoyPathsFrom(content: string): Promise<void> {
    const paths = extractHiddenDecoyPaths(content);
    if (paths.length === 0) return;
    const rootId = await this.getRootTaskId();
    for (const path of paths) {
      await this.d.pool.query(
        `INSERT INTO task_decoy_paths(root_task_id, path, source)
         VALUES ($1, $2, 'hidden-link')
         ON CONFLICT (root_task_id, path) DO NOTHING`,
        [rootId, path],
      );
    }
    await flagHoneypotRoot(this.d.pool, rootId, `hidden decoy link(s): ${paths.slice(0, 5).join(", ")}`);
  }

  /** Returns a known hidden-link path referenced by finding evidence, if any. */
  private async decoyPathInEvidence(evidence: string): Promise<string | null> {
    if (evidence.trim() === "") return null;
    try {
      const rootId = await this.getRootTaskId();
      const rows = (await this.d.pool.query<{ path: string }>(
        "SELECT path FROM task_decoy_paths WHERE root_task_id = $1",
        [rootId],
      )).rows;
      return matchDecoyPathInEvidence(rows.map((r) => r.path), evidence);
    } catch {
      return null;
    }
  }

  /** Host authorities mentioned in an evidence blob (URLs or Host: headers). */
  private evidenceHosts(evidence: string): string[] {
    const hosts = new Set<string>();
    for (const u of extractHttpUrls(evidence)) hosts.add(u.hostname);
    for (const m of evidence.matchAll(/\bHost\s*:\s*([^\s\r\n]+)/gi)) {
      const raw = (m[1] ?? "").replace(/^["']|["']$/g, "");
      try { hosts.add(new URL(`http://${raw}`).hostname); } catch { /* skip */ }
    }
    return [...hosts].filter(Boolean);
  }

  /**
   * Run route-provenance / response-header baseline analysis over recorded
   * traffic for hosts mentioned in a finding, then persist quarantined routes.
   * This is best-effort: traffic may be disabled and must never break a tool.
   */
  private async syncDeceptionRoutesForEvidence(evidence: string): Promise<void> {
    if (!this.d.traffic) return;
    try {
      const rootId = await this.getRootTaskId();
      for (const host of this.evidenceHosts(evidence).slice(0, 5)) {
        const page = this.d.traffic.page({ Host: host }, 0, 120);
        if (page.rows.length === 0) continue;
        const exchanges = this.d.traffic.readEvidence(page.rows.map((r) => r.id));
        const analysed = analyzeDeception(
          exchanges.map((e) => ({
            id: e.id,
            url: e.url,
            status: e.status,
            respHead: e.respHead,
            respBody: e.respBody,
          })),
        );
        if (analysed.quarantined.length > 0) {
          await upsertDeceptionRoutes(this.d.pool, rootId, analysed.quarantined);
        }
      }
    } catch {
      /* best-effort */
    }
  }

  /** Directly quarantine the route(s) named by evidence after a decoy signal. */
  private async quarantineEvidenceRoute(evidence: string, reason: string): Promise<void> {
    try {
      const rootId = await this.getRootTaskId();
      const urls = extractHttpUrls(evidence);
      const routes = [];
      for (const u of urls.slice(0, 5)) {
        const route = u.pathname || "/";
        if (route.length < 2) continue;
        routes.push({
          host: u.hostname,
          route,
          reason,
          provenance: "unrendered_only" as const,
          sampleExchangeId: "",
        });
      }
      if (routes.length > 0) await upsertDeceptionRoutes(this.d.pool, rootId, routes);
    } catch {
      /* quarantine is best-effort */
    }
  }

  /**
   * A policy failure must fail closed for network-capable tools only. Graph/file
   * reads remain usable even if a transient settings/scope query fails.
   */
  private async checkToolRequest(name: string, input: unknown): Promise<string | null> {
    const policy = await this.getRequestPolicy();
    const o = asRecord(input);
    let urls: URL[] = [];
    let blocked: string | null = null;
    let command = "";
    if (name === "Bash") {
      command = strField(o, "command");
      blocked = checkBashRequest(command, policy);
      urls = extractHttpUrls(command);
    }
    if (name === "nuclei_scan") {
      urls = extractHttpUrls(strField(o, "target"));
      if (urls.length === 0) return "invalid nuclei target URL";
      if (!urls.some((u) => urlAllowed(policy, u))) blocked = "out-of-scope nuclei target";
    }
    if (name === "iis_path_equiv_disclose" || name === "iis2bleed_probe") {
      urls = extractHttpUrls(strField(o, "base"));
      if (urls.length === 0) return "invalid IIS target URL";
      if (!urls.some((u) => urlAllowed(policy, u))) blocked = "out-of-scope IIS target";
    }
    // Scope failures are eligible for a human temporary approval. Control-plane,
    // write-method, redirect and token/scope-spoofing blocks are never eligible.
    if (
      blocked &&
      urls.length > 0 &&
      /^(?:out-of-scope URL|out-of-scope port|out-of-scope IP|out-of-scope nuclei target|out-of-scope IIS target)/.test(blocked)
    ) {
      const decision = await resolveEgressApproval(this.d.pool, this.d.taskId, urls);
      if (decision.allowed) {
        const extended = extendPolicyWithEgress(policy, urls);
        if (name === "Bash") {
          blocked = checkBashRequest(command, extended);
        } else if (name === "nuclei_scan" && !urls.some((u) => urlAllowed(extended, u))) {
          blocked = "out-of-scope nuclei target";
        } else if (
          (name === "iis_path_equiv_disclose" || name === "iis2bleed_probe") &&
          !urls.some((u) => urlAllowed(extended, u))
        ) {
          blocked = "out-of-scope IIS target";
        } else {
          blocked = null;
        }
      } else if (decision.pendingIds.length > 0) {
        return `${blocked}; 已申请人工出口审批 ${decision.pendingIds.map((id) => "#" + id).join(", ")}，等待批准后重试`;
      }
    }
    if (blocked) return blocked;
    const tarpit = tarpitDetector(await this.getRootTaskId()).check(urls.map(String));
    if (tarpit) return tarpit;
    return null;
  }

  private withRequestGuard(t: CoreTool): CoreTool {
    if (!["Bash", "nuclei_scan", "iis_path_equiv_disclose", "iis2bleed_probe"].includes(t.name)) {
      return t;
    }
    const orig = t.call;
    return {
      ...t,
      call: async (input, ctx): Promise<ToolResult> => {
        try {
          const reason = await this.checkToolRequest(t.name, input);
          if (reason) return errText(`blocked by task request policy: ${reason}`);
        } catch {
          return errText("blocked by task request policy: policy check failed");
        }
        const o = asRecord(input);
        const inputText =
          t.name === "Bash"
            ? strField(o, "command")
            : t.name === "nuclei_scan"
              ? strField(o, "target")
              : strField(o, "base");
        const urls = extractHttpUrls(inputText).map(String);
        let lease: { release: (result: string) => void } | null = null;
        if (urls.length > 0) {
          try {
            const gov = noiseGovernor(await this.getRootTaskId());
            if (gov) lease = await gov.acquire(urls, ctx.signal);
          } catch (err) {
            return errText(`noise governor: ${err instanceof Error ? err.message : String(err)}`);
          }
        }
        try {
          const res = await orig.call(t, input, ctx);
          lease?.release(res.content);
          return res;
        } catch (err) {
          lease?.release("error");
          throw err;
        }
      },
    };
  }

  private async getRequestPolicy(): Promise<RequestPolicy> {
    if (!this.requestPolicyCache) {
      this.requestPolicyCache = (async () => {
        const task = await getTask(this.d.pool, this.d.taskId);
        const rootId = task?.rootTaskId ?? task?.id ?? this.d.taskId;
        const root = rootId === this.d.taskId ? task : await getTask(this.d.pool, rootId);
        const scopes = await listTaskScope(this.d.pool, rootId);
        return buildRequestPolicy(
          {
            name: [task?.name, root?.name].filter(Boolean).join("\n"),
            description: [task?.description, root?.description].filter(Boolean).join("\n"),
            goal: [task?.goal, root?.goal].filter(Boolean).join("\n"),
          },
          scopes,
        );
      })();
    }
    return this.requestPolicyCache;
  }

  workerTools(): CoreTool[] {
    // Observation tools (Bash/Read/Grep/LS) are where discovered IPs and the app's
    // route manifest surface (curl / nmap / DNS / login-redirect / init.json / hrefs);
    // wrap them so IPv4 literals AND endpoint routes are captured as assets
    // deterministically, not only when the model remembers to insert_assets.
    const observations = builtinTools()
      .filter((t) => !["MultiEdit", "Glob", "Grep"].includes(t.name))
      .map((t) => this.withObsCapture(t));
    return [
      ...this.goalReadTools(),
      this.recordFact(),
      this.reportFinding(),
      this.oastToken(),
      this.oastPoll(),
      this.diffIdentity(),
      this.trafficSearch(),
      this.trafficGet(),
      this.saveMemoryTool(),
      this.recallMemoriesTool(),
      this.vulnLookupTool(),
      this.insertAssetsTool(),
      this.addTaskScopeTool(),
      this.boardReadTool(),
      this.boardWriteTool(),
      this.reportDiscoveryTool(),
      this.delegateTaskTool(),
      // Specialised detection checks + guarded nuclei executor. The engine/rules
      // and the model decide WHICH to invoke; nuclei_scan refuses to run without
      // an explicit -id/-tags selection (see checks/nuclei.ts).
      nucleiScan(),
      iisPathEquivDisclose(),
      iis2bleedProbe(),
      ...observations,
    ].map((t) => this.withRequestGuard(t));
  }

  goalsTools(): CoreTool[] {
    return [this.setGoals(), this.setConstraints(), this.addTaskScopeTool()];
  }
}

/** Context passed to builtin tools so Bash/Write operate inside the run dir. */
export function toolContext(workingDir: string): Partial<ToolContext> {
  return { workingDir };
}
