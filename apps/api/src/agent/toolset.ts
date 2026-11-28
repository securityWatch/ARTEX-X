import type { Pool } from "pg";
import type { CoreTool, ToolContext, ToolResult } from "@artex-x/norma";
import { builtinTools } from "@artex-x/norma";
import type { ExplorationStore, Node } from "../db/exploration.js";
import { countAssets, insertAssets, listAssets, type AssetInput, type AssetType } from "../db/assets.js";
import { insertFinding, listFindings } from "../db/findings.js";
import { addTaskScope, type ScopeKind } from "../db/scope.js";
import { addConstraint, type ConstraintKind } from "../db/constraints.js";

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
  coverageEnabled?: boolean;
  notify?: () => void;
  notifyFinding?: (intentId: number, summary: string) => void;
  notifyGoal?: (texts: string[]) => void;
  notifyHint?: (texts: string[]) => void;
  resumeTask?: () => void;
}

function text(content: string): ToolResult {
  return { content };
}
function errText(content: string): ToolResult {
  return { content, isError: true };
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

  constructor(private readonly d: ToolSetDeps) {}

  get store(): ExplorationStore {
    return this.d.store;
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
    const intentLite = (n: Node): Record<string, unknown> => ({ id: n.id, summary: n.payload.summary ?? "", state: n.state });
    return {
      task: { goal: root.goal, description: root.description },
      assets: { total: totalAssets, by_type: byType },
      goals: goals.map((n) => ({ id: n.id, text: n.payload.text ?? "", vulnclass: n.payload.vulnclass ?? "", state: n.state })),
      frontier_open: frontier.map(intentLite),
      running_intents: running.map(intentLite),
      recent_done: done.map(intentLite),
      facts: facts.length,
      recent_facts: facts.slice(-15).map((n) => ({
        id: n.id,
        summary: n.payload.summary ?? "",
        confidence: n.payload.confidence ?? "",
      })),
      findings_total: findings.length,
      findings_by_severity: severity,
      covered_vulnclasses: covered,
      digests: digestNodes.filter((n) => n.state === "active").slice(-5).map((n) => ({
        id: n.id,
        summary: n.payload.summary ?? "",
        classes: n.payload.classes ?? [],
      })),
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
        "把探索结论/事实写回探索图（传 intent_id）。默认写【一条】汇总事实（summary 一句总结 + detail 展开），只记本次新得到的、真实看到的：给 evidence、标 confidence(observed/inferred)。",
      inputSchema: objectSchema({
        facts: { type: "array", description: "事实数组（极少数彼此独立时才分条），每项 summary/detail/evidence/confidence/asset_ids", items: objectSchema({ summary: str("一句总结"), detail: str("对总结的拓展"), evidence: str("命令+关键输出"), confidence: str("observed 或 inferred"), asset_ids: arrOfInt("关联资产 id") }, ["summary"]) },
        summary: str("[单条] 一句总结"),
        detail: str("[单条] 展开"),
        evidence: str("[单条] 证据"),
        confidence: str("[单条] observed 或 inferred"),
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
        "报告一个已确认漏洞（含可复现 PoC，传 intent_id）。只有本次真实触发过、拿到可复现证据才用；隐患用 record_fact。**同一漏洞类别在不同目标实例/端口/接口(URL)/参数/模块/关卡上命中的，各算一条单独提交**（name 精确到「路径/参数/模块/实例」），不要把多个点合并进一条。",
      inputSchema: objectSchema(
        {
          name: str("漏洞简短名称"),
          vulnclass: str("漏洞类别，如 SQLi/IDOR/RCE"),
          severity: str("critical/high/medium/low"),
          summary: str("一句话摘要"),
          evidence: str("可复现证据：请求/响应或命令输出"),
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
        const intentId = Number(o.intent_id) > 0 ? Number(o.intent_id) : this.d.ownerNode;
        const assetIds = numArray(o, "asset_ids");
        const payload: Record<string, unknown> = { name, vulnclass, severity, summary, evidence };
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
        });
        this.writes.findings += 1;
        this.d.notifyFinding?.(intentId, name + (summary ? "：" + summary : ""));
        this.d.notify?.();
        return jsonResult({ finding_id: findingId, node_id: nodeId });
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
          const ids = await insertAssets(this.d.pool, this.d.taskId, inputs);
          this.writes.assets += ids.length;
          this.d.notify?.();
          return jsonResult({ results: ids.map((id, i) => ({ index: i, id, type: inputs[i]?.type ?? "" })) });
        } catch (e) {
          return errText("insert_assets 失败: " + (e instanceof Error ? e.message : String(e)));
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

  private goalReadTools(): CoreTool[] {
    return [this.graphOverview(), this.listFindingsTool(), this.listFactsTool(), this.nodeDetail(), this.listGoalsTool(), this.listAssetsTool()];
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
      ...builtinTools().filter((t) => ["Read", "LS", "Glob", "Grep", "Bash"].includes(t.name)),
    ];
  }

  /**
   * Wraps an observation tool so its output is scanned for IPv4 literals which are
   * upserted as `type:"ip"` assets. The wrapped tool's result is passed through
   * unchanged; capture is best-effort and can never throw into the agent loop.
   */
  private withIpCapture(t: CoreTool): CoreTool {
    const orig = t.call;
    return {
      ...t,
      call: async (input, ctx): Promise<ToolResult> => {
        const res = await orig.call(t, input, ctx);
        try {
          this.captureIpsFrom(res.content);
        } catch {
          /* capture must never disturb the tool call */
        }
        return res;
      },
    };
  }

  /** Upserts any not-yet-seen plausible IPv4s found in `text` as ip assets. */
  private captureIpsFrom(s: string): void {
    const fresh: AssetInput[] = [];
    for (const ip of extractIpv4(s)) {
      if (this.capturedIps.has(ip)) continue;
      this.capturedIps.add(ip);
      fresh.push({ type: "ip", ip });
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

  workerTools(): CoreTool[] {
    // Observation tools (Bash/Read/Grep/LS) are where discovered IPs surface (curl /
    // nmap / DNS / error leaks); wrap them so IPv4 literals are captured as assets
    // deterministically, not only when the model remembers to insert_assets.
    const observations = builtinTools()
      .filter((t) => !["MultiEdit", "Glob", "Grep"].includes(t.name))
      .map((t) => this.withIpCapture(t));
    return [
      ...this.goalReadTools(),
      this.recordFact(),
      this.reportFinding(),
      this.insertAssetsTool(),
      this.addTaskScopeTool(),
      ...observations,
    ];
  }

  goalsTools(): CoreTool[] {
    return [this.setGoals(), this.setConstraints(), this.addTaskScopeTool()];
  }
}

/** Context passed to builtin tools so Bash/Write operate inside the run dir. */
export function toolContext(workingDir: string): Partial<ToolContext> {
  return { workingDir };
}
