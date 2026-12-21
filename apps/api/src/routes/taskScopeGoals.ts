import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import { getTask } from "../db/tasks.js";
import {
  addTaskScope,
  listTaskScope,
  removeTaskScope,
  taskCoverage,
  testedAssetIds,
  type ScopeKind,
  type TaskScope,
} from "../db/scope.js";
import {
  addConstraint,
  deleteConstraint,
  listEffectiveConstraints,
  listConstraints,
  updateConstraint,
  type Constraint,
} from "../db/constraints.js";
import { exploration, type Node } from "../db/exploration.js";
import { listAssets } from "../db/assets.js";
import { listFindings } from "../db/findings.js";
import { assetLabel } from "../dto/finding.js";
import { writeErr, writeJSON } from "../http.js";

// Task scope / goals / constraints / coverage surface (mirrors
// server.taskScopeList/Add/Delete, goals_api.go, constraints_api.go,
// server.taskCoverage/taskCoverageGraph/taskIntentAssets/taskAssetRefs). Goals
// are stored as exploration nodes of kind 'goal'.

export interface TaskScopeGoalsDeps {
  pool: Db;
}

const SCOPE_KINDS: ScopeKind[] = ["company", "root_domain", "subdomain", "ip", "cidr", "icp", "keyword"];

function pathId(v: string | undefined): number | null {
  const n = Number.parseInt(v ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}
function idParam(req: FastifyRequest): number | null {
  return pathId((req.params as { id?: string }).id);
}

function scopeDTO(s: TaskScope): Record<string, unknown> {
  const value = s.value ?? s.domain ?? s.net ?? (s.companyId !== null ? String(s.companyId) : "");
  return {
    id: s.id,
    task_id: s.taskId,
    kind: s.kind,
    value,
    reason: s.reason ?? "",
    source: s.source,
    company_id: s.companyId,
    domain: s.domain,
    net: s.net,
  };
}

function goalDTO(n: Node): Record<string, unknown> {
  const p = (n.payload ?? {}) as Record<string, unknown>;
  const text = typeof p.text === "string" ? p.text : "";
  const dto: Record<string, unknown> = {
    id: String(n.id),
    text,
    state: n.state,
    origin: n.origin,
    ts: n.createdAt.toISOString(),
  };
  if (typeof p.vulnclass === "string" && p.vulnclass !== "") dto.vulnclass = p.vulnclass;
  return dto;
}

function constraintDTO(c: Constraint): Record<string, unknown> {
  const effective = c as Constraint & { taskId?: number; depth?: number };
  return {
    id: String(c.id),
    kind: c.kind,
    text: c.text,
    origin: c.origin ?? "",
    ts: c.createdAt.toISOString(),
    task_id: effective.taskId === undefined ? undefined : String(effective.taskId),
    inherited: (effective.depth ?? 0) > 0,
  };
}

export function taskScopeGoalsRoutes(app: FastifyInstance, deps: TaskScopeGoalsDeps): void {
  const { pool } = deps;

  // --- scope ---------------------------------------------------------------
  app.get("/api/tasks/:id/scope", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const t = await getTask(pool, id);
    if (!t) return writeErr(reply, 404, "task not found");
    const rows = await listTaskScope(pool, id);
    return writeJSON(reply, 200, { scope: rows.map(scopeDTO) });
  });

  app.post("/api/tasks/:id/scope", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const t = await getTask(pool, id);
    if (!t) return writeErr(reply, 404, "task not found");
    const b = (req.body ?? {}) as Record<string, unknown>;
    const kind = String(b.kind ?? "") as ScopeKind;
    const value = String(b.value ?? "").trim();
    if (!SCOPE_KINDS.includes(kind)) return writeErr(reply, 400, "bad kind");
    if (value === "") return writeErr(reply, 400, "value required");
    const reason = typeof b.reason === "string" ? b.reason : null;
    const input = { kind, source: "manual" as const, reason };
    if (kind === "root_domain" || kind === "subdomain") Object.assign(input, { domain: value });
    else if (kind === "ip" || kind === "cidr") Object.assign(input, { net: value });
    else if (kind === "company") Object.assign(input, { companyId: Number.parseInt(value, 10) || null });
    else Object.assign(input, { value });
    await addTaskScope(pool, id, input);
    return writeJSON(reply, 200, { ok: true, kind, value, reason: reason ?? "", source: "manual" });
  });

  app.delete("/api/tasks/:id/scope/:sid", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    const sid = pathId((req.params as { sid?: string }).sid);
    if (id === null || sid === null) return writeErr(reply, 400, "invalid id");
    await removeTaskScope(pool, sid);
    return writeJSON(reply, 200, { deleted: true });
  });

  // --- goals ---------------------------------------------------------------
  app.get("/api/tasks/:id/goals", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const t = await getTask(pool, id);
    if (!t) return writeErr(reply, 404, "task not found");
    const goals = await exploration(pool, t.explorationId).listByKind("goal", 10000);
    return writeJSON(reply, 200, { goals: goals.map(goalDTO) });
  });

  app.post("/api/tasks/:id/goals", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const t = await getTask(pool, id);
    if (!t) return writeErr(reply, 404, "task not found");
    const b = (req.body ?? {}) as Record<string, unknown>;
    const text = String(b.text ?? "").trim();
    if (text === "") return writeErr(reply, 400, "目标内容不能为空");
    const store = exploration(pool, t.explorationId);
    const payload: Record<string, unknown> = { text };
    const vc = String(b.vulnclass ?? "").trim();
    if (vc !== "") payload.vulnclass = vc;
    const gid = await store.addGoal(payload, "human");
    const of = await store.originFactId();
    if (of > 0 && gid > 0) await store.link(of, "spawns", gid);
    const node = await store.getNode(gid);
    return writeJSON(reply, 200, node ? goalDTO(node) : { id: String(gid), text, state: "open", origin: "human" });
  });

  app.patch("/api/tasks/:id/goals/:gid", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    const gid = pathId((req.params as { gid?: string }).gid);
    if (id === null || gid === null) return writeErr(reply, 400, "bad goal id");
    const t = await getTask(pool, id);
    if (!t) return writeErr(reply, 404, "task not found");
    const b = (req.body ?? {}) as Record<string, unknown>;
    const text = String(b.text ?? "").trim();
    if (text === "") return writeErr(reply, 400, "目标内容不能为空");
    const store = exploration(pool, t.explorationId);
    const node = await store.getNode(gid);
    if (!node || node.kind !== "goal") return writeErr(reply, 404, "目标不存在");
    const payload: Record<string, unknown> = { text };
    const vc = String(b.vulnclass ?? "").trim();
    if (vc !== "") payload.vulnclass = vc;
    await store.updateNodePayload(gid, payload);
    const updated = await store.getNode(gid);
    return writeJSON(reply, 200, updated ? goalDTO(updated) : goalDTO(node));
  });

  app.delete("/api/tasks/:id/goals/:gid", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    const gid = pathId((req.params as { gid?: string }).gid);
    if (id === null || gid === null) return writeErr(reply, 400, "bad goal id");
    const t = await getTask(pool, id);
    if (!t) return writeErr(reply, 404, "task not found");
    const store = exploration(pool, t.explorationId);
    const node = await store.getNode(gid);
    if (!node || node.kind !== "goal") return writeErr(reply, 404, "目标不存在");
    await store.deleteNode(gid);
    return writeJSON(reply, 200, { ok: true });
  });

  // --- constraints ---------------------------------------------------------
  app.get("/api/tasks/:id/constraints", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const t = await getTask(pool, id);
    if (!t) return writeErr(reply, 404, "task not found");
    const rows = await listEffectiveConstraints(pool, t.explorationId);
    return writeJSON(reply, 200, { constraints: rows.map(constraintDTO) });
  });

  app.post("/api/tasks/:id/constraints", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const t = await getTask(pool, id);
    if (!t) return writeErr(reply, 404, "task not found");
    const b = (req.body ?? {}) as Record<string, unknown>;
    const kind = String(b.kind ?? "");
    const text = String(b.text ?? "").trim();
    if (kind !== "allow" && kind !== "deny") return writeErr(reply, 400, "bad kind");
    if (text === "") return writeErr(reply, 400, "constraint text required");
    const cid = await addConstraint(pool, t.explorationId, kind, text, "human");
    const rows = await listConstraints(pool, t.explorationId);
    const c = rows.find((r) => r.id === cid);
    return writeJSON(
      reply,
      200,
      c ? constraintDTO(c) : { id: String(cid), kind, text, origin: "human", ts: new Date().toISOString() },
    );
  });

  app.patch("/api/tasks/:id/constraints/:cid", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    const cid = pathId((req.params as { cid?: string }).cid);
    if (id === null || cid === null) return writeErr(reply, 400, "bad constraint id");
    const t = await getTask(pool, id);
    if (!t) return writeErr(reply, 404, "task not found");
    const b = (req.body ?? {}) as Record<string, unknown>;
    const kind = String(b.kind ?? "");
    const text = String(b.text ?? "").trim();
    if (kind !== "allow" && kind !== "deny") return writeErr(reply, 400, "bad kind");
    if (text === "") return writeErr(reply, 400, "constraint text required");
    const own = await listConstraints(pool, t.explorationId);
    if (!own.some((row) => row.id === cid))
      return writeErr(reply, 403, "继承的约束只能由上级任务修改");
    await updateConstraint(pool, cid, kind, text);
    const rows = await listConstraints(pool, t.explorationId);
    const c = rows.find((r) => r.id === cid);
    if (!c) return writeErr(reply, 404, "约束不存在");
    return writeJSON(reply, 200, constraintDTO(c));
  });

  app.delete("/api/tasks/:id/constraints/:cid", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    const cid = pathId((req.params as { cid?: string }).cid);
    if (id === null || cid === null) return writeErr(reply, 400, "bad constraint id");
    const t = await getTask(pool, id);
    if (!t) return writeErr(reply, 404, "task not found");
    const own = await listConstraints(pool, t.explorationId);
    if (!own.some((row) => row.id === cid))
      return writeErr(reply, 403, "继承的约束只能由上级任务删除");
    await deleteConstraint(pool, cid);
    return writeJSON(reply, 200, { ok: true });
  });

  // --- coverage ------------------------------------------------------------
  app.get("/api/tasks/:id/coverage", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const t = await getTask(pool, id);
    if (!t) return writeErr(reply, 404, "task not found");
    if (!t.coverageEnabled) return writeJSON(reply, 200, { enabled: false });
    const byType = await taskCoverage(pool, id);
    return writeJSON(reply, 200, {
      enabled: true,
      by_type: byType.map((r) => ({ type: r.type, denominator: r.denominator, tested: r.tested, backlog: r.backlog })),
    });
  });

  app.get("/api/tasks/:id/coverage-graph", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const t = await getTask(pool, id);
    if (!t) return writeErr(reply, 404, "task not found");
    if (!t.coverageEnabled) return writeJSON(reply, 200, { enabled: false, nodes: [], edges: [] });
    const assets = await listAssets(pool, { taskId: id, limit: 2000 });
    const tested = new Set(await testedAssetIds(pool, id));
    const nodes = assets.map((a) => ({
      key: String(a.id),
      kind: a.type,
      label: assetLabel(a),
      domain: a.domain ?? "",
      ip: a.ip ?? "",
      port: a.port ?? 0,
      tested: tested.has(a.id),
      in_scope: true,
      zone: "internet",
      zone_reason: "",
    }));
    return writeJSON(reply, 200, { enabled: true, nodes, edges: [] });
  });

  app.get("/api/tasks/:id/intent-assets", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const t = await getTask(pool, id);
    if (!t) return writeErr(reply, 404, "task not found");
    const assets = await listAssets(pool, { taskId: id, limit: 2000 });
    return writeJSON(reply, 200, {
      assets: assets.map((a) => ({
        id: a.id,
        type: a.type,
        label: assetLabel(a),
        created_at: a.createdAt.toISOString(),
        source: "intent_discovery",
      })),
    });
  });

  app.get("/api/tasks/:id/asset-refs", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    const assetId = pathId((req.query as { asset_id?: string }).asset_id);
    if (id === null) return writeErr(reply, 400, "invalid id");
    if (assetId === null) return writeErr(reply, 400, "asset_id required");
    const t = await getTask(pool, id);
    if (!t) return writeErr(reply, 404, "task not found");
    const nodes = await exploration(pool, t.explorationId).nodesAnchoredToAsset(assetId);
    const toRef = (n: Node) => {
      const p = (n.payload ?? {}) as Record<string, unknown>;
      return {
        id: n.id,
        kind: n.kind,
        state: n.state,
        summary: typeof p.summary === "string" ? p.summary : typeof p.text === "string" ? p.text : "",
      };
    };
    const findings = (await listFindings(pool, { taskId: id, limit: 10000 })).filter((f) =>
      f.assetIds.includes(assetId),
    );
    return writeJSON(reply, 200, {
      intents: nodes.filter((n) => n.kind === "intent").map(toRef),
      facts: nodes.filter((n) => n.kind === "fact").map(toRef),
      findings: findings.map((f) => ({ id: f.id, name: f.name, severity: f.severity })),
    });
  });
}
