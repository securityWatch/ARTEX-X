import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import {
  exploration,
  tokenResultTotal,
  tokenStatsBySession,
  tokenStatsByWorker,
  type NodesPageFilter,
} from "../db/exploration.js";
import {
  countFindingsFiltered,
  deleteFinding,
  deleteFindingsByIDs,
  deleteFindingsFiltered,
  findingStatsFull,
  getFinding,
  listFindingGroups,
  listFindings,
  updateFindingFields,
  type FindingFilter,
  type FindingPatch,
  type ListFindingsFilter,
} from "../db/findings.js";
import { assetsByIds, type Asset } from "../db/assets.js";
import { buildFindingAssetTree } from "../db/findingAssets.js";
import { getTask, taskVisibleIds } from "../db/tasks.js";
import { activityDTO } from "../dto/activity.js";
import { edgeDTOs, taskNodeDTO, taskNodeDTOs } from "../dto/exploration.js";
import { findingAssetDTOs, findingFromDB, type FindingAssetDTO } from "../dto/finding.js";
import { queryInt, queryStr, writeErr, writeJSON } from "../http.js";
import { resolveTask } from "./resolveTask.js";

// Exploration / findings REST surface (mirrors server/server.go): frontier, the
// whole task graph, the paged 播报板 node board, intent history, the standalone
// findings table (list/stats/detail/patch/delete), plus activity/main-session/
// token read endpoints. Cross-task inheritance + finding cases/retests/report
// land in later milestones.

export interface ExplorationRoutesDeps {
  pool: Db;
}

const VALID_STATUS = new Set([
  "pending",
  "in_progress",
  "confirmed",
  "resolved",
  "fixed",
  "false_positive",
  "ignored",
  "duplicate",
  "risk_accepted",
]);
const VALID_SEVERITY = new Set(["critical", "high", "medium", "low"]);

function idParam(req: FastifyRequest): number | null {
  const p = req.params as { id?: string };
  const n = Number.parseInt(p.id ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function csvValues(s: string): string[] {
  const out: string[] = [];
  for (const part of s.split(",")) {
    const v = part.trim();
    if (v !== "") out.push(v);
  }
  return out;
}

function normFilter(v: string): string {
  return v === "all" ? "" : v;
}

function posInt(raw: string): number | undefined {
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n > 0 ? n : undefined;
}

/** Builds a findings filter from list/delete query params (no pagination). */
function findingFilterFromQuery(req: FastifyRequest): ListFindingsFilter {
  const f: ListFindingsFilter = {};
  const taskId = posInt(queryStr(req, "task_id"));
  if (taskId !== undefined) f.taskId = taskId;
  const sev = normFilter(queryStr(req, "severity"));
  if (sev) f.severity = sev;
  const status = normFilter(queryStr(req, "status"));
  if (status) f.status = status;
  const q = queryStr(req, "q");
  if (q) f.q = q;
  return f;
}

/** Builds the richer global findings filter from query params (mirrors
 * findingFilterFromQuery in findings_groups.go; task_id kept as a string so the
 * `__unassigned__` sentinel is expressible). */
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

/** Loads asset rows by id into a map for finding label rendering. */
async function resolveAssetMap(pool: Db, ids: number[]): Promise<Map<number, Asset>> {
  const uniq = [...new Set(ids.filter((n) => n > 0))];
  const map = new Map<number, Asset>();
  if (uniq.length === 0) return map;
  for (const a of await assetsByIds(pool, uniq)) map.set(a.id, a);
  return map;
}

export function explorationRoutes(app: FastifyInstance, deps: ExplorationRoutesDeps): void {
  const { pool } = deps;

  // --- graph / frontier -----------------------------------------------------

  app.get("/api/exploration/frontier", async (req: FastifyRequest, reply: FastifyReply) => {
    const task = await resolveTask(pool, queryStr(req, "task"));
    if (!task) return writeJSON(reply, 200, []);
    const store = exploration(pool, task.explorationId);
    const fr = await store.frontier(queryInt(req, "limit", 100));
    return writeJSON(reply, 200, taskNodeDTOs(fr));
  });

  app.get("/api/exploration/graph", async (req: FastifyRequest, reply: FastifyReply) => {
    const task = await resolveTask(pool, queryStr(req, "task"));
    if (!task) return writeJSON(reply, 200, { nodes: [], edges: [] });
    const store = exploration(pool, task.explorationId);
    const [nodes, edges] = await Promise.all([store.nodes(2000), store.edges(5000)]);
    return writeJSON(reply, 200, { nodes: taskNodeDTOs(nodes), edges: edgeDTOs(edges) });
  });

  app.get("/api/exploration/nodes", async (req: FastifyRequest, reply: FastifyReply) => {
    const page = queryInt(req, "page", 1);
    const size = queryInt(req, "size", 20);
    const task = await resolveTask(pool, queryStr(req, "task"));
    if (!task) {
      return writeJSON(reply, 200, { items: [], total: 0, page, size, edges: [], refs: {}, assets: {} });
    }
    const store = exploration(pool, task.explorationId);
    const filter: NodesPageFilter = {
      kinds: csvValues(queryStr(req, "kind")),
      states: csvValues(queryStr(req, "state")),
      q: queryStr(req, "q"),
      order: queryStr(req, "order") === "asc" ? "asc" : "desc",
      page,
      size,
    };
    const { items, total } = await store.nodesPage(filter);
    const ids = items.map((n) => n.id);
    const onPage = new Set(ids);
    const edges = await store.edgesTouching(ids);
    const neighbourSet = new Set<number>();
    for (const e of edges) {
      if (!onPage.has(e.srcId)) neighbourSet.add(e.srcId);
      if (!onPage.has(e.dstId)) neighbourSet.add(e.dstId);
    }
    const neighbourIds = [...neighbourSet];
    const neighbours = await store.nodesByIDs(neighbourIds);
    const refs: Record<string, ReturnType<typeof taskNodeDTO>> = {};
    for (const n of neighbours) refs[String(n.id)] = taskNodeDTO(n);

    const anchors = await store.nodeAssets([...ids, ...neighbourIds]);
    const assetMap = await resolveAssetMap(pool, Object.values(anchors).flat());
    const assets: Record<string, FindingAssetDTO[]> = {};
    for (const [nodeId, aids] of Object.entries(anchors)) {
      const dtos = findingAssetDTOs(aids, assetMap);
      if (dtos.length > 0) assets[nodeId] = dtos;
    }
    return writeJSON(reply, 200, {
      items: taskNodeDTOs(items),
      total,
      page,
      size,
      edges: edgeDTOs(edges),
      refs,
      assets,
    });
  });

  app.get("/api/exploration/intents", async (req: FastifyRequest, reply: FastifyReply) => {
    const task = await resolveTask(pool, queryStr(req, "task"));
    if (!task) return writeJSON(reply, 200, []);
    const store = exploration(pool, task.explorationId);
    const limit = Math.min(queryInt(req, "limit", 300), 500);
    const paged = queryStr(req, "before") !== "" || queryStr(req, "page") !== "";
    if (!paged) {
      const nodes = await store.listByKind("intent", limit);
      return writeJSON(reply, 200, taskNodeDTOs(nodes));
    }
    const { items, hasMore } = await store.listByKindPage("intent", queryInt(req, "before", 0), limit);
    return writeJSON(reply, 200, { items: taskNodeDTOs(items), has_more: hasMore });
  });

  // --- findings -------------------------------------------------------------

  app.get("/api/exploration/findings", async (req: FastifyRequest, reply: FastifyReply) => {
    const taskRaw = queryStr(req, "task");
    if (taskRaw === "") {
      const paged = queryStr(req, "page") !== "" || queryStr(req, "limit") !== "";
      if (!paged) {
        const fs = await listFindings(pool, { limit: 500 });
        const assetMap = await resolveAssetMap(pool, fs.flatMap((f) => f.assetIds));
        return writeJSON(reply, 200, fs.map((f) => findingFromDB(f, assetMap)));
      }
      const page = Math.max(queryInt(req, "page", 1), 1);
      const limit = Math.min(Math.max(queryInt(req, "limit", 20), 1), 200);
      const base = findingFilterFromQuery(req);
      const [fs, total] = await Promise.all([
        listFindings(pool, { ...base, limit, offset: (page - 1) * limit }),
        countFindingsFiltered(pool, base),
      ]);
      const assetMap = await resolveAssetMap(pool, fs.flatMap((f) => f.assetIds));
      return writeJSON(reply, 200, {
        items: fs.map((f) => findingFromDB(f, assetMap)),
        total,
        page,
        page_size: limit,
      });
    }
    const task = await resolveTask(pool, taskRaw);
    if (!task) return writeJSON(reply, 200, []);
    const includeDescendants = queryStr(req, "include_descendants") === "1";
    const taskIds = await taskVisibleIds(pool, task, includeDescendants);
    const fs = await listFindings(pool, { taskIds, limit: 1000 });
    const assetMap = await resolveAssetMap(pool, fs.flatMap((f) => f.assetIds));
    return writeJSON(reply, 200, fs.map((f) => findingFromDB(f, assetMap)));
  });

  app.get("/api/exploration/findings/stats", async (req: FastifyRequest, reply: FastifyReply) => {
    const stats = await findingStatsFull(pool, globalFindingFilterFromQuery(req));
    return writeJSON(reply, 200, stats);
  });

  // GET /api/exploration/findings/groups → {items, total, finding_total, page, page_size}
  // The global findings view's task-group page (mirrors findings_groups.go
  // findingGroups). Task status is the DB-derived queued/paused/done status;
  // the reference's live-engine overlay is not needed since status is persisted.
  app.get("/api/exploration/findings/groups", async (req: FastifyRequest, reply: FastifyReply) => {
    const rawPage = queryInt(req, "page", 1);
    const page = rawPage <= 0 ? 1 : rawPage;
    const rawLimit = queryInt(req, "limit", 10);
    const limit = rawLimit <= 0 ? 10 : Math.min(rawLimit, 100);
    const { groups, groupTotal, findingTotal } = await listFindingGroups(
      pool,
      globalFindingFilterFromQuery(req),
      page,
      limit,
    );
    return writeJSON(reply, 200, {
      items: groups,
      total: groupTotal,
      finding_total: findingTotal,
      page,
      page_size: limit,
    });
  });

  // GET /api/exploration/findings/asset-tree → {nodes, finding_total, truncated, dropped_kinds?}
  // The「按资产」view's left-hand tree: every asset carrying a matching finding
  // plus the ancestors needed to place it, with subtree-aggregated counts
  // (mirrors findings_groups.go findingAssetTree / BuildFindingAssetTree).
  app.get("/api/exploration/findings/asset-tree", async (req: FastifyRequest, reply: FastifyReply) => {
    const tree = await buildFindingAssetTree(pool, globalFindingFilterFromQuery(req));
    return writeJSON(reply, 200, tree);
  });

  app.get("/api/exploration/findings/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "bad finding id");
    const f = await getFinding(pool, id);
    if (!f) return writeErr(reply, 404, "finding not found");
    const assetMap = await resolveAssetMap(pool, f.assetIds);
    return writeJSON(reply, 200, findingFromDB(f, assetMap));
  });

  // GET /api/exploration/findings/:id/lineage → {nodes, edges}
  // The exploration sub-DAG from the task root to this finding's node (node +
  // ancestors + edges among them). Empty when the finding has no node/task.
  app.get("/api/exploration/findings/:id/lineage", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "bad finding id");
    const f = await getFinding(pool, id);
    if (!f) return writeErr(reply, 404, "finding not found");
    if (f.nodeId === null || f.taskId === null) return writeJSON(reply, 200, { nodes: [], edges: [] });
    const task = await getTask(pool, f.taskId);
    if (!task) return writeJSON(reply, 200, { nodes: [], edges: [] });
    const { nodes, edges } = await exploration(pool, task.explorationId).findingLineage(f.nodeId);
    return writeJSON(reply, 200, { nodes: taskNodeDTOs(nodes), edges: edgeDTOs(edges) });
  });

  app.patch("/api/exploration/findings/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "bad finding id");
    const body = (req.body ?? {}) as Record<string, unknown>;
    const patch: FindingPatch = {};
    if (body.status !== undefined) {
      const s = String(body.status);
      if (!VALID_STATUS.has(s)) return writeErr(reply, 400, "bad status: " + s);
      patch.status = s;
    }
    if (body.severity !== undefined) {
      const s = String(body.severity);
      if (!VALID_SEVERITY.has(s)) return writeErr(reply, 400, "bad severity: " + s);
      patch.severity = s;
    }
    if (body.name !== undefined) patch.name = String(body.name).trim();
    if (body.vulnclass !== undefined) patch.vulnclass = String(body.vulnclass).trim();
    if (patch.status === undefined && patch.severity === undefined && patch.name === undefined && patch.vulnclass === undefined) {
      return writeErr(reply, 400, "nothing to update: provide status/severity/name/vulnclass");
    }
    if (!(await getFinding(pool, id))) return writeErr(reply, 404, "finding not found");
    await updateFindingFields(pool, id, patch);
    const f = await getFinding(pool, id);
    if (!f) return writeErr(reply, 404, "finding not found");
    const assetMap = await resolveAssetMap(pool, f.assetIds);
    return writeJSON(reply, 200, findingFromDB(f, assetMap));
  });

  app.delete("/api/exploration/findings/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "bad finding id");
    const ok = await deleteFinding(pool, id);
    if (!ok) return writeErr(reply, 404, "finding not found");
    return writeJSON(reply, 200, { deleted: true, id });
  });

  app.delete("/api/exploration/findings", async (req: FastifyRequest, reply: FastifyReply) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    const scope = (typeof body.scope === "string" ? body.scope : queryStr(req, "scope")).trim();
    let deleted = 0;
    if (scope === "all") {
      deleted = await deleteFindingsFiltered(pool, {});
    } else if (scope === "filtered") {
      let filter: ListFindingsFilter;
      if (body.filters && typeof body.filters === "object") {
        const f = body.filters as Record<string, unknown>;
        filter = {};
        const taskId = posInt(String(f.task_id ?? ""));
        if (taskId !== undefined) filter.taskId = taskId;
        const sev = normFilter(String(f.severity ?? ""));
        if (sev) filter.severity = sev;
        const status = normFilter(String(f.status ?? ""));
        if (status) filter.status = status;
        if (typeof f.q === "string" && f.q !== "") filter.q = f.q;
      } else {
        filter = findingFilterFromQuery(req);
      }
      deleted = await deleteFindingsFiltered(pool, filter);
    } else if (scope === "selected") {
      const ids: number[] = [];
      if (Array.isArray(body.ids)) {
        for (const raw of body.ids) {
          const n = typeof raw === "number" ? raw : Number.parseInt(String(raw), 10);
          if (!Number.isFinite(n) || n <= 0) return writeErr(reply, 400, "bad finding id");
          ids.push(n);
        }
      } else {
        for (const part of queryStr(req, "ids").split(",")) {
          const t = part.trim();
          if (t === "") continue;
          const n = Number.parseInt(t, 10);
          if (!Number.isFinite(n) || n <= 0) return writeErr(reply, 400, "bad finding id: " + part);
          ids.push(n);
        }
      }
      if (ids.length === 0) return writeErr(reply, 400, "no findings selected");
      deleted = await deleteFindingsByIDs(pool, ids);
    } else {
      return writeErr(reply, 400, "bad scope: " + scope);
    }
    return writeJSON(reply, 200, { deleted });
  });

  // --- activity / sessions / tokens ----------------------------------------

  app.get("/api/exploration/activity", async (req: FastifyRequest, reply: FastifyReply) => {
    const task = await resolveTask(pool, queryStr(req, "task"));
    if (!task) return writeJSON(reply, 200, []);
    const store = exploration(pool, task.explorationId);
    const intent = posInt(queryStr(req, "intent")) ?? null;
    const { rows } = await store.activityList(intent, queryInt(req, "since", 0), queryInt(req, "limit", 200));
    return writeJSON(reply, 200, rows.map(activityDTO));
  });

  app.get("/api/exploration/activity/history", async (req: FastifyRequest, reply: FastifyReply) => {
    const task = await resolveTask(pool, queryStr(req, "task"));
    if (!task) return writeJSON(reply, 200, []);
    const store = exploration(pool, task.explorationId);
    const intent = posInt(queryStr(req, "intent")) ?? null;
    const { rows } = await store.activityList(intent, 0, 500);
    return writeJSON(reply, 200, rows.map(activityDTO));
  });

  app.get("/api/exploration/activity/:seq", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "bad seq");
    const task = await resolveTask(pool, queryStr(req, "task"));
    if (!task) return writeErr(reply, 404, "task not found");
    const store = exploration(pool, task.explorationId);
    const a = await store.getActivity(id);
    if (!a) return writeErr(reply, 404, "activity not found");
    return writeJSON(reply, 200, activityDTO(a));
  });

  app.get("/api/exploration/main-sessions", async (req: FastifyRequest, reply: FastifyReply) => {
    const task = await resolveTask(pool, queryStr(req, "task"));
    if (!task) return writeJSON(reply, 200, []);
    const store = exploration(pool, task.explorationId);
    const rows = await store.listMainSessions();
    return writeJSON(reply, 200, rows.map((s) => ({ seq: s.seq, ts: s.createdAt.toISOString() })));
  });

  app.post("/api/exploration/main-session/new", async (req: FastifyRequest, reply: FastifyReply) => {
    const task = await resolveTask(pool, queryStr(req, "task"));
    if (!task) return writeErr(reply, 404, "task not found");
    const store = exploration(pool, task.explorationId);
    const s = await store.newMainSession();
    return writeJSON(reply, 200, { seq: s.seq, ts: s.createdAt.toISOString() });
  });

  app.get("/api/exploration/tokens", async (req: FastifyRequest, reply: FastifyReply) => {
    // Mirror server.go s.tokenStats: {workers, sessions, total} from kind='result'
    // activity rows. No ?task → aggregate across all explorations (the dashboard's
    // global token card); an explicit but unresolved task → empty totals.
    const raw = queryStr(req, "task");
    let expId: number | null = null;
    if (raw !== "") {
      const task = await resolveTask(pool, raw);
      if (!task) {
        return writeJSON(reply, 200, {
          workers: [],
          sessions: [],
          total: { input_tokens: 0, output_tokens: 0, cache_read_tokens: 0, cache_write_tokens: 0 },
        });
      }
      expId = task.explorationId;
    }
    const [workers, sessions, total] = await Promise.all([
      tokenStatsByWorker(pool, expId),
      tokenStatsBySession(pool, expId),
      tokenResultTotal(pool, expId),
    ]);
    return writeJSON(reply, 200, { workers, sessions, total });
  });
}
