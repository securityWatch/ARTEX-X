import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import { queryOne, type Queryable } from "../db/query.js";
import {
  getIntelligence,
  listIntelligence,
  retryCredentialJob,
  updateIntelligenceStatus,
  SETTING_CREDENTIAL_AGENT,
  SETTING_TASK_INTELLIGENCE,
  type Intelligence,
  type IntelligenceFilter,
} from "../db/intelligence.js";
import { getBool } from "../db/settings.js";
import type { Traffic } from "../subsystems/traffic/store.js";
import { queryInt, queryStr, writeErr, writeJSON } from "../http.js";

// Task/asset intelligence REST (mirrors server/intelligence.go + credentials.go).
// Reads, status flips, credential retry, and credential→traffic detail.

interface IntelligenceDeps {
  pool: Db;
  // Lazily-opened traffic store; null/undefined disables live traffic detail.
  traffic?: () => Traffic | null;
}

// Credential traffic binding (mirrors db.CredentialTraffic) — verified references
// and bounded excerpts, not full packet snapshots.
interface CredentialTrafficRef {
  id: string;
  url: string;
  method: string;
  status: number;
  side: string;
  excerpt: string;
  accounts: number[];
}

interface CredentialAnalysis {
  state?: string;
  traffic?: CredentialTrafficRef[];
  [k: string]: unknown;
}

function credentialAnalysis(item: Intelligence): CredentialAnalysis | null {
  const c = item.credentials;
  if (c === null || c === undefined || typeof c !== "object") return null;
  return c as CredentialAnalysis;
}

type Resolved = { filter: IntelligenceFilter } | { status: number; msg: string };

async function resolveFilter(req: FastifyRequest, pool: Queryable, assetScope: boolean): Promise<Resolved> {
  const raw = String((req.params as { id?: string }).id ?? "");
  const id = Number.parseInt(raw, 10);
  if (Number.isNaN(id) || id <= 0) return { status: 400, msg: "无效 ID" };

  const filter: IntelligenceFilter = assetScope ? { assetId: id } : { taskId: id };
  const existsRow = assetScope
    ? await queryOne<{ ok: boolean }>(pool, `SELECT EXISTS(SELECT 1 FROM assets WHERE id=$1) AS ok`, [id])
    : await queryOne<{ ok: boolean }>(pool, `SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL) AS ok`, [id]);
  if (!existsRow?.ok) return { status: 404, msg: "任务或资产不存在" };

  filter.kind = queryStr(req, "kind");
  filter.status = queryStr(req, "status");
  filter.query = queryStr(req, "q");
  filter.limit = queryInt(req, "limit", 0);
  filter.offset = queryInt(req, "offset", 0);
  if ((filter.query ?? "").length > 500) return { status: 400, msg: "搜索关键词过长" };
  return { filter };
}

function present(reply: FastifyReply, body: unknown): void {
  reply.header("Cache-Control", "no-store");
  writeJSON(reply, 200, body);
}

async function handleList(req: FastifyRequest, reply: FastifyReply, pool: Queryable, assetScope: boolean): Promise<void> {
  const r = await resolveFilter(req, pool, assetScope);
  if ("status" in r) {
    writeErr(reply, r.status, r.msg);
    return;
  }
  present(reply, await listIntelligence(pool, r.filter));
}

async function handleGet(req: FastifyRequest, reply: FastifyReply, pool: Queryable, assetScope: boolean): Promise<void> {
  const r = await resolveFilter(req, pool, assetScope);
  if ("status" in r) {
    writeErr(reply, r.status, r.msg);
    return;
  }
  const raw = String((req.params as { intelID?: string }).intelID ?? "");
  const intelId = Number.parseInt(raw, 10);
  if (Number.isNaN(intelId)) {
    writeErr(reply, 400, "无效情报 ID");
    return;
  }
  const item = await getIntelligence(pool, intelId);
  if (!item) {
    writeErr(reply, 404, "情报不存在或不属于当前范围");
    return;
  }
  if (assetScope) {
    const wanted = r.filter.assetId ?? 0;
    if (!item.asset_ids.includes(wanted)) {
      writeErr(reply, 404, "情报不存在或不属于当前范围");
      return;
    }
  } else {
    const taskId = r.filter.taskId ?? 0;
    const access = await queryOne<{ ok: boolean }>(
      pool,
      `SELECT $1::bigint=$2::bigint OR EXISTS(SELECT 1 FROM task_relations WHERE task_id=$1 AND source_task_id=$2) AS ok`,
      [taskId, item.task_id],
    );
    if (!access?.ok) {
      writeErr(reply, 404, "情报不存在或不属于当前范围");
      return;
    }
    item.inherited = item.task_id !== taskId;
  }
  present(reply, item);
}

async function handlePatch(req: FastifyRequest, reply: FastifyReply, pool: Queryable): Promise<void> {
  const params = req.params as { id?: string; intelID?: string };
  const taskId = Number.parseInt(String(params.id ?? ""), 10);
  if (Number.isNaN(taskId)) {
    writeErr(reply, 400, "无效任务 ID");
    return;
  }
  const intelId = Number.parseInt(String(params.intelID ?? ""), 10);
  if (Number.isNaN(intelId)) {
    writeErr(reply, 400, "无效情报 ID");
    return;
  }
  const body = req.body;
  if (body === null || body === undefined || typeof body !== "object" || Array.isArray(body)) {
    writeErr(reply, 400, "无效请求");
    return;
  }
  const status = typeof (body as Record<string, unknown>).status === "string" ? (body as { status: string }).status : "";

  const result = await updateIntelligenceStatus(pool, taskId, intelId, status);
  if (result === "notfound") {
    writeErr(reply, 404, "情报不存在或不属于当前范围");
    return;
  }
  if (result === "invalid") {
    writeErr(reply, 400, "invalid intelligence: 状态无效");
    return;
  }
  writeJSON(reply, 200, { updated: true });
}

// POST /api/tasks/:id/intelligence/:intelID/credentials/retry — re-queue the
// credential analysis job. Both feature switches must be on (mirrors
// server/credentials.go retryCredentials).
async function handleCredentialRetry(req: FastifyRequest, reply: FastifyReply, pool: Queryable): Promise<void> {
  const taskOn = await getBool(pool, SETTING_TASK_INTELLIGENCE, false);
  const agentOn = taskOn && (await getBool(pool, SETTING_CREDENTIAL_AGENT, false));
  if (!agentOn) {
    writeErr(reply, 409, "请先开启 Agent 开关");
    return;
  }
  const params = req.params as { id?: string; intelID?: string };
  const taskId = Number.parseInt(String(params.id ?? ""), 10);
  if (Number.isNaN(taskId)) {
    writeErr(reply, 400, "无效任务 ID");
    return;
  }
  const intelId = Number.parseInt(String(params.intelID ?? ""), 10);
  if (Number.isNaN(intelId)) {
    writeErr(reply, 400, "无效情报 ID");
    return;
  }
  const item = await getIntelligence(pool, intelId);
  if (!item || item.task_id !== taskId || item.kind !== "credential") {
    writeErr(reply, 404, "情报不存在或不属于当前范围");
    return;
  }
  if (credentialAnalysis(item)?.state === "processing") {
    writeErr(reply, 409, "该凭据正在整理，请稍后再试");
    return;
  }
  const result = await retryCredentialJob(pool, taskId, intelId);
  if (result === "notfound") {
    writeErr(reply, 404, "情报不存在或不属于当前范围");
    return;
  }
  writeJSON(reply, 202, { queued: true });
}

// GET /api/{tasks|assets}/:id/intelligence/:intelID/traffic/:trafficID — return a
// bound credential traffic reference plus a live excerpt when the original
// capture still exists (mirrors server/credentials.go credentialTrafficDetail).
async function handleCredentialTraffic(
  req: FastifyRequest,
  reply: FastifyReply,
  pool: Queryable,
  traffic: () => Traffic | null,
  assetScope: boolean,
): Promise<void> {
  const r = await resolveFilter(req, pool, assetScope);
  if ("status" in r) {
    writeErr(reply, r.status, r.msg);
    return;
  }
  const params = req.params as { intelID?: string; trafficID?: string };
  const intelId = Number.parseInt(String(params.intelID ?? ""), 10);
  if (Number.isNaN(intelId)) {
    writeErr(reply, 400, "无效情报 ID");
    return;
  }
  const item = await getIntelligence(pool, intelId);
  if (!item) {
    writeErr(reply, 404, "情报不存在或不属于当前范围");
    return;
  }

  let allowed = false;
  if (assetScope) {
    allowed = item.asset_ids.includes(r.filter.assetId ?? 0);
  } else {
    const access = await queryOne<{ ok: boolean }>(
      pool,
      `SELECT $1::bigint=$2::bigint OR EXISTS(SELECT 1 FROM task_relations WHERE task_id=$1 AND source_task_id=$2) AS ok`,
      [r.filter.taskId ?? 0, item.task_id],
    );
    allowed = access?.ok === true;
  }
  const analysis = credentialAnalysis(item);
  if (!allowed || !analysis) {
    writeErr(reply, 404, "情报不存在或不属于当前范围");
    return;
  }

  const wanted = String(params.trafficID ?? "");
  const ref = (analysis.traffic ?? []).find((t) => t.id === wanted);
  if (!ref) {
    writeErr(reply, 404, "情报不存在或不属于当前范围");
    return;
  }

  reply.header("Cache-Control", "no-store");
  const store = traffic();
  if (!store) {
    writeJSON(reply, 200, { reference: ref, unavailable: true });
    return;
  }
  try {
    const { req: rawReq, resp: rawResp } = store.get(ref.id);
    writeJSON(reply, 200, { reference: ref, req: rawReq, resp: rawResp, unavailable: false });
  } catch {
    writeJSON(reply, 200, { reference: ref, unavailable: true });
  }
}

export function intelligenceRoutes(app: FastifyInstance, deps: IntelligenceDeps): void {
  const { pool } = deps;
  const traffic = deps.traffic ?? (() => null);

  app.get("/api/tasks/:id/intelligence", (req, reply) => handleList(req, reply, pool, false));
  app.get("/api/tasks/:id/intelligence/:intelID", (req, reply) => handleGet(req, reply, pool, false));
  app.patch("/api/tasks/:id/intelligence/:intelID", (req, reply) => handlePatch(req, reply, pool));
  app.post("/api/tasks/:id/intelligence/:intelID/credentials/retry", (req, reply) => handleCredentialRetry(req, reply, pool));
  app.get("/api/tasks/:id/intelligence/:intelID/traffic/:trafficID", (req, reply) =>
    handleCredentialTraffic(req, reply, pool, traffic, false),
  );

  app.get("/api/assets/:id/intelligence", (req, reply) => handleList(req, reply, pool, true));
  app.get("/api/assets/:id/intelligence/:intelID", (req, reply) => handleGet(req, reply, pool, true));
  app.get("/api/assets/:id/intelligence/:intelID/traffic/:trafficID", (req, reply) =>
    handleCredentialTraffic(req, reply, pool, traffic, true),
  );
}
