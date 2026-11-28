import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import { getTask } from "../db/tasks.js";
import {
  attachAssetsToTask,
  detachAssetFromTask,
  registerTaskAssetScopes,
  TaskAssetError,
  type TaskAssetScopeInput,
} from "../db/assets.js";
import { writeErr, writeJSON } from "../http.js";

// Manual task-asset association surface (mirrors server/task_assets.go):
//   POST   /api/tasks/:id/assets            — attach existing assets or register scope
//   DELETE /api/tasks/:id/assets/:assetID   — detach one asset from the task
// `GET /intent-assets` already lives in taskScopeGoals; this module covers the
// operator-authored attach/detach pair used by the "测试资产" page.

export interface TaskAssetsDeps {
  pool: Db;
}

function pathId(v: string | undefined): number | null {
  const n = Number.parseInt(v ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

/** Maps a typed TaskAssetError to its HTTP status; anything else is a 500. */
function writeTaskAssetError(reply: FastifyReply, err: unknown): void {
  if (err instanceof TaskAssetError) {
    if (err.kind === "invalid") return writeErr(reply, 400, err.message);
    if (err.kind === "task_not_found" || err.kind === "asset_not_found") return writeErr(reply, 404, err.message);
  }
  return writeErr(reply, 500, err instanceof Error ? err.message : String(err));
}

/** Normalises the scope body which accepts both {kind,value} objects and bare strings. */
function parseScopeItems(raw: unknown): TaskAssetScopeInput[] | null {
  if (!Array.isArray(raw)) return null;
  const out: TaskAssetScopeInput[] = [];
  for (const item of raw) {
    if (typeof item === "string") {
      out.push({ value: item });
      continue;
    }
    if (item && typeof item === "object" && !Array.isArray(item)) {
      const o = item as Record<string, unknown>;
      out.push({ kind: typeof o.kind === "string" ? o.kind : undefined, value: typeof o.value === "string" ? o.value : "" });
      continue;
    }
    return null;
  }
  return out;
}

export function taskAssetsRoutes(app: FastifyInstance, deps: TaskAssetsDeps): void {
  const { pool } = deps;

  app.post("/api/tasks/:id/assets", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = pathId((req.params as { id?: string }).id);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const t = await getTask(pool, id);
    if (!t) return writeErr(reply, 404, "task not found");

    const body = (req.body ?? {}) as Record<string, unknown>;
    const assetIdsRaw = Array.isArray(body.asset_ids) ? body.asset_ids : [];
    const sourceSummary = typeof body.source_summary === "string" ? body.source_summary : "";
    let scope: TaskAssetScopeInput[] | null = null;
    if (body.scope !== undefined && body.scope !== null) {
      scope = parseScopeItems(body.scope);
      if (scope === null) return writeErr(reply, 400, "invalid scope");
    }
    if (scope !== null && assetIdsRaw.length > 0) {
      return writeErr(reply, 400, "scope 与 asset_ids 不能同时提交");
    }
    try {
      const mutation =
        scope !== null
          ? await registerTaskAssetScopes(pool, id, scope)
          : await attachAssetsToTask(pool, id, assetIdsRaw, sourceSummary);
      return writeJSON(reply, 200, mutation);
    } catch (err) {
      return writeTaskAssetError(reply, err);
    }
  });

  app.delete("/api/tasks/:id/assets/:assetID", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = pathId((req.params as { id?: string }).id);
    const assetId = pathId((req.params as { assetID?: string }).assetID);
    if (id === null) return writeErr(reply, 400, "invalid id");
    if (assetId === null) return writeErr(reply, 400, "bad asset id");
    const t = await getTask(pool, id);
    if (!t) return writeErr(reply, 404, "task not found");
    try {
      const detached = await detachAssetFromTask(pool, id, assetId);
      if (!detached) return writeErr(reply, 404, "asset is not associated with this task");
      return writeJSON(reply, 200, { detached: assetId });
    } catch (err) {
      return writeTaskAssetError(reply, err);
    }
  });
}
