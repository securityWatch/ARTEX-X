import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { AppConfig } from "../config.js";
import type { Db } from "../db/pool.js";
import { deleteTaskWithCounts, getTask, setCategory, setPaused, updateMetadata } from "../db/tasks.js";
import { getTaskLlmChain, setTaskLlmChain } from "../db/taskLlm.js";
import { exploration } from "../db/exploration.js";
import { taskDTO } from "../dto/task.js";
import { resolveTaskRoleLlm } from "../engine/taskLlm.js";
import type { Manager } from "../engine/manager.js";
import { writeErr, writeJSON } from "../http.js";

// Task metadata / control / intent-intervention / LLM-binding surface
// (mirrors server/task_metadata.go, task_control.go, intent_intervention.go,
// goals side of engine, and server.updateTaskLLMProfiles). Kept separate from
// the minimal M4 lifecycle routes in tasks.ts.

export interface TaskMetaDeps {
  pool: Db;
  manager: Manager;
  config: AppConfig;
}

function pathId(v: string | undefined): number | null {
  const n = Number.parseInt(v ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function idParam(req: FastifyRequest): number | null {
  return pathId((req.params as { id?: string }).id);
}

function num(v: unknown): number | null {
  if (v === null || v === undefined || v === "") return null;
  const n = typeof v === "number" ? v : Number(v);
  return Number.isFinite(n) ? n : null;
}

function normalizeIds(raw: unknown): number[] {
  if (!Array.isArray(raw)) return [];
  const out: number[] = [];
  const seen = new Set<number>();
  for (const v of raw) {
    const n = num(v);
    if (n !== null && n > 0 && !seen.has(n)) {
      seen.add(n);
      out.push(n);
    }
  }
  return out;
}

export function taskMetaRoutes(app: FastifyInstance, deps: TaskMetaDeps): void {
  const { pool, manager, config } = deps;

  // --- metadata ------------------------------------------------------------
  app.patch("/api/tasks/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const b = (req.body ?? {}) as Record<string, unknown>;
    const patch: Parameters<typeof updateMetadata>[2] = {};
    if (b.name !== undefined) {
      const name = String(b.name);
      if ([...name].length > 200) return writeErr(reply, 400, "name too long");
      patch.name = name;
    }
    if (b.remark !== undefined) patch.remark = String(b.remark);
    if (b.pinned !== undefined) patch.pinned = !!b.pinned;
    if (b.share_global_assets !== undefined || b.shareGlobalAssets !== undefined) {
      patch.shareGlobalAssets = !!(b.share_global_assets ?? b.shareGlobalAssets);
    }
    if (b.worker_count !== undefined || b.workerCount !== undefined) {
      const wc = num(b.worker_count ?? b.workerCount);
      if (wc === null || wc < 0 || wc > 50) return writeErr(reply, 400, "worker_count out of range");
      patch.workerCount = wc;
    }
    for (const [snake, camel, field] of [
      ["budget_tokens", "budgetTokens", "budgetTokens"],
      ["budget_turns", "budgetTurns", "budgetTurns"],
      ["intent_budget_tokens", "intentBudgetTokens", "intentBudgetTokens"],
      ["intent_budget_turns", "intentBudgetTurns", "intentBudgetTurns"],
    ] as const) {
      if (b[snake] === undefined && b[camel] === undefined) continue;
      const v = num(b[snake] ?? b[camel]);
      if (v === null || v < 0) return writeErr(reply, 400, `${snake} must be a non-negative integer`);
      patch[field] = Math.trunc(v);
    }
    if (Object.keys(patch).length === 0) return writeErr(reply, 400, "no fields to update");
    const t = await updateMetadata(pool, id, patch);
    if (!t) return writeErr(reply, 404, "task not found");
    return writeJSON(reply, 200, taskDTO(t));
  });

  app.patch("/api/tasks/:id/category", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const b = (req.body ?? {}) as Record<string, unknown>;
    const categoryId = b.category_id === null ? null : num(b.category_id ?? b.categoryId);
    const t = await setCategory(pool, id, categoryId);
    if (!t) return writeErr(reply, 404, "task not found");
    return writeJSON(reply, 200, taskDTO(t));
  });

  app.post("/api/tasks/category/batch", async (req: FastifyRequest, reply: FastifyReply) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const ids = normalizeIds(b.task_ids ?? b.taskIds);
    if (ids.length === 0) return writeErr(reply, 400, "task_ids required");
    if (ids.length > 100) return writeErr(reply, 413, "too many tasks");
    const categoryId = b.category_id === null ? null : num(b.category_id ?? b.categoryId);
    const items: Array<Record<string, unknown>> = [];
    for (const id of ids) {
      const t = await setCategory(pool, id, categoryId);
      items.push(t ? { id: String(id), ok: true } : { id: String(id), ok: false, error: "task not found" });
    }
    return writeJSON(reply, 200, { items });
  });

  // --- control -------------------------------------------------------------
  async function controlOne(id: number, action: string): Promise<Record<string, unknown>> {
    const t = await getTask(pool, id);
    if (!t) return { id: String(id), ok: false, error: "task not found" };
    if (action === "pause") {
      await setPaused(pool, id, true, "");
      if (manager.isRunning(id)) manager.pause(id);
      return { id: String(id), ok: true, status: "paused", queued: t.queued };
    }
    // resume
    await setPaused(pool, id, false, "");
    await manager.resume(id);
    return { id: String(id), ok: true, status: "running", queued: false };
  }

  app.post("/api/tasks/:id/control", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const b = (req.body ?? {}) as Record<string, unknown>;
    const action = String(b.action ?? "");
    if (action !== "pause" && action !== "resume") return writeErr(reply, 400, "bad action");
    const r = await controlOne(id, action);
    if (r.ok === false) return writeErr(reply, 404, String(r.error ?? "task not found"));
    return writeJSON(reply, 200, { id: r.id, paused: action === "pause", queued: r.queued, status: r.status });
  });

  app.post("/api/tasks/control/batch", async (req: FastifyRequest, reply: FastifyReply) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const action = String(b.action ?? "");
    if (action !== "pause" && action !== "resume") return writeErr(reply, 400, "bad action");
    const ids = normalizeIds(b.task_ids ?? b.taskIds);
    if (ids.length === 0) return writeErr(reply, 400, "task_ids required");
    if (ids.length > 100) return writeErr(reply, 400, "once最多处理 100 个任务");
    const items: Array<Record<string, unknown>> = [];
    for (const id of ids) items.push(await controlOne(id, action));
    return writeJSON(reply, 200, { items });
  });

  // --- delete --------------------------------------------------------------
  app.delete("/api/tasks/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "invalid task id");
    if (manager.isRunning(id)) return writeErr(reply, 409, "任务运行中，请先停止");
    const b = (req.body ?? {}) as Record<string, unknown>;
    const res = await deleteTaskWithCounts(pool, id, { alsoDeleteFindings: !!b.also_delete_findings });
    if (!res.deleted) return writeErr(reply, 404, "task not found");
    return writeJSON(reply, 200, {
      id: String(id),
      deleted_intents: res.deletedIntents,
      deleted_findings: res.deletedFindings,
      deleted_evidence_packages: 0,
    });
  });

  // --- intent control ------------------------------------------------------
  async function loadIntent(req: FastifyRequest, reply: FastifyReply) {
    const id = idParam(req);
    const iid = pathId((req.params as { iid?: string }).iid);
    if (id === null || iid === null) {
      writeErr(reply, 400, "invalid id");
      return null;
    }
    const t = await getTask(pool, id);
    if (!t) {
      writeErr(reply, 404, "task not found");
      return null;
    }
    const store = exploration(pool, t.explorationId);
    const node = await store.getNode(iid);
    if (!node || node.kind !== "intent") {
      writeErr(reply, 404, "意图不存在");
      return null;
    }
    return { t, store, iid };
  }

  app.post("/api/tasks/:id/intents/:iid/control", async (req: FastifyRequest, reply: FastifyReply) => {
    const ctx = await loadIntent(req, reply);
    if (!ctx) return;
    const b = (req.body ?? {}) as Record<string, unknown>;
    const action = String(b.action ?? "");
    if (action === "pause") {
      await ctx.store.setIntentState(ctx.iid, "paused");
      return writeJSON(reply, 200, { id: ctx.iid, state: "paused" });
    }
    if (action === "resume") {
      await ctx.store.setIntentState(ctx.iid, "open");
      return writeJSON(reply, 200, { id: ctx.iid, state: "open" });
    }
    if (action === "cancel") {
      const reason = String(b.reason ?? "").trim();
      if (reason === "") return writeErr(reply, 400, "cancel 需要提供 reason");
      const mode = String(b.mode ?? "soft");
      if (mode === "hard") {
        await ctx.store.deleteNode(ctx.iid);
      } else {
        try {
          await ctx.store.softDeleteIntent(ctx.iid, reason);
        } catch (err) {
          return writeErr(reply, 409, (err as Error).message);
        }
      }
      return writeJSON(reply, 200, { id: ctx.iid, state: "deleted", deleted: { deleted_nodes: 1, deleted_edges: 0 } });
    }
    return writeErr(reply, 400, "bad action");
  });

  app.post("/api/tasks/:id/intents/:iid/rerun", async (req: FastifyRequest, reply: FastifyReply) => {
    const ctx = await loadIntent(req, reply);
    if (!ctx) return;
    const ok = await ctx.store.reopenIntent(ctx.iid);
    if (!ok) return writeErr(reply, 409, "意图状态不可重跑");
    return writeJSON(reply, 200, { id: String(ctx.t.id), reopened: ctx.iid, queued: false });
  });

  app.post("/api/tasks/:id/intents/rerun-blocked", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const t = await getTask(pool, id);
    if (!t) return writeErr(reply, 404, "task not found");
    const n = await exploration(pool, t.explorationId).reopenBlockedIntents();
    return writeJSON(reply, 200, { id: String(id), reopened: n, queued: false });
  });

  app.post("/api/tasks/:id/intents/:iid/messages", async (req: FastifyRequest, reply: FastifyReply) => {
    const ctx = await loadIntent(req, reply);
    if (!ctx) return;
    const b = (req.body ?? {}) as Record<string, unknown>;
    const message = String(b.message ?? "").trim();
    if (message === "") return writeErr(reply, 400, "message 不能为空");
    if ([...message].length > 4000) return writeErr(reply, 400, "message too long");
    // Message injection into a paused worker channel is wired to the engine in a
    // later milestone; accept and record the contract shape for now.
    return writeJSON(reply, 200, { id: ctx.iid, state: "paused", accepted: true, request_id: String(b.request_id ?? "") });
  });

  // --- LLM binding ---------------------------------------------------------
  app.put("/api/tasks/:id/llm", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const t = await getTask(pool, id);
    if (!t) return writeErr(reply, 404, "task not found");
    const b = (req.body ?? {}) as Record<string, unknown>;
    const ids = normalizeIds(b.llm_profile_ids ?? b.llmProfileIds);
    const active = num(b.active_llm_profile_id ?? b.activeLlmProfileId);
    await setTaskLlmChain(pool, id, ids, active);
    const chain = await getTaskLlmChain(pool, id);
    return writeJSON(reply, 200, {
      id: String(id),
      llm_profile_ids: chain.map((c) => c.profileId),
      active_llm_profile_id: active ?? (chain[0]?.profileId ?? null),
      llm_failover_state: "ready",
      reopened_intents: 0,
    });
  });

  app.get("/api/tasks/:id/llm/resolution", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = idParam(req);
    if (id === null) return writeErr(reply, 400, "invalid id");
    const t = await getTask(pool, id);
    if (!t) return writeErr(reply, 404, "task not found");
    // Per-role precedence: agent binding → task chain → global profile → env config,
    // matching how the engine actually picks a provider (server/task_resolution.go).
    const [mainagent, planner, worker] = await Promise.all([
      resolveTaskRoleLlm(pool, config, t, "mainagent"),
      resolveTaskRoleLlm(pool, config, t, "planner"),
      resolveTaskRoleLlm(pool, config, t, "worker"),
    ]);
    return writeJSON(reply, 200, { mainagent, planner, worker });
  });
}
