import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import { exploration } from "../db/exploration.js";
import type { Broadcaster } from "../streaming/broadcaster.js";
import { activityDTO } from "../dto/activity.js";
import { queryInt, queryStr, startSSE, writeErr } from "../http.js";
import { resolveTask } from "./resolveTask.js";

// GET /api/exploration/activity/stream — live SSE tail of a task's activity
// (mirrors server/server.go streamActivity). Replays history after the cursor,
// then pushes each newly published activity. ?intent=<id> scopes to one worker.

interface ActivityDeps {
  pool: Db;
  broadcaster: Broadcaster;
}

export function activityRoutes(app: FastifyInstance, deps: ActivityDeps): void {
  const { pool, broadcaster } = deps;

  app.get("/api/exploration/activity/stream", async (req: FastifyRequest, reply: FastifyReply) => {
    const task = await resolveTask(pool, queryStr(req, "task"));
    if (!task) return writeErr(reply, 404, "task not found");
    const taskId = task.id;
    const store = exploration(pool, task.explorationId);

    let intentId: number | null = null;
    const iv = queryStr(req, "intent");
    if (iv !== "") {
      const n = Number.parseInt(iv, 10);
      if (!Number.isNaN(n)) intentId = n;
    }

    // Cursor precedence: the browser's Last-Event-ID (auto-reconnect) wins over
    // ?since= (fresh/manual connect passing a snapshot cursor).
    let since = queryInt(req, "since", 0);
    const le = req.headers["last-event-id"];
    if (typeof le === "string" && le !== "") {
      const n = Number.parseInt(le, 10);
      if (!Number.isNaN(n)) since = n;
    }

    const sse = startSSE(reply);
    const sendSSE = (a: Parameters<typeof activityDTO>[0]): void => {
      sse.send(JSON.stringify(activityDTO(a)), a.id);
    };

    // Subscribe before replay; the live callback skips anything already replayed
    // via the `since` cursor and honours the optional intent scope.
    const unsub = broadcaster.subscribe(String(taskId), (a) => {
      if (a.id <= since) return;
      if (intentId !== null && a.nodeId !== intentId) return;
      since = a.id;
      sendSSE(a);
    });

    // Compensate the DB backlog after `since` in batches until caught up.
    const replayBatch = 500;
    try {
      for (;;) {
        const { rows, maxId } = await store.activityList(intentId, since, replayBatch);
        for (const a of rows) sendSSE(a);
        if (maxId > since) since = maxId;
        if (rows.length < replayBatch) break;
      }
    } catch (err) {
      req.log?.error?.({ err }, "activity/stream replay failed");
      unsub();
      sse.close();
      return;
    }

    const ping = setInterval(() => sse.ping(), 20_000);
    sse.onClose(() => {
      clearInterval(ping);
      unsub();
    });
  });
}
