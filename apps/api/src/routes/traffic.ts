import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import { getBool } from "../db/settings.js";
import { hostsByTaskScope } from "../db/assets.js";
import { getTask, taskVisibleIds } from "../db/tasks.js";
import { queryInt, queryStr, writeErr, writeJSON } from "../http.js";
import { resolveTask } from "./resolveTask.js";
import { trafficDTOs } from "../dto/traffic.js";
import type { PageQuery, Traffic } from "../subsystems/traffic/store.js";

// Traffic recording management (mirrors server/traffic handlers). Reads/deletes
// recorded exchanges from the SQLite-backed store. The live MITM capture proxy is
// deferred; until it lands the store is populated by Traffic.record() directly.
// `enabled` reflects the traffic_capture toggle; `proxy` is the recording proxy
// address ("" while capture is not running).
//
// The store is provided lazily (getTraffic) so it is opened on the first traffic
// request — production opens it on demand; tests inject a pre-seeded instance and
// unrelated suites never touch the filesystem.

interface TrafficDeps {
  pool: Db;
  traffic: () => Traffic | null;
}

const SETTING_TRAFFIC_CAPTURE = "traffic_capture";

/** Resolves the ?task_id scope to a numeric task id, or null when it does not exist. */
async function scopeTask(pool: Db, raw: string): Promise<{ id: number } | null> {
  const n = Number(raw);
  if (!Number.isInteger(n) || n <= 0) return null;
  const task = await resolveTask(pool, raw);
  return task ? { id: task.id } : null;
}

/** Host scope for one task, optionally including every descendant task. */
async function taskHostScope(pool: Db, taskId: number, includeDescendants: boolean): Promise<string[]> {
  const task = await getTask(pool, taskId);
  if (!task) return [];
  const ids = await taskVisibleIds(pool, task, includeDescendants);
  const hosts = new Set<string>();
  for (const id of ids) {
    for (const host of await hostsByTaskScope(pool, id)) hosts.add(host);
  }
  return [...hosts].sort();
}

export function trafficRoutes(app: FastifyInstance, deps: TrafficDeps): void {
  const { pool } = deps;
  const getTraffic = deps.traffic;

  app.get("/api/traffic", async (req: FastifyRequest, reply: FastifyReply) => {
    const enabled = await getBool(pool, SETTING_TRAFFIC_CAPTURE, false);
    const traffic = getTraffic();
    if (!traffic) {
      writeJSON(reply, 200, { enabled: false, exchanges: [] });
      return;
    }
    const page = queryInt(req, "page", 0);
    const size = queryInt(req, "size", 100);

    let taskHosts: string[] | undefined;
    let taskScoped = false;
    let includeDescendants = false;
    const rawTaskId = queryStr(req, "task_id").trim();
    if (rawTaskId !== "") {
      taskScoped = true;
      includeDescendants = queryStr(req, "include_descendants") === "1";
      const t = await scopeTask(pool, rawTaskId);
      if (!t) {
        writeErr(reply, 404, "task not found");
        return;
      }
      taskHosts = await taskHostScope(pool, t.id, includeDescendants);
    }
    if (taskScoped && (taskHosts ?? []).length === 0) {
      writeJSON(reply, 200, { enabled, proxy: traffic.proxyAddr(), count: 0, total: 0, page, size, exchanges: [] });
      return;
    }

    const pq: PageQuery = {
      Hosts: taskHosts,
      Host: queryStr(req, "host"),
      Method: queryStr(req, "method"),
      Query: queryStr(req, "q"),
      Body: queryStr(req, "body"),
      Path: queryStr(req, "path"),
      Status: queryStr(req, "status"),
      RespMin: queryInt(req, "resp_min", -1),
      RespMax: queryInt(req, "resp_max", -1),
      Sort: queryStr(req, "sort"),
      Order: queryStr(req, "order"),
    };
    const { rows, total } = traffic.page(pq, page, size);
    const count = taskScoped ? total : traffic.count();
    writeJSON(reply, 200, {
      enabled,
      proxy: traffic.proxyAddr(),
      count,
      total,
      page,
      size,
      include_descendants: includeDescendants,
      exchanges: trafficDTOs(rows),
    });
  });

  app.get("/api/traffic/hosts", async (req: FastifyRequest, reply: FastifyReply) => {
    const traffic = getTraffic();
    if (!traffic) {
      writeJSON(reply, 200, { hosts: [] });
      return;
    }
    const rawTaskId = queryStr(req, "task_id").trim();
    if (rawTaskId !== "") {
      const t = await scopeTask(pool, rawTaskId);
      if (!t) {
        writeErr(reply, 404, "task not found");
        return;
      }
      const hosts = await taskHostScope(pool, t.id, queryStr(req, "include_descendants") === "1");
      writeJSON(reply, 200, { hosts: hosts.length > 0 ? traffic.hostsForScope(hosts) : [] });
      return;
    }
    writeJSON(reply, 200, { hosts: traffic.hosts() });
  });

  app.delete("/api/traffic", async (req: FastifyRequest, reply: FastifyReply) => {
    const traffic = getTraffic();
    if (!traffic) {
      writeErr(reply, 404, "traffic disabled");
      return;
    }
    const host = queryStr(req, "host").trim();
    if (host === "") {
      writeErr(reply, 400, "missing host");
      return;
    }
    writeJSON(reply, 200, { deleted: traffic.deleteHost(host) });
  });

  app.delete("/api/traffic/hosts", async (req: FastifyRequest, reply: FastifyReply) => {
    const traffic = getTraffic();
    if (!traffic) {
      writeErr(reply, 404, "traffic disabled");
      return;
    }
    const raw = req.body;
    const in_ = raw && typeof raw === "object" && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {};
    if (!Array.isArray(in_.hosts)) {
      writeErr(reply, 400, "invalid body");
      return;
    }
    const hosts = (in_.hosts as unknown[])
      .filter((h): h is string => typeof h === "string")
      .map((h) => h.trim())
      .filter((h) => h !== "");
    if (hosts.length === 0) {
      writeErr(reply, 400, "missing hosts");
      return;
    }
    writeJSON(reply, 200, { deleted: traffic.deleteHostsExact(hosts) });
  });

  app.delete("/api/traffic/all", async (_req: FastifyRequest, reply: FastifyReply) => {
    const traffic = getTraffic();
    if (!traffic) {
      writeErr(reply, 404, "traffic disabled");
      return;
    }
    const { deleted, reclaimed } = traffic.deleteAll();
    writeJSON(reply, 200, { deleted, reclaimed });
  });

  app.get("/api/traffic/exchange", async (req: FastifyRequest, reply: FastifyReply) => {
    const traffic = getTraffic();
    if (!traffic) {
      writeErr(reply, 404, "traffic disabled");
      return;
    }
    const id = queryStr(req, "id");
    if (id === "") {
      writeErr(reply, 400, "missing id");
      return;
    }
    try {
      const ex = traffic.get(id);
      writeJSON(reply, 200, { req: ex.req, resp: ex.resp });
    } catch (err) {
      writeErr(reply, 404, (err as Error).message);
    }
  });

  app.get("/api/traffic/blob", async (req: FastifyRequest, reply: FastifyReply) => {
    const traffic = getTraffic();
    if (!traffic) {
      writeErr(reply, 404, "traffic disabled");
      return;
    }
    const hash = queryStr(req, "hash").trim();
    if (hash === "") {
      writeErr(reply, 400, "missing hash");
      return;
    }
    try {
      const { data, size } = traffic.blob(hash);
      reply
        .code(200)
        .header("Content-Type", "application/octet-stream")
        .header("Content-Length", String(size))
        .header("Content-Disposition", `attachment; filename="${hash}.bin"`)
        .send(data);
    } catch (err) {
      writeErr(reply, 404, (err as Error).message);
    }
  });
}
