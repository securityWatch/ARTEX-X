import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import { getBool, getSetting, setBool, setSetting } from "../db/settings.js";
import { writeErr, writeJSON } from "../http.js";

// ScopeSentry asset-sync surface (mirrors server/scopesentry.go). The datasource
// is a single virtual record persisted in the settings table (url / api_key /
// enabled) — the reference stores it in its own table and this build keeps the
// same observable shape without a dedicated schema. The MCP-backed ingest
// (projects/tasks/sync) remains a deferred subsystem: the config form persists
// and the status card renders exactly like the reference, but the actual pull
// reports "not enabled" until the MCP client is wired in a later milestone.

const KEY_URL = "sync.scopesentry.url";
const KEY_API_KEY = "sync.scopesentry.api_key";
const KEY_ENABLED = "sync.scopesentry.enabled";
const DATASOURCE_ID = 1;

interface SyncDeps {
  pool: Db;
}

async function datasourceState(pool: Db): Promise<{
  configured: boolean;
  enabled: boolean;
  url: string;
}> {
  const [url, apiKey, on] = await Promise.all([
    getSetting(pool, KEY_URL),
    getSetting(pool, KEY_API_KEY),
    getBool(pool, KEY_ENABLED, false),
  ]);
  const trimmedUrl = (url ?? "").trim();
  const trimmedKey = (apiKey ?? "").trim();
  const configured = trimmedUrl !== "" && trimmedKey !== "";
  return { configured, enabled: configured && on, url: url ?? "" };
}

export function syncRoutes(app: FastifyInstance, deps: SyncDeps): void {
  const { pool } = deps;

  // GET /api/sync/scopesentry/status → datasource state. The virtual datasource
  // always "exists" so the page renders its config form (url + API key) exactly
  // like the reference, which reports exists:true with configured:false until a
  // datasource is saved.
  app.get("/api/sync/scopesentry/status", async (_req: FastifyRequest, reply: FastifyReply) => {
    const s = await datasourceState(pool);
    writeJSON(reply, 200, {
      exists: true,
      configured: s.configured,
      enabled: s.enabled,
      reachable: false,
      url: s.url,
      tools: [] as string[],
    });
  });

  // POST /api/sync/scopesentry/datasource {url?, api_key?} → { id, enabled }.
  // Saving a complete (url + key) config enables the datasource; the frontend's
  // "创建数据源" placeholder call sends {} and leaves the enabled flag untouched.
  // A blank api_key keeps any previously stored key (留空保留原值).
  app.post(
    "/api/sync/scopesentry/datasource",
    { bodyLimit: 8192 },
    async (req: FastifyRequest, reply: FastifyReply) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const url = typeof body.url === "string" ? body.url.trim() : "";
      const apiKey = typeof body.api_key === "string" ? body.api_key.trim() : "";

      if (url !== "" || apiKey !== "") {
        if (url !== "") await setSetting(pool, KEY_URL, url);
        if (apiKey !== "") await setSetting(pool, KEY_API_KEY, apiKey);
        const s = await datasourceState(pool);
        const enabled = s.configured;
        await setBool(pool, KEY_ENABLED, enabled);
        writeJSON(reply, 200, { id: DATASOURCE_ID, enabled });
        return;
      }

      const s = await datasourceState(pool);
      writeJSON(reply, 200, { id: DATASOURCE_ID, enabled: s.enabled });
    },
  );

  // GET /api/sync/scopesentry/projects → { projects, tag }. Deferred ingest.
  app.get("/api/sync/scopesentry/projects", async (_req: FastifyRequest, reply: FastifyReply) => {
    writeJSON(reply, 200, { projects: [], tag: {} });
  });

  // GET /api/sync/scopesentry/tasks → { tasks }. Deferred ingest.
  app.get("/api/sync/scopesentry/tasks", async (_req: FastifyRequest, reply: FastifyReply) => {
    writeJSON(reply, 200, { tasks: [] });
  });

  // POST /api/sync/scopesentry/sync → run a scoped sync. Deferred ingest.
  app.post("/api/sync/scopesentry/sync", async (_req: FastifyRequest, reply: FastifyReply) => {
    writeJSON(reply, 200, {
      synced: {},
      companies: null,
      warnings: null,
      errors: ["当前构建未启用资产同步"],
    });
  });
}
