import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import { getBool, getSetting, setBool, setSetting } from "../db/settings.js";
import { loadPool, snapshotEntries } from "../subsystems/proxy/pool.js";
import { writeJSON } from "../http.js";

// /api/settings — global runtime toggles (mirrors server/server.go getSettings/
// putSettings). This covers the DB-backed simple settings; manager-dependent
// fields (proxy pool, web-search live state) are deferred to their subsystems.
// Secrets are write-only and surfaced only as *_set booleans.

const DEFAULT_WORKERS = 3;
const DEFAULT_CONCURRENCY_LIMIT = 5;
const DEFAULT_DIGEST_MIN = 60;

// JSON field name -> storage key (identical here, kept explicit for clarity).
const BOOL_KEYS: Array<{ json: string; key: string; def: boolean }> = [
  { json: "traffic_capture", key: "traffic_capture", def: false },
  { json: "browser_screenshot_enabled", key: "browser_screenshot_enabled", def: false },
  { json: "browser_screenshot_timestamp_enabled", key: "browser_screenshot_timestamp_enabled", def: false },
  { json: "opsec_enabled", key: "opsec_enabled", def: false },
  { json: "agent_traffic_binding", key: "agent_traffic_binding", def: false },
  { json: "task_intelligence_enabled", key: "task_intelligence_enabled", def: false },
  { json: "task_auto_title_enabled", key: "task_auto_title_enabled", def: false },
  { json: "chat_auto_title_enabled", key: "chat_auto_title_enabled", def: false },
  { json: "credential_agent_enabled", key: "credential_agent_enabled", def: false },
  { json: "credential_traffic_binding", key: "credential_traffic_binding", def: false },
  { json: "llm_record", key: "llm_record", def: false },
  { json: "web_search_enabled", key: "web_search_enabled", def: false },
  { json: "show_egress_ip", key: "show_egress_ip", def: false },
  { json: "task_concurrency_enabled", key: "task_concurrency_enabled", def: false },
  { json: "llm_pool_enabled", key: "llm_pool_enabled", def: false },
  { json: "llm_pool_bind_fallback", key: "llm_pool_bind_fallback", def: false },
  { json: "constraints_inject_planner", key: "constraints_inject_planner", def: true },
  { json: "constraints_inject_worker", key: "constraints_inject_worker", def: true },
  { json: "notify_enabled", key: "notify_enabled", def: true },
];

const STRING_KEYS: Array<{ json: string; key: string }> = [
  { json: "web_search_backend", key: "web_search_backend" },
  { json: "web_search_proxy", key: "web_search_proxy" },
  { json: "global_proxy", key: "global_proxy" },
  { json: "egress_probe_url", key: "egress_probe_url" },
  { json: "python_interpreter", key: "python_interpreter" },
  { json: "notify_public_base_url", key: "notify_public_base_url" },
];

const INT_KEYS: Array<{ json: string; key: string; def: number; min: number }> = [
  { json: "workers", key: "workers", def: DEFAULT_WORKERS, min: 1 },
  { json: "task_concurrency_limit", key: "task_concurrency_limit", def: DEFAULT_CONCURRENCY_LIMIT, min: 1 },
  { json: "notify_digest_interval_min", key: "notify_digest_interval_min", def: DEFAULT_DIGEST_MIN, min: 1 },
];

const SECRET_KEYS: Array<{ json: string; key: string; setFlag: string }> = [
  { json: "brave_search_api_key", key: "brave_search_api_key", setFlag: "brave_key_set" },
  { json: "tavily_search_api_key", key: "tavily_search_api_key", setFlag: "tavily_key_set" },
  { json: "deepseek_search_api_key", key: "deepseek_search_api_key", setFlag: "deepseek_search_key_set" },
];

interface SettingsDeps {
  pool: Db;
  /** Applied after persisting traffic_capture: starts/stops the MITM record proxy. */
  onTrafficToggle?: (on: boolean) => Promise<void>;
}

async function intSetting(pool: Db, key: string, def: number, min: number): Promise<number> {
  const v = await getSetting(pool, key);
  if (v === null) return def;
  const n = Number.parseInt(v, 10);
  if (Number.isNaN(n) || n < min) return def;
  return n;
}

export function settingsRoutes(app: FastifyInstance, deps: SettingsDeps): void {
  const { pool } = deps;

  app.get("/api/settings", async (_req: FastifyRequest, reply: FastifyReply) => {
    const out: Record<string, unknown> = {};
    for (const s of BOOL_KEYS) out[s.json] = await getBool(pool, s.key, s.def);
    for (const s of STRING_KEYS) out[s.json] = (await getSetting(pool, s.key)) ?? "";
    for (const s of INT_KEYS) out[s.json] = await intSetting(pool, s.key, s.def, s.min);
    for (const s of SECRET_KEYS) {
      const v = await getSetting(pool, s.key);
      out[s.setFlag] = (v ?? "").trim() !== "";
    }
    // Proxy pool snapshot (masked URLs); switch log is in-memory only upstream.
    const poolState = await loadPool(pool);
    out.proxy_pool = snapshotEntries(poolState.entries);
    out.proxy_pool_active_id =
      poolState.active && poolState.entries.some((e) => e.id === poolState.active) ? poolState.active : "";
    out.proxy_pool_switch_log = [];
    writeJSON(reply, 200, out);
  });

  app.put("/api/settings", async (req: FastifyRequest, reply: FastifyReply) => {
    const body = (req.body ?? {}) as Record<string, unknown>;
    for (const s of BOOL_KEYS) {
      if (typeof body[s.json] === "boolean") await setBool(pool, s.key, body[s.json] as boolean);
    }
    for (const s of STRING_KEYS) {
      if (typeof body[s.json] === "string") await setSetting(pool, s.key, body[s.json] as string);
    }
    for (const s of INT_KEYS) {
      const raw = body[s.json];
      if (typeof raw === "number" && Number.isInteger(raw) && raw >= s.min) {
        await setSetting(pool, s.key, String(raw));
      }
    }
    for (const s of SECRET_KEYS) {
      const raw = body[s.json];
      if (typeof raw === "string") await setSetting(pool, s.key, raw);
    }
    // Apply the capture toggle to the live proxy after the setting is persisted.
    if (typeof body.traffic_capture === "boolean" && deps.onTrafficToggle) {
      try {
        await deps.onTrafficToggle(body.traffic_capture);
      } catch (err) {
        app.log.warn({ err }, "流量捕获开关应用失败");
      }
    }
    writeJSON(reply, 200, { ok: true });
  });
}
