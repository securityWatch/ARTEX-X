import type { Db } from "../../db/pool.js";
import { getSetting, setSetting } from "../../db/settings.js";
import { maskSecrets, proxyURLKey, proxyURLKeyRaw, validateProxyURL } from "./validate.js";

// Proxy-pool state persisted in `settings` (mirrors server/proxy_pool.go's
// proxyPoolPersist under settingProxyPool). There is no long-lived in-memory
// runtime here yet; the management surface reads/writes this JSON and keeps the
// legacy `global_proxy` / `proxy_pool_active_id` settings in sync. Rotation,
// health supervisors, and traffic/MITM upstream wiring are deferred to the
// traffic subsystem (M8 traffic milestone).

export const SETTING_PROXY_POOL = "proxy_pool_entries";
export const SETTING_PROXY_POOL_ACTIVE = "proxy_pool_active_id";
export const SETTING_PROXY_ROTATE_TIMED = "proxy_rotate_timed_enabled";
export const SETTING_PROXY_ROTATE_INTERVAL = "proxy_rotate_interval_seconds";
export const SETTING_PROXY_ROTATE_FAILURE = "proxy_rotate_on_failure";
export const SETTING_PROXY_ROTATE_STRATEGY = "proxy_rotate_strategy";
export const SETTING_PROXY_HEALTH_THRESHOLD = "proxy_health_fail_threshold";
export const SETTING_PROXY_HEALTH_COOLDOWN = "proxy_health_cooldown_seconds";
export const SETTING_PROXY_HEALTH_INTERVAL = "proxy_health_check_interval_seconds";
export const SETTING_GLOBAL_PROXY = "global_proxy";
export const SETTING_EGRESS_PROBE_URL = "egress_probe_url";
export const SETTING_PROXY_SWITCH_LOG = "proxy_switch_log";

export const DEFAULT_PROXY_ROTATE_INTERVAL = 30;
export const MIN_PROXY_ROTATE_INTERVAL = 3;
export const DEFAULT_PROXY_HEALTH_THRESHOLD = 3;
export const DEFAULT_PROXY_HEALTH_COOLDOWN = 60;
export const DEFAULT_PROXY_HEALTH_INTERVAL = 30;

export const DEFAULT_EGRESS_PROBES = [
  "https://api.ipify.org?format=json",
  "https://ifconfig.me/ip",
];

/** Public entry shape; `url` is always masked in API responses. */
export interface ProxyPoolEntry {
  id: string;
  url: string;
  name?: string;
  remark?: string;
  enabled: boolean;
  egress_ip?: string;
  latency_ms?: number;
  last_error?: string;
  last_checked_at?: string;
  consecutive_failures: number;
  health: string;
}

/** Persisted entry carries the unmasked endpoint in `raw_url`. */
export interface ProxyPoolStoredEntry extends Omit<ProxyPoolEntry, "url"> {
  url: string;
  raw_url: string;
}

export interface ProxySwitchLog {
  at: string;
  from: string;
  to: string;
  reason: string;
}

export interface ProxyImportError {
  line: number;
  input: string;
  error: string;
}

interface ProxyPoolPersist {
  entries: ProxyPoolStoredEntry[];
  active: string;
}

/**
 * Parses one proxy URL per line. Optional name/remark may follow as
 * `URL|name|remark`. Blank lines and `#` comments are skipped; duplicates are
 * reported once and skipped (mirrors ParseProxyBatch).
 */
export function parseProxyBatch(raw: string): { entries: ProxyPoolEntry[]; errors: ProxyImportError[] } {
  const entries: ProxyPoolEntry[] = [];
  const errors: ProxyImportError[] = [];
  const seen = new Set<string>();
  const lines = raw.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = (lines[i] ?? "").trim();
    if (line === "" || line.startsWith("#")) continue;
    const parts = line.split("|", 3);
    const rawURL = (parts[0] ?? "").trim();
    let u: URL;
    try {
      u = validateProxyURL(rawURL);
    } catch (err) {
      errors.push({ line: i + 1, input: maskSecrets(line), error: maskSecrets((err as Error).message) });
      continue;
    }
    const key = proxyURLKey(u);
    if (seen.has(key)) {
      errors.push({ line: i + 1, input: maskSecrets(line), error: "重复代理，已跳过" });
      continue;
    }
    seen.add(key);
    const name = parts.length > 1 ? (parts[1] ?? "").trim() : "";
    const remark = parts.length > 2 ? (parts[2] ?? "").trim() : "";
    const entry: ProxyPoolEntry = {
      id: `proxy-${Date.now()}${String(process.hrtime.bigint()).slice(-6)}-${i + 1}`,
      url: rawURL,
      enabled: true,
      consecutive_failures: 0,
      health: "unknown",
    };
    if (name) entry.name = name;
    if (remark) entry.remark = remark;
    entries.push(entry);
  }
  return { entries, errors };
}

function entryHealth(e: ProxyPoolStoredEntry): string {
  if (!e.enabled) return "disabled";
  if (!e.raw_url) return e.health || "unknown";
  return e.health || "unknown";
}

/** Masks one stored entry for API output (mirrors ProxyPoolSnapshot). */
export function presentEntry(e: ProxyPoolStoredEntry): ProxyPoolEntry {
  const out: ProxyPoolEntry = {
    id: e.id,
    url: maskSecrets(e.raw_url),
    enabled: e.enabled,
    consecutive_failures: e.consecutive_failures || 0,
    health: entryHealth(e),
  };
  if (e.name) out.name = e.name;
  if (e.remark) out.remark = e.remark;
  if (e.egress_ip) out.egress_ip = e.egress_ip;
  if (typeof e.latency_ms === "number" && e.latency_ms > 0) out.latency_ms = e.latency_ms;
  if (e.last_error) out.last_error = maskSecrets(e.last_error);
  if (e.last_checked_at) out.last_checked_at = e.last_checked_at;
  return out;
}

/** Masks every entry (mirrors ProxyPoolSnapshot's slice copy). */
export function snapshotEntries(entries: ProxyPoolStoredEntry[]): ProxyPoolEntry[] {
  return entries.map(presentEntry);
}

/** Converts a parsed public entry to the persisted (raw-carrying) form. */
export function toStored(e: ProxyPoolEntry, rawURL: string): ProxyPoolStoredEntry {
  const stored: ProxyPoolStoredEntry = {
    id: e.id,
    url: maskSecrets(rawURL),
    raw_url: rawURL,
    enabled: e.enabled,
    consecutive_failures: e.consecutive_failures || 0,
    health: e.health || "unknown",
  };
  if (e.name) stored.name = e.name;
  if (e.remark) stored.remark = e.remark;
  if (e.egress_ip) stored.egress_ip = e.egress_ip;
  if (e.latency_ms) stored.latency_ms = e.latency_ms;
  if (e.last_error) stored.last_error = e.last_error;
  if (e.last_checked_at) stored.last_checked_at = e.last_checked_at;
  return stored;
}

interface LoadedPool {
  entries: ProxyPoolStoredEntry[];
  active: string;
  /** True when the proxy_pool_entries setting existed (even if empty). */
  present: boolean;
}

/**
 * Loads the persisted pool. Migrates a legacy single `global_proxy` into one
 * entry when the pool setting is absent. Normalizes empty health to "unknown".
 */
export async function loadPool(db: Db): Promise<LoadedPool> {
  const raw = await getSetting(db, SETTING_PROXY_POOL);
  const present = raw !== null;
  let entries: ProxyPoolStoredEntry[] = [];
  let active = "";
  if (present && raw.trim() !== "") {
    try {
      const p = JSON.parse(raw) as Partial<ProxyPoolPersist>;
      if (Array.isArray(p.entries)) entries = p.entries as ProxyPoolStoredEntry[];
      if (typeof p.active === "string") active = p.active;
    } catch {
      // Corrupt JSON: treat as an empty pool.
    }
  }
  for (const e of entries) {
    if (!e.health && e.raw_url) e.health = "unknown";
    e.consecutive_failures = e.consecutive_failures || 0;
  }
  if (active === "") {
    const activeSetting = await getSetting(db, SETTING_PROXY_POOL_ACTIVE);
    if (activeSetting !== null) active = activeSetting.trim();
  }
  if (entries.length === 0 && !present) {
    const globalProxy = (await getSetting(db, SETTING_GLOBAL_PROXY)) ?? "";
    if (globalProxy.trim() !== "") {
      entries = [
        {
          id: "proxy-legacy",
          url: maskSecrets(globalProxy),
          raw_url: globalProxy,
          enabled: true,
          consecutive_failures: 0,
          health: "healthy",
        },
      ];
      active = "proxy-legacy";
    }
  }
  return { entries, active, present };
}

/** Persists entries + active and keeps global_proxy / active_id in sync. */
export async function savePool(db: Db, entries: ProxyPoolStoredEntry[], active: string): Promise<void> {
  let effectiveActive = "";
  let activeRaw = "";
  for (const e of entries) {
    if (e.id === active) {
      effectiveActive = e.id;
      activeRaw = e.raw_url;
      break;
    }
  }
  const payload: ProxyPoolPersist = { entries, active: effectiveActive };
  await setSetting(db, SETTING_PROXY_POOL, JSON.stringify(payload));
  await setSetting(db, SETTING_PROXY_POOL_ACTIVE, effectiveActive);
  await setSetting(db, SETTING_GLOBAL_PROXY, activeRaw);
}

/** Reads the persisted switch log (newest first, capped at 50). */
export async function loadSwitchLog(db: Db): Promise<ProxySwitchLog[]> {
  const raw = (await getSetting(db, SETTING_PROXY_SWITCH_LOG)) ?? "";
  if (raw.trim() === "") return [];
  try {
    const arr = JSON.parse(raw);
    return Array.isArray(arr) ? (arr as ProxySwitchLog[]) : [];
  } catch {
    return [];
  }
}

/** Prepends one switch-log record (newest first, capped at 50). */
export async function appendSwitchLog(db: Db, entry: ProxySwitchLog): Promise<void> {
  const log = await loadSwitchLog(db);
  log.unshift(entry);
  if (log.length > 50) log.length = 50;
  await setSetting(db, SETTING_PROXY_SWITCH_LOG, JSON.stringify(log));
}

/** Picks the next usable proxy id, optionally excluding one (mirrors selectHealthyLocked). */
export function selectHealthy(entries: ProxyPoolStoredEntry[], exclude: string, strategy: string): string {
  const healthy: string[] = [];
  const usable: string[] = [];
  for (const e of entries) {
    if (!e.enabled || !e.raw_url) continue;
    if (e.health !== "unhealthy-cooling") usable.push(e.id);
    if (e.id !== exclude && e.health !== "unhealthy-cooling") healthy.push(e.id);
  }
  if (healthy.length > 0) {
    if (strategy === "random") return healthy[Math.floor(Math.random() * healthy.length)]!;
    return healthy[0]!;
  }
  // Fall back to a cooling member only when everything else is excluded.
  const fallback = usable.filter((id) => id !== exclude);
  if (fallback.length > 0) return fallback[0]!;
  return usable[0] ?? "";
}

async function intSetting(db: Db, key: string, def: number): Promise<number> {
  const v = await getSetting(db, key);
  if (v === null) return def;
  const n = Number.parseInt(v.trim(), 10);
  return Number.isFinite(n) && n > 0 ? n : def;
}

export interface ProxyRotateConfig {
  timed: boolean;
  intervalSeconds: number;
  onFailure: boolean;
  strategy: string;
}

export async function getRotateConfig(db: Db): Promise<ProxyRotateConfig> {
  const timed = (await getSetting(db, SETTING_PROXY_ROTATE_TIMED)) === "true";
  const intervalSeconds = await intSetting(db, SETTING_PROXY_ROTATE_INTERVAL, DEFAULT_PROXY_ROTATE_INTERVAL);
  const onFailure = (await getSetting(db, SETTING_PROXY_ROTATE_FAILURE)) === "true";
  const strategy = (await getSetting(db, SETTING_PROXY_ROTATE_STRATEGY)) === "random" ? "random" : "sequential";
  return { timed, intervalSeconds, onFailure, strategy };
}

export interface ProxyHealthConfig {
  threshold: number;
  cooldownSeconds: number;
  intervalSeconds: number;
}

export async function getHealthConfig(db: Db): Promise<ProxyHealthConfig> {
  return {
    threshold: await intSetting(db, SETTING_PROXY_HEALTH_THRESHOLD, DEFAULT_PROXY_HEALTH_THRESHOLD),
    cooldownSeconds: await intSetting(db, SETTING_PROXY_HEALTH_COOLDOWN, DEFAULT_PROXY_HEALTH_COOLDOWN),
    intervalSeconds: await intSetting(db, SETTING_PROXY_HEALTH_INTERVAL, DEFAULT_PROXY_HEALTH_INTERVAL),
  };
}

export interface ProxyPoolSettingsInput {
  timed: boolean;
  interval: number;
  onFailure: boolean;
  strategy: string;
  threshold: number;
  cooldown: number;
  healthInterval: number;
}

/**
 * Validates and persists rotation/health settings (mirrors SetProxyPoolSettings).
 * Throws a user-facing Error on invalid input.
 */
export async function setPoolSettings(db: Db, s: ProxyPoolSettingsInput): Promise<void> {
  if (s.interval < MIN_PROXY_ROTATE_INTERVAL) {
    throw new Error(`定时轮换间隔不能小于 ${MIN_PROXY_ROTATE_INTERVAL} 秒`);
  }
  if (s.strategy !== "sequential" && s.strategy !== "random") {
    throw new Error("proxy_rotate_strategy 必须是 sequential 或 random");
  }
  if (s.threshold < 1 || s.cooldown < 1 || s.healthInterval < 1) {
    throw new Error("健康检查参数必须大于 0");
  }
  await setSetting(db, SETTING_PROXY_ROTATE_TIMED, s.timed ? "true" : "false");
  await setSetting(db, SETTING_PROXY_ROTATE_INTERVAL, String(s.interval));
  await setSetting(db, SETTING_PROXY_ROTATE_FAILURE, s.onFailure ? "true" : "false");
  await setSetting(db, SETTING_PROXY_ROTATE_STRATEGY, s.strategy);
  await setSetting(db, SETTING_PROXY_HEALTH_THRESHOLD, String(s.threshold));
  await setSetting(db, SETTING_PROXY_HEALTH_COOLDOWN, String(s.cooldown));
  await setSetting(db, SETTING_PROXY_HEALTH_INTERVAL, String(s.healthInterval));
}

/** Reads the egress probe list (custom URL wins, otherwise the defaults). */
export async function egressProbes(db: Db): Promise<string[]> {
  const raw = (await getSetting(db, SETTING_EGRESS_PROBE_URL)) ?? "";
  if (raw.trim() !== "") return [raw.trim()];
  return DEFAULT_EGRESS_PROBES;
}

/**
 * Merges a masked edit with the previous raw URL so credentials survive when the
 * UI submits `***` placeholders (mirrors mergeMaskedProxyURL). Returns "" when
 * `raw` is empty.
 */
export function mergeMaskedProxyURL(raw: string, old: string): string {
  const trimmed = raw.trim();
  if (trimmed === "") return "";
  const nu = validateProxyURL(trimmed);
  let ou: URL | null = null;
  try {
    ou = validateProxyURL(old);
  } catch {
    ou = null;
  }
  if (ou && nu.username && ou.username) {
    const newUser = decodeURIComponent(nu.username);
    const newPW = nu.password ? decodeURIComponent(nu.password) : "";
    const maskedUser = newUser === "***" || newUser === "******";
    const maskedPW = newPW.includes("***") || newPW.includes("******");
    if (maskedUser) {
      const oldUser = decodeURIComponent(ou.username);
      const oldPW = ou.password ? decodeURIComponent(ou.password) : "";
      nu.username = oldUser;
      nu.password = oldPW;
    } else if (maskedPW) {
      const oldPW = ou.password ? decodeURIComponent(ou.password) : "";
      nu.password = oldPW;
    }
  }
  return nu.toString();
}
