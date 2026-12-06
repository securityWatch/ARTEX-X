import type { Db } from "../../db/pool.js";
import { getSetting, setSetting } from "../../db/settings.js";

// Self-update network settings (mirrors server/update_settings.go). Stored as
// JSON under the `update.network` setting. Only the proxy is configurable; the
// release download/apply runtime is deployment-specific and out of scope for the
// Node build (we ship via the container image, not in-place binary swaps).

export const UPDATE_SETTINGS_KEY = "update.network";

export interface UpdateSettings {
  proxy: string;
}

/**
 * Validates an update proxy address (mirrors selfupdate.ParseProxy). Empty means
 * direct. Allows http/https/socks5/socks5h with a host and optional port and no
 * path/query/fragment. Throws a user-facing Error otherwise.
 */
export function parseUpdateProxy(raw: string): string {
  const trimmed = raw.trim();
  if (trimmed === "") return "";
  let u: URL;
  try {
    u = new URL(trimmed);
  } catch {
    throw new Error("代理地址格式无效");
  }
  if (u.protocol !== "http:" && u.protocol !== "https:" && u.protocol !== "socks5:" && u.protocol !== "socks5h:") {
    throw new Error("代理协议须为 http、https、socks5 或 socks5h");
  }
  if (!u.hostname) {
    throw new Error("代理地址须包含主机，且不能包含路径、查询或片段");
  }
  if (u.pathname !== "" && u.pathname !== "/") {
    throw new Error("代理地址须包含主机，且不能包含路径、查询或片段");
  }
  if (u.search !== "" || u.hash !== "") {
    throw new Error("代理地址须包含主机，且不能包含路径、查询或片段");
  }
  if (u.port !== "") {
    const n = Number.parseInt(u.port, 10);
    if (!Number.isFinite(n) || n < 1 || n > 65535) {
      throw new Error("代理端口须在 1–65535 之间");
    }
  }
  return trimmed;
}

/** Loads and validates the stored update settings (empty proxy on absence). */
export async function loadUpdateSettings(db: Db): Promise<UpdateSettings> {
  const raw = await getSetting(db, UPDATE_SETTINGS_KEY);
  let cfg: UpdateSettings = { proxy: "" };
  if (raw !== null && raw.trim() !== "") {
    try {
      const parsed = JSON.parse(raw) as { proxy?: unknown };
      if (typeof parsed.proxy === "string") cfg.proxy = parsed.proxy;
    } catch {
      throw new Error("更新网络设置格式无效");
    }
  }
  cfg.proxy = parseUpdateProxy(cfg.proxy);
  return cfg;
}

/** Validates then persists the update settings as JSON. */
export async function saveUpdateSettings(db: Db, cfg: UpdateSettings): Promise<UpdateSettings> {
  const proxy = parseUpdateProxy(cfg.proxy);
  const out: UpdateSettings = { proxy };
  await setSetting(db, UPDATE_SETTINGS_KEY, JSON.stringify(out));
  return out;
}
