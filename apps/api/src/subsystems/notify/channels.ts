import { createHmac } from "node:crypto";
import { isIP } from "node:net";
import { NOTIFY_KINDS, severityLabel, type NotifyKind, type NotifyMessage } from "./types.js";

// Per-kind channel metadata + config validation (mirrors notify/channel.go and
// the six adapter files' Kind/Validate/SecretKeys/DestinationKeys/
// DefaultRatePerMin). The reference render+dispatch layer is intentionally
// reduced here: `sendTest` does a synchronous best-effort delivery for the HTTP
// kinds so `POST /channels/{id}/test` is meaningful; email delivery (SMTP) is
// deferred and reported clearly.

export interface ChannelMeta {
  kind: NotifyKind;
  defaultRatePerMin: number;
  secretKeys: string[];
  destinationKeys: string[];
  /** Returns an error string (Chinese) or null when the config is valid. */
  validate: (cfg: Record<string, unknown>) => string | null;
}

// --- config helpers (JSONB → typed; tolerate UI type drift) -----------------

export function cfgString(cfg: Record<string, unknown>, key: string): string {
  const v = cfg[key];
  return typeof v === "string" ? v.trim() : "";
}
export function cfgInt(cfg: Record<string, unknown>, key: string): number {
  const v = cfg[key];
  if (typeof v === "number") return Math.trunc(v);
  if (typeof v === "string") {
    const n = Number.parseInt(v.trim(), 10);
    return Number.isNaN(n) ? 0 : n;
  }
  return 0;
}
export function cfgStrings(cfg: Record<string, unknown>, key: string): string[] {
  const v = cfg[key];
  if (Array.isArray(v)) {
    return v
      .map((x) => (typeof x === "string" ? x.trim() : ""))
      .filter((s) => s !== "");
  }
  const s = cfgString(cfg, key);
  return s === "" ? [] : [s];
}
export function cfgMap(cfg: Record<string, unknown>, key: string): Record<string, string> {
  const v = cfg[key];
  if (!v || typeof v !== "object" || Array.isArray(v)) return {};
  const out: Record<string, string> = {};
  for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
    const kk = k.trim();
    if (kk === "" || typeof val !== "string") continue;
    out[kk] = val;
  }
  return out;
}

// --- http URL validation + basic SSRF guard ---------------------------------

function allowLocalTargets(): boolean {
  const v = process.env.ARTEX_X_NOTIFY_ALLOW_LOCAL;
  return v === "1" || v === "true";
}

function isBlockedIP(ip: string): boolean {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip);
  if (m) {
    const a = Number(m[1]);
    const b = Number(m[2]);
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a >= 224) return true; // multicast / reserved
    return false;
  }
  const low = ip.toLowerCase();
  if (low === "::1" || low === "::") return true;
  return low.startsWith("fe80") || low.startsWith("fc") || low.startsWith("fd");
}

export function validateHttpUrl(raw: string): string | null {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    return "地址无法解析";
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    return `只支持 http/https，收到 "${u.protocol.replace(":", "")}"`;
  }
  if (u.hostname === "") return "缺少主机名";
  if (isIP(u.hostname) !== 0 && isBlockedIP(u.hostname) && !allowLocalTargets()) {
    return `拒绝投递到本机/链路本地地址 ${u.hostname}（如确需投递到本机服务，设置 ARTEX_X_NOTIFY_ALLOW_LOCAL=1）`;
  }
  return null;
}

// --- registry ---------------------------------------------------------------

export const CHANNELS: Record<NotifyKind, ChannelMeta> = {
  dingtalk: {
    kind: "dingtalk",
    defaultRatePerMin: 20,
    secretKeys: ["webhook", "secret"],
    destinationKeys: ["webhook"],
    validate: (cfg) => {
      const hook = cfgString(cfg, "webhook");
      if (hook === "") return "缺少 Webhook 地址";
      const bad = validateHttpUrl(hook);
      return bad ? `Webhook 地址无效: ${bad}` : null;
    },
  },
  feishu: {
    kind: "feishu",
    defaultRatePerMin: 100,
    secretKeys: ["webhook", "secret"],
    destinationKeys: ["webhook"],
    validate: (cfg) => {
      const hook = cfgString(cfg, "webhook");
      if (hook === "") return "缺少 Webhook 地址";
      const bad = validateHttpUrl(hook);
      return bad ? `Webhook 地址无效: ${bad}` : null;
    },
  },
  wecom: {
    kind: "wecom",
    defaultRatePerMin: 20,
    secretKeys: ["webhook"],
    destinationKeys: ["webhook"],
    validate: (cfg) => {
      const hook = cfgString(cfg, "webhook");
      if (hook === "") return "缺少 Webhook 地址";
      const bad = validateHttpUrl(hook);
      return bad ? `Webhook 地址无效: ${bad}` : null;
    },
  },
  webhook: {
    kind: "webhook",
    defaultRatePerMin: 0,
    secretKeys: ["url", "headers"],
    destinationKeys: ["url"],
    validate: (cfg) => {
      const url = cfgString(cfg, "url");
      if (url === "") return "缺少目标 URL";
      const bad = validateHttpUrl(url);
      if (bad) return `目标 URL 无效: ${bad}`;
      const m = cfgString(cfg, "method").toUpperCase();
      if (m !== "" && !["GET", "POST", "PUT", "PATCH"].includes(m)) {
        return `不支持的方法 ${m}（可用 GET/POST/PUT/PATCH）`;
      }
      return null;
    },
  },
  telegram: {
    kind: "telegram",
    defaultRatePerMin: 20,
    secretKeys: ["bot_token"],
    destinationKeys: ["base_url"],
    validate: (cfg) => {
      if (cfgString(cfg, "bot_token") === "") return "缺少 Bot Token";
      if (cfgString(cfg, "chat_id") === "") return "缺少 Chat ID";
      const base = cfgString(cfg, "base_url");
      if (base !== "") {
        const bad = validateHttpUrl(base);
        if (bad) return `API 地址无效: ${bad}`;
      }
      return null;
    },
  },
  email: {
    kind: "email",
    defaultRatePerMin: 60,
    secretKeys: ["password"],
    destinationKeys: ["host", "port", "tls"],
    validate: (cfg) => {
      if (cfgString(cfg, "host") === "") return "缺少 SMTP 服务器地址";
      const port = cfgInt(cfg, "port");
      if (port <= 0 || port > 65535) return "SMTP 端口无效（应为 1-65535）";
      if (cfgString(cfg, "from") === "") return "缺少发件人地址";
      if (cfgStrings(cfg, "to").length === 0) return "至少需要一个收件人地址";
      return null;
    },
  },
};

export function getChannel(kind: string): ChannelMeta | undefined {
  return (CHANNELS as Record<string, ChannelMeta | undefined>)[kind];
}

export function validNotifyKind(kind: string): kind is NotifyKind {
  return (NOTIFY_KINDS as string[]).includes(kind);
}

// --- best-effort synchronous test send --------------------------------------

function renderPlain(m: NotifyMessage): string {
  const lines: string[] = [m.title];
  for (const it of m.items) {
    const head = `• [${severityLabel(it.severity)}] ${it.name}` + (it.vulnclass ? `（${it.vulnclass}）` : "");
    lines.push(it.summary ? `${head}\n  ${it.summary}` : head);
  }
  if (m.home_url) lines.push(m.home_url);
  return lines.join("\n");
}

interface HttpResult {
  ok: boolean;
  status: number;
  text: string;
}

async function httpPost(url: string, body: unknown, headers: Record<string, string>): Promise<HttpResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);
  try {
    const resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    return { ok: resp.ok, status: resp.status, text: await resp.text() };
  } finally {
    clearTimeout(timer);
  }
}

/** Extracts a platform-level error from a 2xx body (dingtalk/wecom/feishu/telegram). */
function platformError(text: string): string | null {
  try {
    const j = JSON.parse(text) as Record<string, unknown>;
    if (typeof j.errcode === "number" && j.errcode !== 0) return `errcode=${j.errcode} ${String(j.errmsg ?? "")}`;
    if (typeof j.code === "number" && j.code !== 0) return `code=${j.code} ${String(j.msg ?? "")}`;
    if (typeof j.ok === "boolean" && j.ok === false) return String(j.description ?? "发送失败");
  } catch {
    /* non-JSON body: rely on HTTP status only */
  }
  return null;
}

function signBase64(key: string, data: string): string {
  return createHmac("sha256", key).update(data).digest("base64");
}

/**
 * Delivers one test message synchronously. Returns null on success or an error
 * string describing exactly why it failed (the operator's only debugging clue).
 */
export async function sendTest(kind: string, cfg: Record<string, unknown>, msg: NotifyMessage): Promise<string | null> {
  const text = renderPlain(msg);
  try {
    switch (kind) {
      case "wecom": {
        const r = await httpPost(cfgString(cfg, "webhook"), { msgtype: "text", text: { content: text } }, {});
        if (!r.ok) return `HTTP ${r.status}: ${r.text.slice(0, 500)}`;
        return platformError(r.text);
      }
      case "dingtalk": {
        let url = cfgString(cfg, "webhook");
        const secret = cfgString(cfg, "secret");
        if (secret !== "") {
          const ts = Date.now();
          const sign = signBase64(secret, `${ts}\n${secret}`);
          url += (url.includes("?") ? "&" : "?") + `timestamp=${ts}&sign=${encodeURIComponent(sign)}`;
        }
        const r = await httpPost(url, { msgtype: "text", text: { content: text } }, {});
        if (!r.ok) return `HTTP ${r.status}: ${r.text.slice(0, 500)}`;
        return platformError(r.text);
      }
      case "feishu": {
        const secret = cfgString(cfg, "secret");
        const body: Record<string, unknown> = { msg_type: "text", content: { text } };
        if (secret !== "") {
          const ts = Math.floor(Date.now() / 1000);
          const sign = signBase64(`${ts}\n${secret}`, "");
          body.timestamp = String(ts);
          body.sign = sign;
        }
        const r = await httpPost(cfgString(cfg, "webhook"), body, {});
        if (!r.ok) return `HTTP ${r.status}: ${r.text.slice(0, 500)}`;
        return platformError(r.text);
      }
      case "webhook": {
        const url = cfgString(cfg, "url");
        const method = (cfgString(cfg, "method") || "POST").toUpperCase();
        const headers = cfgMap(cfg, "headers");
        const ct = cfgString(cfg, "content_type");
        if (ct !== "") headers["Content-Type"] = ct;
        const payload = { title: msg.title, batch: false, count: msg.items.length, items: msg.items };
        // NOTE: custom body_template rendering (Go text/template) is deferred;
        // the test message always posts the default JSON envelope.
        const r =
          method === "GET"
            ? await httpGet(url, headers)
            : await httpSend(method, url, payload, headers);
        if (!r.ok) return `HTTP ${r.status}: ${r.text.slice(0, 500)}`;
        return null;
      }
      case "telegram": {
        const token = cfgString(cfg, "bot_token");
        const chat = cfgString(cfg, "chat_id");
        const base = (cfgString(cfg, "base_url") || "https://api.telegram.org").replace(/\/+$/, "");
        const r = await httpPost(`${base}/bot${token}/sendMessage`, { chat_id: chat, text }, {});
        if (!r.ok) return `HTTP ${r.status}: ${r.text.slice(0, 500)}`;
        return platformError(r.text);
      }
      case "email":
        return "email 通道投递将在后续里程碑实现（当前仅支持保存与校验配置）";
      default:
        return `未知渠道类型: ${kind}`;
    }
  } catch (e) {
    return (e as Error).message;
  }
}

async function httpSend(method: string, url: string, body: unknown, headers: Record<string, string>): Promise<HttpResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);
  try {
    const resp = await fetch(url, {
      method,
      headers: { "Content-Type": "application/json", ...headers },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
    return { ok: resp.ok, status: resp.status, text: await resp.text() };
  } finally {
    clearTimeout(timer);
  }
}

async function httpGet(url: string, headers: Record<string, string>): Promise<HttpResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 15000);
  try {
    const resp = await fetch(url, { method: "GET", headers, signal: controller.signal });
    return { ok: resp.ok, status: resp.status, text: await resp.text() };
  } finally {
    clearTimeout(timer);
  }
}
