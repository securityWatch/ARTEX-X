import * as http from "node:http";
import * as https from "node:https";
import { isIP } from "node:net";
import { ipInCidr } from "../mcp/access.js";

// Request repeater (mirrors server/repeater.go). Sends a crafted HTTP request
// and returns the raw response as a bounded text preview. Node's http/https
// modules are used directly so the response bytes stay faithful (no transparent
// gzip) and TLS verification can be relaxed per request. Redirects are followed
// manually with a same-host + loopback/link-local guard, matching the reference.

export const REPEATER_MAX_BODY = 2 << 20; // 2 MiB request + response preview cap
export const REPEATER_DEFAULT_TIMEOUT = 30_000;
export const REPEATER_MIN_TIMEOUT = 1_000;
export const REPEATER_MAX_TIMEOUT = 120_000;
const REPEATER_ALLOW_LOCAL_ENV = "ARTEX_X_REPEATER_ALLOW_LOCAL";

const HOP_BY_HOP = new Set([
  "Connection",
  "Keep-Alive",
  "Proxy-Connection",
  "Transfer-Encoding",
  "Te",
  "Trailer",
  "Upgrade",
  "Content-Length",
  "Proxy-Authorization",
]);

export interface RepeaterSendRequest {
  http_version?: string;
  method?: string | null;
  url: string;
  headers?: Record<string, string>;
  body?: string;
  timeout_ms?: number;
  insecure_skip_verify?: boolean;
  use_recording_proxy?: boolean;
}

export interface RepeaterSendResponse {
  status: number;
  status_text: string;
  proto: string;
  headers: Record<string, string[]>;
  body: string;
  body_truncated: boolean;
  body_bytes: number;
  elapsed_ms: number;
  url: string;
  error?: string;
}

interface RawResponse {
  status: number;
  statusMessage: string;
  httpVersion: string;
  headers: http.IncomingHttpHeaders;
  body: string;
  bodyTruncated: boolean;
  bodyBytes: number;
}

/** Canonicalizes a header name the way Go's http.CanonicalHeaderKey does. */
function canonical(name: string): string {
  return name
    .split("-")
    .map((seg) => (seg.length ? seg[0]!.toUpperCase() + seg.slice(1).toLowerCase() : seg))
    .join("-");
}

/** True when the operator opted into local/link-local targets. */
export function repeaterAllowLocal(): boolean {
  const v = (process.env[REPEATER_ALLOW_LOCAL_ENV] ?? "").trim();
  return v === "1" || v.toLowerCase() === "true";
}

function blockedIp(ip: string): boolean {
  const fam = isIP(ip);
  if (fam === 4) {
    return ["127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/32", "224.0.0.0/4", "255.255.255.255/32"].some((c) =>
      ipInCidr(ip, c),
    );
  }
  if (fam === 6) {
    return ip === "::" || ip === "::1" || ipInCidr(ip, "fe80::/10") || ipInCidr(ip, "ff00::/8");
  }
  return false;
}

function looksNumericHost(host: string): boolean {
  if (host === "" || host[0]! < "0" || host[0]! > "9") return false;
  return /^[0-9a-fx.]+$/i.test(host);
}

/**
 * Validates the scheme/authority and preserves the raw request target. Returns
 * null when the value is not an absolute http(s) URL.
 */
export function parseRepeaterURL(rawURL: string): URL | null {
  for (let i = 0; i < rawURL.length; i++) {
    const code = rawURL.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return null; // control characters
  }
  let u: URL;
  try {
    u = new URL(rawURL);
  } catch {
    return null;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return null;
  if (!u.hostname) return null;
  return u;
}

/** Blocks literal loopback/link-local/unspecified/multicast targets unless opted in. */
export function repeaterCheckURL(u: URL): string | null {
  if (repeaterAllowLocal()) return null;
  let host = u.hostname.trim().toLowerCase();
  host = host.replace(/^\[/, "").replace(/\]$/, "");
  if (host.endsWith(".")) host = host.slice(0, -1);
  const zone = host.indexOf("%");
  if (zone >= 0) host = host.slice(0, zone);
  const blockMsg = `拒绝访问本机/链路本地地址（如确需访问本机服务，设置 ${REPEATER_ALLOW_LOCAL_ENV}=1）`;
  if (isIP(host) !== 0) {
    return blockedIp(host) ? blockMsg : null;
  }
  if (host === "localhost") return blockMsg;
  if (looksNumericHost(host)) return `拒绝无法解析的数字主机地址 "${host}"`;
  return null;
}

function redactError(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function canonHeaders(h: http.IncomingHttpHeaders): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const [k, v] of Object.entries(h)) {
    if (v === undefined) continue;
    out[canonical(k)] = Array.isArray(v) ? v.slice() : [v];
  }
  return out;
}

/** Issues exactly one request/response cycle (no redirect handling). */
function once(
  u: URL,
  method: string,
  headers: Record<string, string>,
  body: string,
  timeoutMs: number,
  insecure: boolean,
): Promise<RawResponse> {
  return new Promise((resolve, reject) => {
    const isHttps = u.protocol === "https:";
    const lib = isHttps ? https : http;
    const connectHost = u.hostname.replace(/^\[/, "").replace(/\]$/, "");

    const hdrs: Record<string, string> = {};
    for (const [name, value] of Object.entries(headers)) {
      const n = name.trim();
      if (n === "") continue;
      const ck = canonical(n);
      if (HOP_BY_HOP.has(ck)) continue;
      if (ck === "Host") {
        hdrs["Host"] = String(value).trim();
        continue;
      }
      hdrs[n] = value;
    }
    if (body.length > 0 && method !== "HEAD") {
      hdrs["Content-Length"] = String(Buffer.byteLength(body));
    }

    const opts: http.RequestOptions = {
      method,
      hostname: connectHost,
      port: u.port || (isHttps ? 443 : 80),
      path: u.pathname + u.search,
      headers: hdrs,
    };
    if (isHttps) (opts as https.RequestOptions).rejectUnauthorized = !insecure;

    let settled = false;
    const req = lib.request(opts, (res) => {
      const chunks: Buffer[] = [];
      let total = 0;
      res.on("data", (c: Buffer) => {
        const remaining = REPEATER_MAX_BODY + 1 - total;
        if (remaining > 0) chunks.push(c.length <= remaining ? c : c.subarray(0, remaining));
        total += c.length;
      });
      res.on("end", () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        let data = Buffer.concat(chunks);
        let truncated = false;
        if (total > REPEATER_MAX_BODY) {
          truncated = true;
          data = data.subarray(0, REPEATER_MAX_BODY);
        }
        const text = data.toString("utf8").replaceAll("\x00", "\uFFFD");
        resolve({
          status: res.statusCode ?? 0,
          statusMessage: res.statusMessage ?? "",
          httpVersion: res.httpVersion || "1.1",
          headers: res.headers,
          body: text,
          bodyTruncated: truncated,
          bodyBytes: data.length,
        });
      });
      res.on("error", (e) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        reject(e);
      });
    });
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      req.destroy(new Error("请求超时"));
    }, timeoutMs);
    req.on("error", (e) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(e);
    });
    if (body.length > 0 && method !== "HEAD") req.write(body);
    req.end();
  });
}

function buildResponse(r: RawResponse, started: number, url: string): RepeaterSendResponse {
  const statusText = r.statusMessage ? `${r.status} ${r.statusMessage}` : String(r.status);
  return {
    status: r.status,
    status_text: statusText,
    proto: `HTTP/${r.httpVersion}`,
    headers: canonHeaders(r.headers),
    body: r.body,
    body_truncated: r.bodyTruncated,
    body_bytes: r.bodyBytes,
    elapsed_ms: Date.now() - started,
    url,
  };
}

/**
 * Sends the request, following up to 10 same-host redirects. Network/redirect
 * errors are returned inline (HTTP 200 with `error`) to match the reference.
 */
export async function sendRepeater(
  target: URL,
  method: string,
  headers: Record<string, string>,
  body: string,
  timeoutMs: number,
  insecure: boolean,
): Promise<RepeaterSendResponse> {
  const started = Date.now();
  try {
    let current = target;
    let curMethod = method;
    let curBody = body;
    for (let hops = 0; hops <= 10; hops++) {
      const r = await once(current, curMethod, headers, curBody, timeoutMs, insecure);
      const location = r.headers["location"];
      const loc = Array.isArray(location) ? location[0] : location;
      if (r.status >= 300 && r.status < 400 && loc) {
        if (hops >= 10) throw new Error("重定向次数过多");
        const next = new URL(loc, current);
        if (next.host !== current.host) throw new Error(`拒绝跨主机重定向（${current.host} → ${next.host}）`);
        const block = repeaterCheckURL(next);
        if (block) throw new Error(block);
        if (r.status === 303 || ((r.status === 301 || r.status === 302) && curMethod === "POST")) {
          curMethod = "GET";
          curBody = "";
        }
        current = next;
        continue;
      }
      return buildResponse(r, started, current.toString());
    }
    throw new Error("重定向次数过多");
  } catch (err) {
    return {
      status: 0,
      status_text: "",
      proto: "",
      headers: {},
      body: "",
      body_truncated: false,
      body_bytes: 0,
      elapsed_ms: Date.now() - started,
      url: target.toString(),
      error: redactError(err),
    };
  }
}
