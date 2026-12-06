import * as http from "node:http";
import * as https from "node:https";
import * as net from "node:net";
import * as tls from "node:tls";
import { isIP } from "node:net";
import { DEFAULT_EGRESS_PROBES } from "./pool.js";
import { maskSecrets, validateProxyURL } from "./validate.js";

// Egress connectivity probe (mirrors server/egress_probe.go). Sends a real GET
// to an IP-echo endpoint — directly or through the given proxy — and reports the
// exit IP, latency, and per-target attempts. Supports direct, http/https
// (CONNECT), and socks5 proxies.
//
// Divergence from the reference: the reference blocks loopback/link-local probe
// targets at dial time. Here the probe target is operator-configured (settings
// egress_probe_url / the fixed defaults), so the safety check lives at the
// settings boundary (validateProbeURL) rather than the dial layer, which also
// keeps the primitive testable against a loopback echo server.

const USER_AGENT = "artex-x-Egress-Probe/1.0";
const MAX_BODY = 4096;

export interface EgressAttempt {
  url: string;
  ok: boolean;
  ip?: string;
  latency_ms: number;
  error?: string;
}

export interface EgressProbeResult {
  ok: boolean;
  exit_ip?: string;
  via?: string;
  via_label?: string;
  latency_ms: number;
  error?: string;
  probes: EgressAttempt[];
}

interface RawFetch {
  status: number;
  headers: Record<string, string>;
  body: Buffer;
}

/** Human label for a proxy scheme (mirrors schemeLabel). */
export function schemeLabel(scheme: string): string {
  switch (scheme.replace(/:$/, "").toLowerCase()) {
    case "http":
      return "HTTP 代理";
    case "https":
      return "HTTPS 代理";
    case "socks5":
    case "socks5h":
      return "SOCKS5 代理";
    default:
      return scheme.toUpperCase() + " 代理";
  }
}

function bareHost(hostname: string): string {
  return hostname.replace(/^\[/, "").replace(/\]$/, "");
}

function defaultPort(u: URL): number {
  if (u.port) return Number(u.port);
  if (u.protocol === "https:") return 443;
  if (u.protocol === "socks5:") return 1080;
  return 80;
}

function flattenHeaders(h: http.IncomingHttpHeaders): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(h)) {
    if (v === undefined) continue;
    out[k.toLowerCase()] = Array.isArray(v) ? (v[0] ?? "") : v;
  }
  return out;
}

/** Issues a single GET directly (honours http/https; no redirect handling). */
function directFetch(u: URL, timeoutMs: number): Promise<RawFetch> {
  return new Promise((resolve, reject) => {
    const isHttps = u.protocol === "https:";
    const mod = isHttps ? https : http;
    let settled = false;
    const req = mod.request(
      {
        method: "GET",
        hostname: bareHost(u.hostname),
        port: defaultPort(u),
        path: (u.pathname || "/") + u.search,
        headers: { "User-Agent": USER_AGENT, Accept: "*/*" },
      },
      (res) => {
        const chunks: Buffer[] = [];
        let total = 0;
        res.on("data", (c: Buffer) => {
          if (total < MAX_BODY) chunks.push(c.subarray(0, Math.max(0, MAX_BODY - total)));
          total += c.length;
        });
        res.on("end", () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve({ status: res.statusCode ?? 0, headers: flattenHeaders(res.headers), body: Buffer.concat(chunks) });
        });
        res.on("error", (e) => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          reject(e);
        });
      },
    );
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      req.destroy(new Error("context deadline exceeded"));
    }, timeoutMs);
    req.on("error", (e) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(e);
    });
    req.end();
  });
}

/** Runs a raw HTTP/1.1 GET over an already-tunneled socket. */
function rawHttpGet(sock: net.Socket, hostHeader: string, path: string, timeoutMs: number): Promise<RawFetch> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        resolve(parseRawResponse(Buffer.concat(chunks)));
      } catch (e) {
        reject(e);
      }
    };
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      sock.destroy();
      reject(new Error("context deadline exceeded"));
    }, timeoutMs);
    sock.on("data", (d: Buffer) => {
      if (total < MAX_BODY) chunks.push(d);
      total += d.length;
    });
    sock.on("end", finish);
    sock.on("close", finish);
    sock.on("error", (e) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(e);
    });
    const req =
      `GET ${path || "/"} HTTP/1.1\r\n` +
      `Host: ${hostHeader}\r\n` +
      `User-Agent: ${USER_AGENT}\r\n` +
      `Accept: */*\r\n` +
      `Connection: close\r\n\r\n`;
    sock.write(req);
  });
}

function decodeChunked(body: Buffer): Buffer {
  const out: Buffer[] = [];
  let pos = 0;
  while (pos < body.length) {
    const lineEnd = body.indexOf("\r\n", pos);
    if (lineEnd < 0) break;
    const sizeLine = body.subarray(pos, lineEnd).toString("latin1").split(";")[0]!.trim();
    const size = Number.parseInt(sizeLine, 16);
    if (!Number.isFinite(size) || size <= 0) break;
    const start = lineEnd + 2;
    out.push(body.subarray(start, start + size));
    pos = start + size + 2;
  }
  return Buffer.concat(out);
}

function parseRawResponse(buf: Buffer): RawFetch {
  const sep = buf.indexOf("\r\n\r\n");
  if (sep < 0) throw new Error("代理响应无效");
  const head = buf.subarray(0, sep).toString("latin1");
  const lines = head.split("\r\n");
  const statusLine = lines[0] ?? "";
  const status = Number.parseInt(statusLine.split(" ")[1] ?? "0", 10);
  const headers: Record<string, string> = {};
  for (let i = 1; i < lines.length; i++) {
    const idx = lines[i]!.indexOf(":");
    if (idx < 0) continue;
    headers[lines[i]!.slice(0, idx).trim().toLowerCase()] = lines[i]!.slice(idx + 1).trim();
  }
  let body = buf.subarray(sep + 4);
  if ((headers["transfer-encoding"] ?? "").toLowerCase().includes("chunked")) {
    body = decodeChunked(body);
  }
  return { status, headers, body };
}

/** Establishes an HTTP CONNECT tunnel to host:port through an http(s) proxy. */
function openHttpTunnel(proxy: URL, host: string, port: number, timeoutMs: number): Promise<net.Socket> {
  const isSecureProxy = proxy.protocol === "https:";
  const phost = bareHost(proxy.hostname);
  const pport = defaultPort(proxy);
  return new Promise((resolve, reject) => {
    const base = net.connect({ host: phost, port: pport });
    let settled = false;
    const timer = setTimeout(() => fail(new Error("context deadline exceeded")), timeoutMs);
    let active: net.Socket = base;
    const fail = (e: Error): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      active.destroy();
      reject(e);
    };
    const sendConnect = (s: net.Socket): void => {
      active = s;
      let head = `CONNECT ${host}:${port} HTTP/1.1\r\nHost: ${host}:${port}\r\n`;
      if (proxy.username) {
        const cred = Buffer.from(
          `${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`,
        ).toString("base64");
        head += `Proxy-Authorization: Basic ${cred}\r\n`;
      }
      head += "\r\n";
      let recv = "";
      const onData = (d: Buffer): void => {
        recv += d.toString("latin1");
        const idx = recv.indexOf("\r\n\r\n");
        if (idx < 0) return;
        s.removeListener("data", onData);
        const line = recv.slice(0, idx).split("\r\n")[0] ?? "";
        const code = Number.parseInt(line.split(" ")[1] ?? "0", 10);
        if (code !== 200) {
          fail(new Error(`代理 CONNECT 失败: ${line}`));
          return;
        }
        settled = true;
        clearTimeout(timer);
        resolve(s);
      };
      s.on("data", onData);
      s.write(head);
    };
    base.on("error", fail);
    base.once("connect", () => {
      if (!isSecureProxy) {
        sendConnect(base);
        return;
      }
      const secure = tls.connect({ socket: base, servername: phost });
      active = secure;
      secure.on("error", fail);
      secure.once("secureConnect", () => sendConnect(secure));
    });
  });
}

/** Establishes a SOCKS5 tunnel (no-auth or user/pass) to host:port. */
function openSocks5Tunnel(proxy: URL, host: string, port: number, timeoutMs: number): Promise<net.Socket> {
  const phost = bareHost(proxy.hostname);
  const pport = defaultPort(proxy);
  const user = proxy.username ? decodeURIComponent(proxy.username) : "";
  const pass = proxy.password ? decodeURIComponent(proxy.password) : "";
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host: phost, port: pport });
    let settled = false;
    let phase: "greeting" | "auth" | "connect" = "greeting";
    let buf = Buffer.alloc(0);
    const timer = setTimeout(() => fail(new Error("context deadline exceeded")), timeoutMs);
    function fail(e: Error): void {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      sock.destroy();
      reject(e);
    }
    const sendConnect = (): void => {
      phase = "connect";
      const h = Buffer.from(host);
      const req = Buffer.concat([
        Buffer.from([0x05, 0x01, 0x00, 0x03, h.length]),
        h,
        Buffer.from([(port >> 8) & 0xff, port & 0xff]),
      ]);
      sock.write(req);
    };
    sock.once("error", fail);
    sock.once("connect", () => {
      sock.write(user ? Buffer.from([0x05, 0x02, 0x00, 0x02]) : Buffer.from([0x05, 0x01, 0x00]));
    });
    sock.on("data", (d: Buffer) => {
      buf = Buffer.concat([buf, d]);
      if (phase === "greeting") {
        if (buf.length < 2) return;
        const method = buf[1]!;
        buf = buf.subarray(2);
        if (method === 0x02) {
          const u = Buffer.from(user);
          const p = Buffer.from(pass);
          sock.write(Buffer.concat([Buffer.from([0x01, u.length]), u, Buffer.from([p.length]), p]));
          phase = "auth";
        } else if (method === 0x00) {
          sendConnect();
        } else {
          fail(new Error("SOCKS5 无可用认证方式"));
        }
        return;
      }
      if (phase === "auth") {
        if (buf.length < 2) return;
        if (buf[0] !== 0x01 || buf[1] !== 0x00) {
          fail(new Error("SOCKS5 认证失败"));
          return;
        }
        buf = buf.subarray(2);
        sendConnect();
        return;
      }
      // connect reply
      if (buf.length < 4) return;
      const atyp = buf[3]!;
      let need = 0;
      if (atyp === 0x01) need = 4 + 4 + 2;
      else if (atyp === 0x03) {
        if (buf.length < 5) return;
        need = 5 + buf[4]! + 2;
      } else if (atyp === 0x04) need = 4 + 16 + 2;
      else {
        fail(new Error("SOCKS5 应答地址类型无效"));
        return;
      }
      if (buf.length < need) return;
      const rep = buf[1]!;
      if (rep !== 0x00) {
        fail(new Error(`SOCKS5 连接失败 code=${rep}`));
        return;
      }
      buf = buf.subarray(need);
      settled = true;
      clearTimeout(timer);
      sock.removeAllListeners("data");
      resolve(sock);
    });
  });
}

async function proxiedFetch(target: URL, proxy: URL, timeoutMs: number): Promise<RawFetch> {
  const host = bareHost(target.hostname);
  const port = defaultPort(target);
  const tunnel =
    proxy.protocol === "socks5:"
      ? await openSocks5Tunnel(proxy, host, port, timeoutMs)
      : await openHttpTunnel(proxy, host, port, timeoutMs);
  if (target.protocol === "https:") {
    const secure = await new Promise<tls.TLSSocket>((resolve, reject) => {
      const t = tls.connect({ socket: tunnel, servername: host, rejectUnauthorized: true });
      t.once("secureConnect", () => resolve(t));
      t.once("error", reject);
    });
    try {
      return await rawHttpGet(secure, host, (target.pathname || "/") + target.search, timeoutMs);
    } finally {
      secure.destroy();
    }
  }
  try {
    return await rawHttpGet(tunnel, host, (target.pathname || "/") + target.search, timeoutMs);
  } finally {
    tunnel.destroy();
  }
}

/** Fetches one target (directly or via proxy) following up to 3 same-host redirects. */
async function probeOne(target: string, proxy: URL | null, timeoutMs: number): Promise<string> {
  const originHost = new URL(target).host;
  let cur = new URL(target);
  for (let hop = 0; hop <= 3; hop++) {
    const r = proxy ? await proxiedFetch(cur, proxy, timeoutMs) : await directFetch(cur, timeoutMs);
    if (r.status >= 300 && r.status < 400) {
      const loc = r.headers["location"];
      if (loc) {
        if (hop >= 3) throw new Error("重定向次数过多");
        const next = new URL(loc, cur);
        if (next.host !== originHost) throw new Error(`拒绝跨主机重定向（${originHost} → ${next.host}）`);
        cur = next;
        continue;
      }
    }
    if (r.status !== 200) throw new Error(`HTTP ${r.status}`);
    return extractIP(r.body);
  }
  throw new Error("重定向次数过多");
}

function extractIP(body: Buffer): string {
  const text = body.toString("utf8").trim();
  try {
    const v = JSON.parse(text) as { ip?: unknown };
    if (typeof v.ip === "string" && v.ip.trim() !== "") {
      const ip = v.ip.trim();
      if (isIP(ip) === 0) throw new Error("响应里的 ip 字段不是合法 IP");
      return ip;
    }
  } catch (err) {
    if (err instanceof Error && err.message === "响应里的 ip 字段不是合法 IP") throw err;
    // Not JSON; fall through to plain-text handling.
  }
  if (isIP(text) !== 0) return text;
  throw new Error(`无法从响应中解析出 IP（收到 ${body.length} 字节，可能是反爬页或代理错误页）`);
}

/**
 * Probes egress through the given proxy (empty = direct). Returns the first
 * successful target's exit IP, with every attempt recorded for diagnostics.
 */
export async function probeEgress(
  proxyRaw: string,
  probes: string[],
  timeoutMs: number,
): Promise<EgressProbeResult> {
  const start = Date.now();
  let proxy: URL | null = null;
  if (proxyRaw.trim() !== "") {
    try {
      proxy = validateProxyURL(proxyRaw);
    } catch (err) {
      return { ok: false, error: maskSecrets((err as Error).message), latency_ms: Date.now() - start, probes: [] };
    }
  }
  const attempts: EgressAttempt[] = [];
  for (const target of probes) {
    const t0 = Date.now();
    try {
      const ip = await probeOne(target, proxy, timeoutMs);
      attempts.push({ url: maskSecrets(target), ok: true, ip, latency_ms: Date.now() - t0 });
      const scheme = proxy ? proxy.protocol.replace(/:$/, "") : "direct";
      return {
        ok: true,
        exit_ip: ip,
        via: scheme,
        via_label: proxy ? schemeLabel(proxy.protocol) : "直连",
        latency_ms: Date.now() - start,
        probes: attempts,
      };
    } catch (err) {
      attempts.push({
        url: maskSecrets(target),
        ok: false,
        latency_ms: Date.now() - t0,
        error: maskSecrets((err as Error).message),
      });
    }
  }
  return { ok: false, error: "全部探测地址均失败", latency_ms: Date.now() - start, probes: attempts };
}

/** True for a literal loopback/link-local/unspecified/multicast IP. */
function probeBlockedIp(ip: string): boolean {
  const fam = isIP(ip);
  if (fam === 4) {
    const o = ip.split(".").map((x) => Number.parseInt(x, 10));
    if (o[0] === 127) return true; // loopback
    if (o[0] === 0 && o[1] === 0 && o[2] === 0) return true; // unspecified
    if (o[0] === 169 && o[1] === 254) return true; // link-local
    if (o[0]! >= 224 && o[0]! <= 239) return true; // multicast
    if (ip === "255.255.255.255") return true;
    return false;
  }
  if (fam === 6) {
    return ip === "::" || ip === "::1" || /^fe[89ab]/i.test(ip) || /^ff/i.test(ip);
  }
  return false;
}

/** Rejects loopback/link-local probe targets (RFC1918 stays allowed). */
export function probeCheckURL(u: URL): void {
  let host = u.hostname.trim();
  host = bareHost(host);
  if (host.endsWith(".")) host = host.slice(0, -1);
  const zone = host.indexOf("%");
  if (zone >= 0) host = host.slice(0, zone);
  if (isIP(host) !== 0 && probeBlockedIp(host)) {
    throw new Error("拒绝访问本机/链路本地地址");
  }
  if (host.toLowerCase() === "localhost") {
    throw new Error("拒绝访问本机/链路本地地址");
  }
}

/** Validates a custom egress probe URL at the settings boundary. */
export function validateProbeURL(raw: string): string {
  const trimmed = raw.trim();
  let u: URL;
  try {
    u = new URL(trimmed);
  } catch {
    throw new Error("probe_url 不是合法 URL");
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") {
    throw new Error("probe_url 只支持 http / https");
  }
  if (!u.hostname) throw new Error("probe_url 缺少主机名");
  probeCheckURL(u);
  return trimmed;
}

export { DEFAULT_EGRESS_PROBES };
