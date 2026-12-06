import http from "node:http";
import https from "node:https";
import tls from "node:tls";

// Web-search connectivity probe (mirrors norma/tool/websearch.go WebSearchProbe +
// agent/deepseek_search.go DeepSeekSearchProbe). Used by
// POST /api/settings/web-search/test to verify a backend/key/proxy combo reaches
// a search API. Backends: ddgs (keyless scrape), brave-free, tavily, keenable
// (WebSearchProbe); deepseek (its own /v1/tools/search endpoint).

export interface SearchResult {
  title: string;
  url: string;
  description: string;
  position: number;
}

export interface WebSearchConfig {
  backend: string;
  braveKey: string;
  tavilyKey: string;
  keenableKey?: string;
  keenableTitle?: string;
  proxy: string;
}

interface Endpoints {
  ddgs: string;
  brave: string;
  tavily: string;
  keenablePublic: string;
  keenableKeyed: string;
  deepseek: string;
}

const REAL_ENDPOINTS: Endpoints = {
  ddgs: "https://html.duckduckgo.com/html/",
  brave: "https://api.search.brave.com/res/v1/web/search",
  tavily: "https://api.tavily.com/search",
  keenablePublic: "https://api.keenable.ai/v1/search/public",
  keenableKeyed: "https://api.keenable.ai/v1/search",
  deepseek: "https://api.deepseek.com/v1/tools/search",
};

// Test seam: point providers at a loopback mock instead of the real hosts. Only
// tests set this; production always uses REAL_ENDPOINTS.
let endpoints: Endpoints = REAL_ENDPOINTS;
export function setSearchEndpointsForTest(overrides: Partial<Endpoints> | null): void {
  endpoints = overrides ? { ...REAL_ENDPOINTS, ...overrides } : REAL_ENDPOINTS;
}

const MAX_BYTES = 2 << 20;
const DEFAULT_TIMEOUT_MS = 30_000;

// --- minimal HTTP client (direct or via an http(s) proxy) -------------------

interface FetchOptions {
  method: string;
  headers: Record<string, string>;
  body?: string;
  proxy: string;
  timeoutMs?: number;
}

interface FetchResult {
  status: number;
  text: string;
}

function proxyAuth(proxy: URL): string | undefined {
  if (!proxy.username && !proxy.password) return undefined;
  const cred = `${decodeURIComponent(proxy.username)}:${decodeURIComponent(proxy.password)}`;
  return `Basic ${Buffer.from(cred).toString("base64")}`;
}

function collect(res: http.IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    res.on("data", (c: Buffer) => {
      size += c.length;
      if (size <= MAX_BYTES) chunks.push(c);
    });
    res.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    res.on("error", reject);
  });
}

async function directRequest(u: URL, o: FetchOptions): Promise<FetchResult> {
  const mod = u.protocol === "https:" ? https : http;
  return new Promise((resolve, reject) => {
    const req = mod.request(u, { method: o.method, headers: o.headers, timeout: o.timeoutMs ?? DEFAULT_TIMEOUT_MS }, (res) => {
      collect(res).then((text) => resolve({ status: res.statusCode ?? 0, text }), reject);
    });
    req.on("timeout", () => req.destroy(new Error("请求超时")));
    req.on("error", reject);
    if (o.body) req.write(o.body);
    req.end();
  });
}

// Plain-HTTP target through an HTTP proxy: the proxy takes an absolute-URI path.
function proxyHttpRequest(proxy: URL, target: URL, o: FetchOptions): Promise<FetchResult> {
  const headers: Record<string, string> = { ...o.headers, Host: target.host };
  const auth = proxyAuth(proxy);
  if (auth) headers["Proxy-Authorization"] = auth;
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: proxy.hostname, port: Number(proxy.port) || 80, method: o.method, path: target.toString(), headers, timeout: o.timeoutMs ?? DEFAULT_TIMEOUT_MS },
      (res) => collect(res).then((text) => resolve({ status: res.statusCode ?? 0, text }), reject),
    );
    req.on("timeout", () => req.destroy(new Error("请求超时")));
    req.on("error", reject);
    if (o.body) req.write(o.body);
    req.end();
  });
}

// HTTPS target through an HTTP proxy: CONNECT tunnel, then a raw HTTP/1.1
// request over TLS (Connection: close so we read to EOF).
function proxyHttpsRequest(proxy: URL, target: URL, o: FetchOptions): Promise<FetchResult> {
  return new Promise((resolve, reject) => {
    const auth = proxyAuth(proxy);
    const connectHeaders: Record<string, string> = {};
    if (auth) connectHeaders["Proxy-Authorization"] = auth;
    const connectReq = http.request({
      host: proxy.hostname,
      port: Number(proxy.port) || 80,
      method: "CONNECT",
      path: `${target.hostname}:${target.port || 443}`,
      headers: connectHeaders,
      timeout: o.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    });
    connectReq.on("connect", (res, socket) => {
      if (res.statusCode !== 200) {
        socket.destroy();
        reject(new Error(`代理 CONNECT 失败：HTTP ${res.statusCode}`));
        return;
      }
      const tlsSock = tls.connect({ socket, servername: target.hostname }, () => {
        const lines = [`${o.method} ${target.pathname}${target.search} HTTP/1.1`, `Host: ${target.host}`];
        for (const [k, v] of Object.entries(o.headers)) lines.push(`${k}: ${v}`);
        lines.push("Connection: close");
        let raw = lines.join("\r\n") + "\r\n\r\n";
        if (o.body) raw += o.body;
        tlsSock.write(raw);
      });
      const chunks: Buffer[] = [];
      let size = 0;
      tlsSock.on("data", (c: Buffer) => {
        size += c.length;
        if (size <= MAX_BYTES) chunks.push(c);
      });
      tlsSock.on("end", () => resolve(parseRawResponse(Buffer.concat(chunks))));
      tlsSock.on("error", reject);
      tlsSock.setTimeout(o.timeoutMs ?? DEFAULT_TIMEOUT_MS, () => tlsSock.destroy(new Error("请求超时")));
    });
    connectReq.on("timeout", () => connectReq.destroy(new Error("请求超时")));
    connectReq.on("error", reject);
    connectReq.end();
  });
}

function parseRawResponse(buf: Buffer): FetchResult {
  const sep = buf.indexOf("\r\n\r\n");
  if (sep < 0) throw new Error("无法解析代理响应");
  const head = buf.subarray(0, sep).toString("latin1").split("\r\n");
  const status = Number.parseInt((head[0] ?? "").split(" ")[1] ?? "0", 10) || 0;
  const headers: Record<string, string> = {};
  for (const line of head.slice(1)) {
    const i = line.indexOf(":");
    if (i > 0) headers[line.slice(0, i).trim().toLowerCase()] = line.slice(i + 1).trim();
  }
  let body = buf.subarray(sep + 4);
  if ((headers["transfer-encoding"] ?? "").toLowerCase().includes("chunked")) {
    body = decodeChunked(body);
  }
  return { status, text: body.toString("utf8") };
}

function decodeChunked(buf: Buffer): Buffer {
  const out: Buffer[] = [];
  let pos = 0;
  while (pos < buf.length) {
    const lineEnd = buf.indexOf("\r\n", pos);
    if (lineEnd < 0) break;
    const size = Number.parseInt(buf.subarray(pos, lineEnd).toString("latin1").trim(), 16);
    if (!Number.isFinite(size) || size === 0) break;
    const start = lineEnd + 2;
    out.push(buf.subarray(start, start + size));
    pos = start + size + 2;
  }
  return Buffer.concat(out);
}

async function httpFetch(url: string, o: FetchOptions): Promise<FetchResult> {
  const target = new URL(url);
  if (o.proxy.trim() === "") return directRequest(target, o);
  const proxy = new URL(o.proxy.trim());
  if (proxy.protocol === "https:") throw new Error("暂不支持 https 代理测试");
  return target.protocol === "https:" ? proxyHttpsRequest(proxy, target, o) : proxyHttpRequest(proxy, target, o);
}

function withContentType(headers: Record<string, string>, body: string | undefined): Record<string, string> {
  const h: Record<string, string> = { ...headers, "Accept-Encoding": "identity" };
  if (body !== undefined && h["Content-Length"] === undefined) h["Content-Length"] = String(Buffer.byteLength(body));
  return h;
}

// --- result assembly --------------------------------------------------------

function makeResult(title: string, url: string, description: string, position: number): SearchResult {
  return { title, url, description, position };
}

// --- providers --------------------------------------------------------------

async function searchBrave(cfg: WebSearchConfig, query: string, limit: number): Promise<SearchResult[]> {
  const key = cfg.braveKey.trim();
  if (key === "") throw new Error('web_search: backend "brave-free" requires a Brave Search API key');
  const count = Math.min(limit, 20);
  const u = new URL(endpoints.brave);
  u.searchParams.set("q", query);
  u.searchParams.set("count", String(count));
  const { status, text } = await httpFetch(u.toString(), {
    method: "GET",
    headers: withContentType({ Accept: "application/json", "X-Subscription-Token": key }, undefined),
    proxy: cfg.proxy,
  });
  if (status !== 200) throw new Error(`Brave Search returned HTTP ${status}`);
  let payload: { web?: { results?: Array<{ title?: string; url?: string; description?: string }> } };
  try {
    payload = JSON.parse(text);
  } catch {
    throw new Error("could not parse Brave Search response");
  }
  const rows = payload.web?.results ?? [];
  const out: SearchResult[] = [];
  for (const r of rows) {
    if (out.length >= limit) break;
    out.push(makeResult(r.title ?? "", r.url ?? "", r.description ?? "", out.length + 1));
  }
  return out;
}

async function searchTavily(cfg: WebSearchConfig, query: string, limit: number): Promise<SearchResult[]> {
  const key = cfg.tavilyKey.trim();
  if (key === "") throw new Error('web_search: backend "tavily" requires a Tavily API key');
  const body = JSON.stringify({ api_key: key, query, max_results: Math.min(limit, 20), search_depth: "basic" });
  const { status, text } = await httpFetch(endpoints.tavily, {
    method: "POST",
    headers: withContentType({ "Content-Type": "application/json", Accept: "application/json" }, body),
    body,
    proxy: cfg.proxy,
  });
  if (status !== 200) throw new Error(`Tavily Search returned HTTP ${status}`);
  let payload: { results?: Array<{ title?: string; url?: string; content?: string }> };
  try {
    payload = JSON.parse(text);
  } catch {
    throw new Error("could not parse Tavily Search response");
  }
  const out: SearchResult[] = [];
  for (const r of payload.results ?? []) {
    if (out.length >= limit) break;
    out.push(makeResult(r.title ?? "", r.url ?? "", r.content ?? "", out.length + 1));
  }
  return out;
}

async function searchKeenable(cfg: WebSearchConfig, query: string, limit: number): Promise<SearchResult[]> {
  const key = (cfg.keenableKey ?? "").trim();
  const title = (cfg.keenableTitle ?? "").trim() || "Norma";
  if (/[\x00-\x1f\x7f]/.test(title)) throw new Error("web_search: Keenable title must not contain control characters or newlines");
  const maxResults = limit < 1 ? 5 : Math.min(limit, 20);
  const body = JSON.stringify({ query, mode: "pro", max_results: maxResults, snippet_max_length: 2000 });
  const headers: Record<string, string> = { "Content-Type": "application/json", Accept: "application/json", "X-Keenable-Title": title };
  if (key !== "") headers["X-API-Key"] = key;
  const endpoint = key !== "" ? endpoints.keenableKeyed : endpoints.keenablePublic;
  const { status, text } = await httpFetch(endpoint, {
    method: "POST",
    headers: withContentType(headers, body),
    body,
    proxy: cfg.proxy,
  });
  if (status === 429) throw new Error("Keenable Search rate limited (HTTP 429)");
  if (status !== 200) throw new Error(`Keenable Search returned HTTP ${status}`);
  let payload: { results?: Array<{ title?: string; url?: string; snippet?: string }> };
  try {
    payload = JSON.parse(text);
  } catch {
    throw new Error("could not parse Keenable Search response");
  }
  const out: SearchResult[] = [];
  for (const r of payload.results ?? []) {
    if (!r.url) continue;
    if (out.length >= limit) break;
    out.push(makeResult(r.title ?? "", r.url, r.snippet ?? "", out.length + 1));
  }
  return out;
}

// DuckDuckGo HTML scrape (unofficial). Best-effort regex extraction of the
// result__a anchors and result__snippet blocks, paired by document order.
async function searchDDGS(cfg: WebSearchConfig, query: string, limit: number): Promise<SearchResult[]> {
  const body = new URLSearchParams({ q: query, kl: "wt-wt" }).toString();
  const { status, text } = await httpFetch(endpoints.ddgs, {
    method: "POST",
    headers: withContentType(
      {
        "Content-Type": "application/x-www-form-urlencoded",
        "User-Agent": "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0",
        Referer: "https://html.duckduckgo.com/",
      },
      body,
    ),
    body,
    proxy: cfg.proxy,
  });
  if (status === 202 || status === 429) throw new Error(`DuckDuckGo is rate-limiting (HTTP ${status}); try again later or switch backend`);
  if (status !== 200) throw new Error(`DuckDuckGo returned HTTP ${status}`);

  const hits: Array<{ title: string; href: string }> = [];
  const anchorRe = /<a[^>]*class="[^"]*result__a[^"]*"[^>]*href="([^"]+)"[^>]*>([\s\S]*?)<\/a>/g;
  let m: RegExpExecArray | null;
  while ((m = anchorRe.exec(text)) !== null) {
    hits.push({ href: unwrapDDGHref(decodeEntities(m[1]!)), title: stripTags(m[2]!) });
  }
  const snippets: string[] = [];
  const snippetRe = /class="[^"]*result__snippet[^"]*"[^>]*>([\s\S]*?)<\/(?:a|div|span)>/g;
  while ((m = snippetRe.exec(text)) !== null) snippets.push(stripTags(m[1]!));

  const out: SearchResult[] = [];
  for (let i = 0; i < hits.length; i++) {
    if (out.length >= limit) break;
    const h = hits[i]!;
    if (h.href === "") continue;
    out.push(makeResult(h.title, h.href, snippets[i] ?? "", out.length + 1));
  }
  return out;
}

/** Runs a one-off search with cfg (mirrors WebSearchProbe). */
export async function webSearchProbe(cfg: WebSearchConfig, query: string, limit: number): Promise<SearchResult[]> {
  const lim = limit <= 0 ? 3 : limit;
  switch ((cfg.backend || "ddgs").toLowerCase().trim()) {
    case "ddgs":
      return searchDDGS(cfg, query, lim);
    case "brave-free":
      return searchBrave(cfg, query, lim);
    case "tavily":
      return searchTavily(cfg, query, lim);
    case "keenable":
      return searchKeenable(cfg, query, lim);
    default:
      throw new Error(`web_search: unknown backend "${cfg.backend}"`);
  }
}

/** DeepSeek's independent search API probe (mirrors DeepSeekSearchProbe). */
export async function deepSeekSearchProbe(key: string, proxy: string, query: string, count: number): Promise<number> {
  const k = key.trim();
  if (k === "") throw new Error("DeepSeek Search API Key is required");
  const body = JSON.stringify({ query, count });
  const { status, text } = await httpFetch(endpoints.deepseek, {
    method: "POST",
    headers: withContentType({ Authorization: `Bearer ${k}`, "Content-Type": "application/json" }, body),
    body,
    proxy,
  });
  let payload: Record<string, unknown>;
  try {
    payload = JSON.parse(text);
  } catch {
    throw new Error("DeepSeek returned invalid JSON");
  }
  if (status < 200 || status >= 300) {
    throw new Error(`DeepSeek search returned HTTP ${status}: ${JSON.stringify(payload.error ?? "")}`);
  }
  for (const field of ["results", "data", "items"]) {
    const arr = payload[field];
    if (Array.isArray(arr) && arr.length > 0) return arr.length;
  }
  throw new Error("DeepSeek search response did not contain results");
}

// --- small helpers ----------------------------------------------------------

function stripTags(s: string): string {
  return decodeEntities(s.replace(/<[^>]*>/g, " ")).replace(/\s+/g, " ").trim();
}

function decodeEntities(s: string): string {
  return s
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&nbsp;/g, " ");
}

function unwrapDDGHref(href: string): string {
  if (href === "") return "";
  let h = href;
  if (h.startsWith("//")) h = "https:" + h;
  try {
    const u = new URL(h);
    const target = u.searchParams.get("uddg");
    if (target) return target;
  } catch {
    return href;
  }
  if (h.startsWith("http://") || h.startsWith("https://")) return h;
  return "";
}
