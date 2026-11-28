// Proxy URL validation + secret masking (mirrors traffic.ValidateProxyURL and
// server.maskSecrets). A single shared definition keeps "what counts as a valid
// proxy" identical across the pool, egress probe, and settings surfaces.

// Matches the user:pass@ portion of a URL so credentials never leak into API
// responses, switch logs, or probe error strings.
const USERINFO_RE = /:\/\/[^/@\s]+@/;

/** Replaces URL userinfo with `***` (mirrors server.maskSecrets). */
export function maskSecrets(s: string): string {
  return s.replace(USERINFO_RE, "://***@");
}

const PROXY_SCHEMES = new Set(["http", "https", "socks5"]);
const SCHEME_RE = /^([a-zA-Z][a-zA-Z0-9+.-]*):\/\//;

/**
 * Validates a proxy address. Accepts http/https/socks5 and requires a host.
 * Throws an Error with a user-facing (masked-safe) message otherwise.
 */
export function validateProxyURL(raw: string): URL {
  const trimmed = raw.trim();
  const m = SCHEME_RE.exec(trimmed);
  if (!m) {
    throw new Error(`代理 ${trimmed} 缺少协议(用 http://、https:// 或 socks5://)`);
  }
  const scheme = m[1]!.toLowerCase();
  if (!PROXY_SCHEMES.has(scheme)) {
    throw new Error(`不支持的代理协议 ${scheme}(用 http、https 或 socks5)`);
  }
  let u: URL;
  try {
    u = new URL(trimmed);
  } catch {
    throw new Error(`代理 ${trimmed} 缺少主机地址`);
  }
  if (!u.hostname) {
    throw new Error(`代理 ${trimmed} 缺少主机地址`);
  }
  return u;
}

/** Lowercased scheme + host canonical key; "" for unparseable input. */
export function proxyURLKey(u: URL | null): string {
  if (!u) return "";
  const v = new URL(u.toString());
  v.host = v.host.toLowerCase();
  v.protocol = v.protocol.toLowerCase();
  return v.toString();
}

/** Canonical key from a raw URL, or a lowercased trim when it will not parse. */
export function proxyURLKeyRaw(raw: string): string {
  try {
    return proxyURLKey(validateProxyURL(raw));
  } catch {
    return raw.trim().toLowerCase();
  }
}

/** Trims and strips trailing slashes only (no validation); used for comparisons. */
export function normalizeProxy(raw: string): string {
  return raw.trim().replace(/\/+$/, "");
}
