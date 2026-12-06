import type { FastifyRequest } from "fastify";

// /mcp source allowlist + trusted reverse proxies (mirrors server/mcp_server_access.go).
// The allowlist is a second gate before the token check: a request from a
// non-allowlisted source is rejected even with a valid token. Behind a reverse
// proxy the TCP peer is always the proxy, so only registered trusted proxies have
// their X-Forwarded-For believed — otherwise anyone could self-report a source.

export interface McpAccessConfig {
  allowed_ips: string[];
  trusted_proxies: string[];
}

interface ParsedPrefix {
  value: bigint; // masked network value (within `width` bits)
  width: number; // address family width: 32 (v4) or 128 (v6)
  prefix: number; // prefix length, 0..width
  single: boolean;
  canonical: string;
}

class AccessError extends Error {}

// --- address parsing (IPv4 + IPv6, BigInt) ----------------------------------

function parseIPv4(s: string): bigint | null {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  let val = 0n;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    val = (val << 8n) | BigInt(n);
  }
  return val;
}

function expandEmbeddedV4(groups: string[]): string[] | null {
  if (groups.length === 0) return groups;
  const last = groups[groups.length - 1]!;
  if (!last.includes(".")) return groups;
  const v4 = parseIPv4(last);
  if (v4 === null) return null;
  const hi = (v4 >> 16n) & 0xffffn;
  const lo = v4 & 0xffffn;
  return [...groups.slice(0, -1), hi.toString(16), lo.toString(16)];
}

function parseIPv6(s: string): bigint | null {
  s = s.split("%")[0]!; // strip zone id
  let groups: string[];
  if (s.includes("::")) {
    if (s.indexOf("::") !== s.lastIndexOf("::")) return null; // only one ::
    const [headRaw, tailRaw] = s.split("::") as [string, string];
    const head = expandEmbeddedV4(headRaw === "" ? [] : headRaw.split(":"));
    const tail = expandEmbeddedV4(tailRaw === "" ? [] : tailRaw.split(":"));
    if (head === null || tail === null) return null;
    const missing = 8 - (head.length + tail.length);
    if (missing < 1) return null;
    groups = [...head, ...Array<string>(missing).fill("0"), ...tail];
  } else {
    const conv = expandEmbeddedV4(s.split(":"));
    if (conv === null) return null;
    groups = conv;
  }
  if (groups.length !== 8) return null;
  let val = 0n;
  for (const g of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
    val = (val << 16n) | BigInt(Number.parseInt(g, 16));
  }
  return val;
}

interface ParsedAddr {
  value: bigint;
  bits: number;
}

function parseAddr(s: string): ParsedAddr | null {
  const raw = s.trim();
  if (raw === "") return null;
  if (raw.includes(":")) {
    // Map IPv4-mapped ::ffff:a.b.c.d down to IPv4.
    const m = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(raw);
    if (m) {
      const v4 = parseIPv4(m[1]!);
      return v4 === null ? null : { value: v4, bits: 32 };
    }
    const v6 = parseIPv6(raw);
    return v6 === null ? null : { value: v6, bits: 128 };
  }
  const v4 = parseIPv4(raw);
  return v4 === null ? null : { value: v4, bits: 32 };
}

// Network mask for a `prefix`-length prefix inside an address `width` bits wide.
function maskFor(prefix: number, width: number): bigint {
  if (prefix <= 0) return 0n;
  if (prefix >= width) return (1n << BigInt(width)) - 1n;
  return ((1n << BigInt(prefix)) - 1n) << BigInt(width - prefix);
}

function formatIPv4(v: bigint): string {
  const oct = [24n, 16n, 8n, 0n].map((shift) => Number((v >> shift) & 0xffn));
  return oct.join(".");
}

function formatIPv6(v: bigint): string {
  const groups: number[] = [];
  for (let i = 7; i >= 0; i--) groups.push(Number((v >> BigInt(i * 16)) & 0xffffn));
  // RFC5952: compress the longest run (>=2) of zero groups.
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (groups[i] === 0) {
      let j = i;
      while (j < 8 && groups[j] === 0) j++;
      if (j - i > bestLen) {
        bestLen = j - i;
        bestStart = i;
      }
      i = j;
    } else i++;
  }
  const hex = groups.map((g) => g.toString(16));
  if (bestLen < 2) return hex.join(":");
  const left = hex.slice(0, bestStart).join(":");
  const right = hex.slice(bestStart + bestLen).join(":");
  return `${left}::${right}`;
}

function formatAddr(value: bigint, bits: number): string {
  return bits === 32 ? formatIPv4(value) : formatIPv6(value);
}

function parseEntry(raw: string): ParsedPrefix {
  const entry = raw.trim();
  let addrStr: string;
  let bits: number;
  if (entry.includes("/")) {
    const idx = entry.lastIndexOf("/");
    addrStr = entry.slice(0, idx);
    const bitsStr = entry.slice(idx + 1);
    if (!/^\d{1,3}$/.test(bitsStr)) throw new AccessError(`"${entry}" 不是有效的 IP 或 CIDR`);
    bits = Number(bitsStr);
  } else {
    addrStr = entry;
    bits = -1; // single IP → full length
  }
  const parsed = parseAddr(addrStr);
  if (!parsed) throw new AccessError(`"${entry}" 不是有效的 IP 或 CIDR`);
  const prefix = bits === -1 ? parsed.bits : bits;
  if (prefix < 0 || prefix > parsed.bits) throw new AccessError(`"${entry}" 不是有效的 IP 或 CIDR`);
  const network = parsed.value & maskFor(prefix, parsed.bits);
  const single = prefix === parsed.bits;
  const canonical = single
    ? formatAddr(network, parsed.bits)
    : `${formatAddr(network, parsed.bits)}/${prefix}`;
  return { value: network, width: parsed.bits, prefix, single, canonical };
}

/**
 * Reports whether `ip` falls inside the CIDR `cidr` (family must match). Malformed
 * input yields false. Reuses the BigInt parser above; mirrors net.ParseCIDR
 * + ipnet.Contains used by the asset intercept gate.
 */
export function ipInCidr(ip: string, cidr: string): boolean {
  let prefix: ParsedPrefix;
  try {
    prefix = parseEntry(cidr);
  } catch {
    return false;
  }
  const addr = parseAddr(ip);
  if (!addr || addr.bits !== prefix.width) return false;
  return (addr.value & maskFor(prefix.prefix, prefix.width)) === prefix.value;
}

/** Validates + canonicalises a list of IP/CIDR entries (deduped, input order). */
export function parseAccessList(entries: string[]): ParsedPrefix[] {
  const out: ParsedPrefix[] = [];
  const seen = new Set<string>();
  for (const raw of entries) {
    if (raw.trim() === "") continue;
    const p = parseEntry(raw);
    const key = `${p.value}/${p.width}/${p.prefix}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(p);
  }
  if (out.length > 200) throw new AccessError("最多 200 条");
  return out;
}

/** Validates a config and returns its canonical stored form. Throws on bad input. */
export function normalizeAccessConfig(cfg: McpAccessConfig): McpAccessConfig {
  let allowed: ParsedPrefix[];
  let proxies: ParsedPrefix[];
  try {
    allowed = parseAccessList(cfg.allowed_ips ?? []);
  } catch (e) {
    throw new AccessError(`来源白名单：${(e as Error).message}`);
  }
  try {
    proxies = parseAccessList(cfg.trusted_proxies ?? []);
  } catch (e) {
    throw new AccessError(`可信代理：${(e as Error).message}`);
  }
  return { allowed_ips: allowed.map((p) => p.canonical), trusted_proxies: proxies.map((p) => p.canonical) };
}

function contains(prefixes: ParsedPrefix[], addr: ParsedAddr): boolean {
  for (const p of prefixes) {
    if (p.width !== addr.bits) continue;
    const mask = maskFor(p.prefix, p.width);
    if ((addr.value & mask) === p.value) return true;
  }
  return false;
}

export interface ResolvedAccess {
  /** Canonical client address, or "" when the peer address is unparseable. */
  client_ip: string;
  /** Whether the resolved client passes the allowlist (empty allowlist = allow all). */
  allowed: boolean;
}

/**
 * Resolves the request source exactly as /mcp would: the TCP peer unless it is a
 * trusted proxy, in which case X-Forwarded-For is walked right-to-left skipping
 * trusted proxies. Returns the canonical IP and whether it may call /mcp.
 */
export function resolveAccess(req: FastifyRequest, cfg: McpAccessConfig): ResolvedAccess {
  const allowedPrefixes = safeParse(cfg.allowed_ips);
  const proxyPrefixes = safeParse(cfg.trusted_proxies);

  const peerRaw = req.socket?.remoteAddress ?? "";
  let peer = parseAddr(peerRaw);
  let client = peer;

  if (peer && contains(proxyPrefixes, peer)) {
    const xff = req.headers["x-forwarded-for"];
    const hopStr = Array.isArray(xff) ? xff.join(",") : typeof xff === "string" ? xff : "";
    const hops = hopStr.split(",");
    for (let i = hops.length - 1; i >= 0; i--) {
      const hop = parseAddr(hops[i]!.trim());
      if (!hop) break; // malformed hop ends the trusted chain
      client = hop;
      if (!contains(proxyPrefixes, hop)) break;
    }
  }

  if (!client) return { client_ip: "", allowed: allowedPrefixes.length === 0 };
  const clientIp = formatAddr(client.value, client.bits);
  const allowed = allowedPrefixes.length === 0 || contains(allowedPrefixes, client);
  return { client_ip: clientIp, allowed };
}

/** Permits check for an already-resolved client (used by the runtime /mcp gate). */
export function permitsAddress(cfg: McpAccessConfig, ip: string): boolean {
  const allowedPrefixes = safeParse(cfg.allowed_ips);
  if (allowedPrefixes.length === 0) return true;
  const addr = parseAddr(ip);
  return addr ? contains(allowedPrefixes, addr) : false;
}

function safeParse(entries: string[]): ParsedPrefix[] {
  try {
    return parseAccessList(entries);
  } catch {
    return [];
  }
}
