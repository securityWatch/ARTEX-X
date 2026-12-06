import { createRequire } from "node:module";
import { createHash } from "node:crypto";
import { mkdirSync, readdirSync, readFileSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";

// node:sqlite is loaded via createRequire (not a static import): Vite/Vitest 5.4
// does not list the experimental builtin among Node's modules and would otherwise
// try to bundle it (stripping the "node:" prefix and failing to resolve).
type SQLInputValue = null | number | bigint | string | Uint8Array;
const nodeRequire = createRequire(import.meta.url);
const Sqlite = nodeRequire("node:sqlite") as typeof import("node:sqlite");
type SqliteDb = InstanceType<typeof Sqlite.DatabaseSync>;

// Traffic store (mirrors traffic/traffic.go index + blob layout). The recording
// MITM proxy is deferred to a later milestone; this store backs the read/delete
// API and is fed by record() — the same entry point a live proxy will call. It
// lives in its own SQLite database under <dataDir>/traffic (NOT in Postgres, as
// in the reference), so the index + content-addressed blobs stay decoupled from
// the task graph.
//
// Uses Node's built-in node:sqlite (DatabaseSync): no native dependency, FTS5
// with the trigram tokenizer is compiled in, so body search matches like the
// reference. If a build lacked FTS5, recording/metadata search still work and
// body search degrades to unsupported rather than failing (fts=false).

const MAX_INLINE_BODY = 256 * 1024;
const BLOB_PREVIEW = 8 * 1024;
const MAX_INDEX_BODY = 4 * 1024 * 1024;
const MIN_TRIGRAM = 3;

const INDEX_SCHEMA = `
CREATE TABLE IF NOT EXISTS exchanges (
  id           TEXT PRIMARY KEY,
  ts           INTEGER,
  host         TEXT,
  method       TEXT,
  url_template TEXT,
  url          TEXT,
  status       INTEGER,
  content_type TEXT,
  req_len      INTEGER,
  resp_len     INTEGER,
  path         TEXT
);
CREATE INDEX IF NOT EXISTS idx_ex_host ON exchanges(host);
CREATE INDEX IF NOT EXISTS idx_ex_tmpl ON exchanges(host, url_template);
CREATE INDEX IF NOT EXISTS idx_ex_ts   ON exchanges(ts);
CREATE INDEX IF NOT EXISTS idx_ex_status ON exchanges(status);
CREATE INDEX IF NOT EXISTS idx_ex_resp   ON exchanges(resp_len);

CREATE TABLE IF NOT EXISTS exchange_bodies (
  id        TEXT PRIMARY KEY,
  req_head  TEXT NOT NULL DEFAULT '',
  req_body  BLOB,
  req_blob  TEXT,
  resp_head TEXT NOT NULL DEFAULT '',
  resp_body BLOB,
  resp_blob TEXT
);

CREATE TABLE IF NOT EXISTS blob_refs (
  hash        TEXT NOT NULL,
  exchange_id TEXT NOT NULL,
  PRIMARY KEY (hash, exchange_id)
);
CREATE INDEX IF NOT EXISTS idx_blob_refs_ex ON blob_refs(exchange_id);
`;

// Contentless FTS5 trigram: matches arbitrary substrings ("ssw0r" → "P@ssw0rd")
// and CJK, which the default unicode61 tokenizer cannot. Applied separately so a
// driver without FTS5 degrades gracefully instead of taking the store down.
const FTS_SCHEMA = `CREATE VIRTUAL TABLE IF NOT EXISTS ex_fts USING fts5(
  content, tokenize='trigram', content='', contentless_delete=1
);`;

export interface ExchangeMeta {
  id: string;
  ts: number;
  host: string;
  method: string;
  urlTemplate: string;
  url: string;
  status: number;
  contentType: string;
  respLen: number;
  path: string;
}

export interface HostCount {
  host: string;
  count: number;
}

// Full evidence payload for one exchange: heads + complete (preview-free) body
// bytes. Used by the finding-traffic evidence binder, which needs the real bytes
// (inline or spilled blob) to write content-addressed snapshots.
export interface EvidenceExchange {
  id: string;
  ts: number;
  url: string;
  method: string;
  status: number;
  contentType: string;
  reqHead: string;
  respHead: string;
  reqBody: Uint8Array;
  respBody: Uint8Array;
  reqLen: number;
  respLen: number;
  reqHash: string;
  respHash: string;
}

export interface PageQuery {
  Host?: string;
  Hosts?: string[];
  Method?: string;
  Query?: string;
  Body?: string;
  Path?: string;
  Status?: string;
  RespMin?: number;
  RespMax?: number;
  Sort?: string;
  Order?: string;
}

export interface PageResult {
  rows: ExchangeMeta[];
  total: number;
}

export interface RecordInput {
  id?: string;
  ts?: number;
  host: string;
  method: string;
  url: string;
  urlTemplate?: string;
  status?: number;
  contentType?: string;
  reqHead?: string;
  reqBody?: string | Uint8Array;
  respHead?: string;
  respBody?: string | Uint8Array;
}

interface StoredBody {
  inline: Uint8Array | null;
  hash: string;
  index: string;
}

const SORT_COLUMNS: Record<string, string> = { ts: "ts", status: "status", resp_len: "resp_len" };

const RE_NUMERIC = /^\d+$/;
const RE_UUID = /^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/;
const RE_HEX = /^[0-9a-fA-F]{16,}$/;
const RE_LONG = /^[A-Za-z0-9_-]{24,}$/;

function templatePath(path: string): string {
  if (!path) return "/";
  return path
    .split("/")
    .map((s) => {
      if (!s) return s;
      if (RE_NUMERIC.test(s)) return "{id}";
      if (RE_UUID.test(s)) return "{uuid}";
      if (RE_HEX.test(s)) return "{hex}";
      if (RE_LONG.test(s)) return "{token}";
      return s;
    })
    .join("/");
}

function toBytes(b: string | Uint8Array | undefined | null): Uint8Array | null {
  if (b === undefined || b === null) return null;
  if (typeof b === "string") {
    if (b === "") return null;
    return Buffer.from(b, "utf8");
  }
  return b.length === 0 ? null : b;
}

const BINARY_TYPES = [
  "image/", "audio/", "video/", "font/",
  "application/octet-stream", "application/zip", "application/gzip",
  "application/x-gzip", "application/x-tar", "application/x-7z-compressed",
  "application/x-rar", "application/pdf", "application/x-msdownload",
  "application/vnd.android.package-archive", "application/java-archive",
  "application/wasm", "application/x-shockwave-flash",
];

function isBinaryBody(contentType: string, body: Uint8Array): boolean {
  let ct = (contentType ?? "").toLowerCase().trim();
  const semi = ct.indexOf(";");
  if (semi >= 0) ct = ct.slice(0, semi).trim();
  for (const p of BINARY_TYPES) if (ct.startsWith(p)) return true;
  const head = body.subarray(0, 512);
  return head.includes(0);
}

function binaryTag(contentType: string, body: Uint8Array): string {
  const ct = (contentType ?? "").trim() || "application/octet-stream";
  const magic = Buffer.from(body.subarray(0, 4)).toString("hex");
  return `[binary ${ct}, ${body.length} bytes, magic=${magic}]`;
}

function truncateUtf8(body: Uint8Array, n: number): string {
  const buf = Buffer.from(body.subarray(0, n));
  // Trim a trailing partial multi-byte sequence so the preview never ends mid-rune.
  let end = buf.length;
  let cont = 0;
  while (end > 0 && (buf[end - 1]! & 0xc0) === 0x80) {
    end--;
    cont++;
  }
  if (end > 0) {
    const lead = buf[end - 1]!;
    let need = 0;
    if ((lead & 0xe0) === 0xc0) need = 1;
    else if ((lead & 0xf0) === 0xe0) need = 2;
    else if ((lead & 0xf8) === 0xf0) need = 3;
    if (cont < need) end -= 1;
  }
  return buf.subarray(0, end).toString("utf8");
}

export class Traffic {
  private readonly db: SqliteDb;
  private readonly dir: string;
  private readonly addr: string;
  readonly fts: boolean;
  private seq = 0;

  private constructor(dir: string, addr: string) {
    this.dir = dir;
    this.addr = addr;
    mkdirSync(join(dir, "_index"), { recursive: true });
    mkdirSync(join(dir, "_blobs"), { recursive: true });
    this.db = new Sqlite.DatabaseSync(join(dir, "_index", "index.sqlite"));
    try {
      this.db.exec("PRAGMA journal_mode=WAL;");
      this.db.exec("PRAGMA busy_timeout=5000;");
    } catch {
      // pragmas are best-effort; a read-only FS still allows in-memory use
    }
    this.db.exec(INDEX_SCHEMA);
    let hasFts = false;
    try {
      this.db.exec(FTS_SCHEMA);
      hasFts = true;
    } catch {
      hasFts = false;
    }
    this.fts = hasFts;
  }

  static open(dir: string, addr = ""): Traffic {
    return new Traffic(dir, addr);
  }

  /** The egress proxy address traffic is recorded through ("" until a live MITM). */
  proxyAddr(): string {
    return this.addr;
  }

  close(): void {
    try {
      this.db.close();
    } catch {
      // already closed
    }
  }

  /** Total recorded exchanges. */
  count(): number {
    const row = this.db.prepare(`SELECT COUNT(*) AS c FROM exchanges`).get();
    return asNum(row?.c);
  }

  /** Records one exchange (index row + bodies + blob refs + FTS). Returns its id. */
  record(input: RecordInput): string {
    const ts = input.ts ?? Math.floor(Date.now() / 1000);
    const id = input.id ?? `${ts}-${String((this.seq++) % 10000).padStart(4, "0")}`;
    const host = input.host ?? "";
    const method = input.method ?? "GET";
    const url = input.url ?? "";
    let tmpl = input.urlTemplate;
    if (tmpl === undefined) {
      try {
        tmpl = templatePath(new URL(url).pathname);
      } catch {
        tmpl = templatePath(url);
      }
    }
    const status = input.status ?? 0;
    const contentType = input.contentType ?? "";
    const reqHead = input.reqHead ?? `${method} ${url} HTTP/1.1\n`;
    const respHead = input.respHead ?? `HTTP ${status}\n`;
    const reqBytes = toBytes(input.reqBody);
    const respBytes = toBytes(input.respBody);
    const reqLen = reqBytes ? reqBytes.length : 0;
    const respLen = respBytes ? respBytes.length : 0;
    const reqB = this.spill(reqBytes, contentType);
    const respB = this.spill(respBytes, contentType);

    this.db.exec("BEGIN IMMEDIATE");
    try {
      const exInfo = this.db
        .prepare(
          `INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
           VALUES(?,?,?,?,?,?,?,?,?,?,'')`,
        )
        .run(id, ts, host, method, tmpl, url, status, contentType, reqLen, respLen);
      const rowid = Number(exInfo.lastInsertRowid);
      this.db
        .prepare(
          `INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
           VALUES(?,?,?,?,?,?,?)`,
        )
        .run(id, reqHead, reqB.inline, reqB.hash || null, respHead, respB.inline, respB.hash || null);
      for (const h of [reqB.hash, respB.hash]) {
        if (h === "") continue;
        this.db.prepare(`INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)`).run(h, id);
      }
      if (this.fts) {
        const idx = [url, reqHead, reqB.index, respHead, respB.index].join("\n");
        if (idx.trim() !== "") {
          this.db.prepare(`INSERT INTO ex_fts(rowid,content) VALUES(?,?)`).run(rowid, idx.slice(0, MAX_INDEX_BODY));
        }
      }
      this.db.exec("COMMIT");
    } catch (err) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // ignore
      }
      throw err;
    }
    return id;
  }

  private spill(body: Uint8Array | null, contentType: string): StoredBody {
    if (!body) return { inline: null, hash: "", index: "" };
    const text = !isBinaryBody(contentType, body);
    const indexText = (): string => (text ? Buffer.from(body.subarray(0, MAX_INDEX_BODY)).toString("utf8") : "");
    if (body.length <= MAX_INLINE_BODY) return { inline: body, hash: "", index: indexText() };

    const h = createHash("sha256").update(body).digest("hex");
    const blobPath = join(this.dir, "_blobs", `${h}.bin`);
    try {
      writeFileSync(blobPath, body);
    } catch {
      return { inline: body.subarray(0, BLOB_PREVIEW), hash: "", index: indexText() };
    }
    const preview = text ? Buffer.from(truncateUtf8(body, BLOB_PREVIEW), "utf8") : Buffer.from(binaryTag(contentType, body), "utf8");
    return { inline: preview, hash: h, index: indexText() };
  }

  /** Full raw request/response text of one exchange. Throws if not found. */
  get(id: string): { req: string; resp: string } {
    const row = this.db
      .prepare(
        `SELECT b.req_head,b.req_body,b.req_blob,b.resp_head,b.resp_body,b.resp_blob,e.req_len,e.resp_len
         FROM exchange_bodies b JOIN exchanges e ON e.id=b.id WHERE b.id=?`,
      )
      .get(id);
    if (!row) throw new Error(`exchange ${id} 无正文记录`);
    return {
      req: assembleRaw(asStr(row.req_head), row.req_body, asStr(row.req_blob), asNum(row.req_len)),
      resp: assembleRaw(asStr(row.resp_head), row.resp_body, asStr(row.resp_blob), asNum(row.resp_len)),
    };
  }

  /** One page of exchange metadata (bodies never included) + matched total. */
  page(f: PageQuery, page: number, size: number): PageResult {
    if (size <= 0 || size > 500) size = 100;
    if (page < 0) page = 0;
    const where: string[] = [];
    const params: SQLInputValue[] = [];
    const add = (cond: string, ...vs: SQLInputValue[]): void => {
      where.push(cond);
      params.push(...vs);
    };
    const host = (f.Host ?? "").trim();
    if (host !== "") add("host LIKE ?", `%${host}%`);
    const scope = hostScopeClause(f.Hosts ?? []);
    if (scope.cond !== "") add(scope.cond, ...scope.args);
    const method = (f.Method ?? "").trim();
    if (method !== "") add("method=?", method.toUpperCase());
    const path = (f.Path ?? "").trim();
    if (path !== "") add("url_template LIKE ?", `%${path}%`);
    const st = statusFilter(f.Status ?? "");
    if (st) add(st.cond, ...st.args);
    if (f.RespMin !== undefined && f.RespMin >= 0) add("resp_len>=?", f.RespMin);
    if (f.RespMax !== undefined && f.RespMax >= 0) add("resp_len<=?", f.RespMax);

    const q = (f.Query ?? "").trim();
    if (q !== "") {
      const like = `%${q}%`;
      const meta =
        "id LIKE ? OR host LIKE ? OR url LIKE ? OR url_template LIKE ? OR method LIKE ? OR content_type LIKE ? OR CAST(status AS TEXT) LIKE ?";
      const fts = this.ftsFilter(q);
      if (fts) add(`((${meta}) OR ${fts.cond})`, like, like, like, like, like, like, like, fts.arg);
      else add(`(${meta})`, like, like, like, like, like, like, like);
    }
    const body = (f.Body ?? "").trim();
    if (body !== "") {
      const fts = this.ftsFilter(body);
      if (fts) add(fts.cond, fts.arg);
    }

    const whereStr = where.length ? ` WHERE ${where.join(" AND ")}` : "";
    const total = asNum(this.db.prepare(`SELECT COUNT(*) AS c FROM exchanges${whereStr}`).get(...params)?.c);

    const col = SORT_COLUMNS[(f.Sort ?? "").toLowerCase().trim()] ?? "ts";
    const dir = (f.Order ?? "").toLowerCase().trim() === "asc" ? "ASC" : "DESC";
    const sel =
      `SELECT id,ts,host,method,url_template,url,status,content_type,resp_len,path FROM exchanges` +
      `${whereStr} ORDER BY ${col} ${dir}, id DESC LIMIT ? OFFSET ?`;
    const rows = this.db.prepare(sel).all(...params, size, page * size) as Array<Record<string, unknown>>;
    return { rows: rows.map(mapMeta), total };
  }

  private ftsFilter(term: string): { cond: string; arg: string } | null {
    const t = term.trim();
    if (!this.fts || [...t].length < MIN_TRIGRAM) return null;
    return { cond: "rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)", arg: ftsQuote(t) };
  }

  /** Distinct recorded hosts with counts, most recent first. */
  hosts(): HostCount[] {
    const rows = this.db
      .prepare(`SELECT host, COUNT(*) AS n, MAX(ts) AS last FROM exchanges GROUP BY host ORDER BY last DESC`)
      .all() as Array<Record<string, unknown>>;
    return rows.map((r) => ({ host: asStr(r.host), count: asNum(r.n) }));
  }

  /** Recorded hosts within a task's exact host scope (mirrors HostsForScope). */
  hostsForScope(scope: string[]): HostCount[] {
    const { cond, args } = hostScopeClause(scope);
    if (cond === "") return [];
    const rows = this.db
      .prepare(`SELECT host, COUNT(*) AS n, MAX(ts) AS last FROM exchanges WHERE ${cond} GROUP BY host ORDER BY last DESC`)
      .all(...args) as Array<Record<string, unknown>>;
    return rows.map((r) => ({ host: asStr(r.host), count: asNum(r.n) }));
  }

  /** Deletes every exchange whose host contains `host` (substring). */
  deleteHost(host: string): number {
    return this.deleteWhere("host LIKE ?", [`%${host}%`]);
  }

  /** Deletes exchanges for a set of EXACT hosts. */
  deleteHostsExact(hosts: string[]): number {
    const clean = hosts.map((h) => h.trim()).filter((h) => h !== "");
    if (clean.length === 0) return 0;
    const placeholders = clean.map(() => "?").join(",");
    return this.deleteWhere(`host IN (${placeholders})`, clean);
  }

  private deleteWhere(where: string, args: SQLInputValue[]): number {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      if (this.fts) this.db.prepare(`DELETE FROM ex_fts WHERE rowid IN (SELECT rowid FROM exchanges WHERE ${where})`).run(...args);
      this.db.prepare(`DELETE FROM exchange_bodies WHERE id IN (SELECT id FROM exchanges WHERE ${where})`).run(...args);
      this.db.prepare(`DELETE FROM blob_refs WHERE exchange_id IN (SELECT id FROM exchanges WHERE ${where})`).run(...args);
      const info = this.db.prepare(`DELETE FROM exchanges WHERE ${where}`).run(...args);
      const n = Number(info.changes);
      this.db.exec("COMMIT");
      if (n > 0) this.gcBlobs();
      return n;
    } catch (err) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // ignore
      }
      throw err;
    }
  }

  /** Purges every exchange, reclaims space, GCs blobs. Returns counts. */
  deleteAll(): { deleted: number; reclaimed: number } {
    const before = this.indexBytes();
    this.db.exec("BEGIN IMMEDIATE");
    let deleted = 0;
    try {
      const info = this.db.prepare(`DELETE FROM exchanges`).run();
      deleted = Number(info.changes);
      this.db.prepare(`DELETE FROM exchange_bodies`).run();
      this.db.prepare(`DELETE FROM blob_refs`).run();
      if (this.fts) this.db.prepare(`DELETE FROM ex_fts`).run();
      this.db.exec("COMMIT");
    } catch (err) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        // ignore
      }
      throw err;
    }
    this.gcBlobs();
    let reclaimed = 0;
    try {
      this.db.exec("VACUUM");
      reclaimed = Math.max(0, before - this.indexBytes());
    } catch {
      reclaimed = 0;
    }
    return { deleted, reclaimed };
  }

  /** Reads one spilled body by its sha256. Throws if absent. */
  blob(hash: string): { data: Buffer; size: number } {
    const path = join(this.dir, "_blobs", `${hash}.bin`);
    const data = readFileSync(path);
    return { data, size: data.length };
  }

  /**
   * Reads the full evidence payload (heads + complete body bytes + sha256) for a
   * set of exchange ids, in the given order. Unlike get(), spilled bodies are
   * read from their blob files rather than truncated to a preview. Throws when an
   * id has no stored exchange or its spilled blob is missing.
   */
  readEvidence(ids: readonly string[]): EvidenceExchange[] {
    const stmt = this.db.prepare(
      `SELECT e.id,e.ts,e.url,e.method,e.status,e.content_type,e.req_len,e.resp_len,
              b.req_head,b.req_body,b.req_blob,b.resp_head,b.resp_body,b.resp_blob
       FROM exchange_bodies b JOIN exchanges e ON e.id=b.id WHERE e.id=?`,
    );
    const out: EvidenceExchange[] = [];
    for (const id of ids) {
      const row = stmt.get(id) as Record<string, unknown> | undefined;
      if (!row) throw new Error(`exchange ${id} 无正文记录`);
      const reqBody = this.fullBody(row.req_body, asStr(row.req_blob));
      const respBody = this.fullBody(row.resp_body, asStr(row.resp_blob));
      out.push({
        id,
        ts: asNum(row.ts),
        url: asStr(row.url),
        method: asStr(row.method),
        status: asNum(row.status),
        contentType: asStr(row.content_type),
        reqHead: asStr(row.req_head),
        respHead: asStr(row.resp_head),
        reqBody,
        respBody,
        reqLen: asNum(row.req_len),
        respLen: asNum(row.resp_len),
        reqHash: sha256Hex(reqBody),
        respHash: sha256Hex(respBody),
      });
    }
    return out;
  }

  /** Full body bytes: spilled blob wins over the inline preview. */
  private fullBody(inline: unknown, blobHash: string): Uint8Array {
    if (blobHash !== "") return this.blob(blobHash).data;
    if (inline instanceof Uint8Array) return inline;
    if (typeof inline === "string") return Buffer.from(inline, "utf8");
    return new Uint8Array(0);
  }

  private indexBytes(): number {
    const pages = asNum(this.db.prepare("PRAGMA page_count").get()?.page_count);
    const size = asNum(this.db.prepare("PRAGMA page_size").get()?.page_size);
    return pages * size;
  }

  private gcBlobs(): void {
    const blobDir = join(this.dir, "_blobs");
    let entries: string[];
    try {
      entries = readdirSync(blobDir);
    } catch {
      return;
    }
    const refStmt = this.db.prepare(`SELECT 1 AS x FROM blob_refs WHERE hash=? LIMIT 1`);
    for (const name of entries) {
      if (!name.endsWith(".bin")) continue;
      const hash = name.slice(0, -4);
      const ref = refStmt.get(hash);
      if (!ref) {
        try {
          if (statSync(join(blobDir, name)).isFile()) unlinkSync(join(blobDir, name));
        } catch {
          // ignore
        }
      }
    }
  }
}

// --- helpers ----------------------------------------------------------------

function asStr(v: unknown): string {
  if (typeof v === "string") return v;
  if (v == null) return "";
  return String(v);
}

function asNum(v: unknown): number {
  if (typeof v === "number") return v;
  if (typeof v === "bigint") return Number(v);
  if (typeof v === "string") return Number.parseInt(v, 10) || 0;
  return 0;
}

function mapMeta(r: Record<string, unknown>): ExchangeMeta {
  return {
    id: asStr(r.id),
    ts: asNum(r.ts),
    host: asStr(r.host),
    method: asStr(r.method),
    urlTemplate: asStr(r.url_template),
    url: asStr(r.url),
    status: asNum(r.status),
    contentType: asStr(r.content_type),
    respLen: asNum(r.resp_len),
    path: asStr(r.path),
  };
}

function assembleRaw(head: string, body: unknown, blob: string, total: number): string {
  let s = `${head}\n`;
  if (body instanceof Uint8Array) s += Buffer.from(body).toString("utf8");
  else if (typeof body === "string") s += body;
  if (blob !== "") s += `\n…[truncated] @blob sha256:${blob} (len=${total})`;
  return s;
}

function ftsQuote(s: string): string {
  return `"${s.replaceAll('"', '""')}"`;
}

function sha256Hex(body: Uint8Array): string {
  return createHash("sha256").update(body).digest("hex");
}

function statusFilter(token: string): { cond: string; args: SQLInputValue[] } | null {
  const s = (token ?? "").toLowerCase().trim();
  if (s === "") return null;
  if (/^[1-5]xx$/.test(s)) {
    const base = (s.charCodeAt(0) - 48) * 100;
    return { cond: "status>=? AND status<?", args: [base, base + 100] };
  }
  const n = Number.parseInt(s, 10);
  if (!Number.isNaN(n) && String(n) === s) return { cond: "status=?", args: [n] };
  return null;
}

/** Restricts traffic to a task's host candidates (exact host or host:port). */
function hostScopeClause(hosts: string[]): { cond: string; args: SQLInputValue[] } {
  const conditions: string[] = [];
  const args: SQLInputValue[] = [];
  const seen = new Set<string>();
  for (const raw of hosts) {
    const host = (raw ?? "").toLowerCase().trim();
    if (host === "" || seen.has(host)) continue;
    seen.add(host);
    if (host.startsWith("*.")) {
      const base = host.slice(2);
      if (base === "") continue;
      conditions.push("(host=? OR host LIKE ? OR host LIKE ?)");
      args.push(base, `${base}:%`, `%.${base}`);
      continue;
    }
    conditions.push("(host=? OR host LIKE ?)");
    args.push(host, `${host}:%`);
  }
  if (conditions.length === 0) return { cond: "", args: [] };
  return { cond: `(${conditions.join(" OR ")})`, args };
}
