import { afterEach, describe, expect, it } from "vitest";
import { createHash } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";
import { Traffic } from "../src/subsystems/traffic/store.js";

// M8m: traffic store + read/delete API (MITM capture proxy deferred). The store
// is exercised directly (record/page/get/hosts/fts/blob/delete), then the HTTP
// routes run through buildApp with the seeded store injected.

const tmpDirs: string[] = [];
const stores: Traffic[] = [];

function newStore(): Traffic {
  const dir = mkdtempSync(join(tmpdir(), "artex-x-m8m-"));
  tmpDirs.push(dir);
  const tr = Traffic.open(dir);
  stores.push(tr);
  return tr;
}

afterEach(() => {
  for (const s of stores.splice(0)) s.close();
});

describe("M8m traffic store", () => {
  it("records, pages, filters and rebuilds raw request/response", () => {
    const tr = newStore();
    const id1 = tr.record({
      id: "e1",
      ts: 1700000000,
      host: "api.example.com",
      method: "GET",
      url: "http://api.example.com/users/42",
      status: 200,
      contentType: "application/json",
      reqHead: "GET /users/42 HTTP/1.1",
      reqBody: "",
      respHead: "HTTP 200",
      respBody: '{"ok":true}',
    });
    tr.record({ id: "e2", ts: 1700000100, host: "10.0.0.5", method: "POST", url: "http://10.0.0.5/login", status: 401, contentType: "text/html", respBody: "denied" });
    tr.record({ id: "e3", ts: 1700000200, host: "other.example.org", method: "GET", url: "http://other.example.org/", status: 404, contentType: "text/html" });

    expect(id1).toBe("e1");
    expect(tr.count()).toBe(3);

    // newest first by default
    const all = tr.page({}, 0, 100);
    expect(all.total).toBe(3);
    expect(all.rows.map((r) => r.id)).toEqual(["e3", "e2", "e1"]);
    expect(all.rows[2]).toMatchObject({ urlTemplate: "/users/{id}", status: 200, respLen: 11 });

    // method + status class filters
    expect(tr.page({ Method: "post" }, 0, 100).rows.map((r) => r.id)).toEqual(["e2"]);
    expect(tr.page({ Status: "4xx" }, 0, 100).rows.map((r) => r.id)).toEqual(["e3", "e2"]);
    // metadata query
    expect(tr.page({ Query: "login" }, 0, 100).rows.map((r) => r.id)).toEqual(["e2"]);

    const ex = tr.get("e1");
    expect(ex.req).toContain("GET /users/42 HTTP/1.1");
    expect(ex.resp).toContain("HTTP 200");
    expect(ex.resp).toContain('{"ok":true}');
    expect(() => tr.get("nope")).toThrow(/无正文记录/);
  });

  it("lists hosts with counts and searches bodies via FTS", () => {
    const tr = newStore();
    tr.record({ id: "a", ts: 1, host: "api.example.com", method: "GET", url: "http://api.example.com/a", respBody: "the secret is P@ssw0rd here" });
    tr.record({ id: "b", ts: 2, host: "api.example.com", method: "GET", url: "http://api.example.com/b", respBody: "nothing" });
    tr.record({ id: "c", ts: 3, host: "web.example.com", method: "GET", url: "http://web.example.com/", respBody: "hello" });

    const hosts = tr.hosts();
    const api = hosts.find((h) => h.host === "api.example.com");
    expect(api?.count).toBe(2);
    expect(hosts[0]!.host).toBe("web.example.com"); // most recent first

    if (tr.fts) {
      const hit = tr.page({ Body: "ssw0r" }, 0, 100);
      expect(hit.rows.map((r) => r.id)).toEqual(["a"]);
      // metadata-only match does not need FTS
      expect(tr.page({ Body: "zzz" }, 0, 100).rows).toEqual([]);
    }
  });

  it("scopes hosts by wildcard and exact match", () => {
    const tr = newStore();
    tr.record({ id: "1", ts: 1, host: "api.example.com", method: "GET", url: "http://api.example.com/" });
    tr.record({ id: "2", ts: 2, host: "10.0.0.5", method: "GET", url: "http://10.0.0.5/" });
    tr.record({ id: "3", ts: 3, host: "evil.test", method: "GET", url: "http://evil.test/" });

    const scope = ["*.example.com", "10.0.0.5"];
    const scoped = tr.page({ Hosts: scope }, 0, 100);
    expect(scoped.rows.map((r) => r.id).sort()).toEqual(["1", "2"]);

    const scopedHosts = tr.hostsForScope(scope).map((h) => h.host).sort();
    expect(scopedHosts).toEqual(["10.0.0.5", "api.example.com"]);
  });

  it("spills large bodies to the blob store and reads them back", () => {
    const tr = newStore();
    const big = "A".repeat(300 * 1024);
    tr.record({ id: "big", ts: 10, host: "h", method: "GET", url: "http://h/big", contentType: "text/plain", respBody: big });
    const hash = createHash("sha256").update(Buffer.from(big, "utf8")).digest("hex");

    const ex = tr.get("big");
    expect(ex.resp).toContain(`@blob sha256:${hash}`);
    const blob = tr.blob(hash);
    expect(blob.size).toBe(300 * 1024);

    // deleting the exchange GCs the now-unreferenced blob
    expect(tr.deleteHost("h")).toBe(1);
    expect(() => tr.blob(hash)).toThrow();
  });

  it("deletes by substring, exact set, and all", () => {
    const tr = newStore();
    tr.record({ id: "1", ts: 1, host: "api.example.com", method: "GET", url: "http://api.example.com/" });
    tr.record({ id: "2", ts: 2, host: "api.example.com.cn", method: "GET", url: "http://api.example.com.cn/" });
    tr.record({ id: "3", ts: 3, host: "10.0.0.9", method: "GET", url: "http://10.0.0.9/" });

    // substring delete sweeps both example.com hosts
    expect(tr.deleteHost("api.example.com")).toBe(2);
    expect(tr.count()).toBe(1);

    // exact delete only matches "10.0.0.9"
    tr.record({ id: "4", ts: 4, host: "10.0.0.10", method: "GET", url: "http://10.0.0.10/" });
    expect(tr.deleteHostsExact(["10.0.0.9"])).toBe(1);
    expect(tr.count()).toBe(1);

    const all = tr.deleteAll();
    expect(all.deleted).toBe(1);
    expect(tr.count()).toBe(0);
  });
});

// --- HTTP route tests -------------------------------------------------------

function taskRow() {
  return {
    id: "1",
    name: "t1",
    category_id: null,
    description: "d",
    goal: "g",
    exploration_id: "10",
    status: "running",
    paused: false,
    pause_reason: null,
    queued: false,
    queued_at: null,
    queue_mode: null,
    llm_profile_id: null,
    active_llm_profile_id: null,
    llm_chain_revision: "0",
    company_id: null,
    parent_ref: null,
    timeout_seconds: 0,
    stop_reason: null,
    plan_heartbeat_seconds: 0,
    coverage_enabled: false,
    worker_count: 1,
    share_global_assets: false,
    remark: null,
    pinned_at: null,
    first_run_at: null,
    deadline_at: null,
    active_run_seconds: "0",
    run_segment_started_at: null,
    archived_at: null,
    deleted_at: null,
    completed_at: null,
    created_at: new Date(0),
    updated_at: new Date(0),
  };
}

function makeStubPool(opts: { capture: boolean }) {
  const settings = new Map<string, string>();
  if (opts.capture) settings.set("traffic_capture", "true");
  const handle = async (text: string, params: unknown[]) => {
    const t = text.replace(/\s+/g, " ").trim();
    const empty = { rows: [], rowCount: 0 };
    if (t.startsWith("SELECT value FROM settings WHERE key = $1")) {
      const v = settings.get(String(params[0]));
      return v === undefined ? empty : { rows: [{ value: v }], rowCount: 1 };
    }
    if (t.startsWith("INSERT INTO settings(key, value)")) {
      const key = String(params[0]);
      const val = String(params[1]);
      if (t.includes("RETURNING key")) {
        if (settings.has(key)) return empty;
        settings.set(key, val);
        return { rows: [{ key }], rowCount: 1 };
      }
      settings.set(key, val);
      return { rows: [], rowCount: 1 };
    }
    if (t.includes("FROM tasks WHERE id = $1 AND deleted_at IS NULL")) {
      const id = String(params[0]);
      return id === "1" ? { rows: [taskRow()], rowCount: 1 } : empty;
    }
    if (t.includes("FROM assets WHERE task_ids @> ARRAY[")) {
      return {
        rows: [
          { domain: "api.example.com", ip: "", url: "" },
          { domain: "", ip: "10.0.0.5", url: "" },
        ],
        rowCount: 2,
      };
    }
    if (t.includes("FROM task_scope WHERE task_id = $1")) {
      return {
        rows: [{ id: "1", task_id: "1", kind: "root_domain", company_id: null, domain: "example.com", net: null, value: null, source: "manual", reason: null, created_at: new Date(0) }],
        rowCount: 1,
      };
    }
    return empty;
  };
  const pool = {
    query: (text: string, params: unknown[] = []) => handle(text, params),
    connect: () => ({ query: (text: string, params: unknown[] = []) => handle(text, params), release: () => {} }),
  };
  return pool as unknown as Db;
}

function makeConfig(): AppConfig {
  return {
    httpAddr: ":0",
    httpPort: 0,
    dataDir: "/tmp/artex-x-m8m-data",
    skillDir: "/tmp/artex-x-m8m-skills",
    baseDir: "/tmp/artex-x-m8m-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

async function withApp(traffic: Traffic | null, fn: (auth: Record<string, string>, inj: FastifyInstance["inject"]) => Promise<void>, capture = true) {
  const app = await buildApp(makeConfig(), { pool: makeStubPool({ capture }), jwtKey, traffic });
  await app.ready();
  const init = await app.inject({ method: "POST", url: "/api/auth/init", payload: { password: "password123" } });
  const token = init.json().token as string;
  const auth = { authorization: `Bearer ${token}` };
  try {
    await fn(auth, app.inject.bind(app));
  } finally {
    await app.close();
  }
}

describe("M8m traffic routes", () => {
  it("lists exchanges and hosts", async () => {
    const tr = newStore();
    tr.record({ id: "e1", ts: 1700000000, host: "api.example.com", method: "GET", url: "http://api.example.com/x", status: 200, contentType: "application/json", respBody: "{}" });
    tr.record({ id: "e2", ts: 1700000100, host: "10.0.0.5", method: "POST", url: "http://10.0.0.5/login", status: 401, contentType: "text/html" });

    await withApp(tr, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/traffic", headers: auth });
      expect(res.statusCode).toBe(200);
      const body = res.json();
      expect(body.enabled).toBe(true);
      expect(body.count).toBe(2);
      expect(body.total).toBe(2);
      expect(body.proxy).toBe("");
      expect(body.exchanges).toHaveLength(2);
      expect(body.exchanges[0]).toEqual({
        id: "e2",
        ts: new Date(1700000100 * 1000).toISOString(),
        host: "10.0.0.5",
        method: "POST",
        url: "http://10.0.0.5/login",
        status: 401,
        content_type: "text/html",
        resp_len: 0,
      });

      const hosts = await inj({ method: "GET", url: "/api/traffic/hosts", headers: auth });
      expect(hosts.json().hosts.map((h: { host: string }) => h.host).sort()).toEqual(["10.0.0.5", "api.example.com"]);
    });
  });

  it("scopes the list to a task's asset/scope hosts", async () => {
    const tr = newStore();
    tr.record({ id: "in", ts: 1, host: "api.example.com", method: "GET", url: "http://api.example.com/" });
    tr.record({ id: "in2", ts: 2, host: "10.0.0.5", method: "GET", url: "http://10.0.0.5/" });
    tr.record({ id: "out", ts: 3, host: "evil.test", method: "GET", url: "http://evil.test/" });

    await withApp(tr, async (auth, inj) => {
      const scoped = await inj({ method: "GET", url: "/api/traffic?task_id=1", headers: auth });
      expect(scoped.statusCode).toBe(200);
      expect(scoped.json().exchanges.map((e: { id: string }) => e.id).sort()).toEqual(["in", "in2"]);

      const hosts = await inj({ method: "GET", url: "/api/traffic/hosts?task_id=1", headers: auth });
      expect(hosts.json().hosts.map((h: { host: string }) => h.host).sort()).toEqual(["10.0.0.5", "api.example.com"]);

      const missing = await inj({ method: "GET", url: "/api/traffic?task_id=999", headers: auth });
      expect(missing.statusCode).toBe(404);
    });
  });

  it("serves exchange and blob bodies, with error paths", async () => {
    const tr = newStore();
    tr.record({ id: "e1", ts: 5, host: "h", method: "GET", url: "http://h/a", status: 200, reqHead: "GET /a HTTP/1.1", respHead: "HTTP 200", respBody: "hello" });

    await withApp(tr, async (auth, inj) => {
      const ex = await inj({ method: "GET", url: "/api/traffic/exchange?id=e1", headers: auth });
      expect(ex.statusCode).toBe(200);
      expect(ex.json().req).toContain("GET /a HTTP/1.1");
      expect(ex.json().resp).toContain("hello");

      expect((await inj({ method: "GET", url: "/api/traffic/exchange", headers: auth })).statusCode).toBe(400);
      expect((await inj({ method: "GET", url: "/api/traffic/exchange?id=nope", headers: auth })).statusCode).toBe(404);
      expect((await inj({ method: "GET", url: "/api/traffic/blob", headers: auth })).statusCode).toBe(400);
      expect((await inj({ method: "GET", url: "/api/traffic/blob?hash=deadbeef", headers: auth })).statusCode).toBe(404);
    });
  });

  it("serves a spilled blob as an attachment", async () => {
    const tr = newStore();
    const big = "B".repeat(300 * 1024);
    tr.record({ id: "big", ts: 6, host: "h", method: "GET", url: "http://h/big", contentType: "text/plain", respBody: big });
    const hash = createHash("sha256").update(Buffer.from(big, "utf8")).digest("hex");

    await withApp(tr, async (auth, inj) => {
      const res = await inj({ method: "GET", url: `/api/traffic/blob?hash=${hash}`, headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.headers["content-type"]).toContain("application/octet-stream");
      expect(res.headers["content-disposition"]).toContain(`${hash}.bin`);
      expect(res.rawPayload.length).toBe(300 * 1024);
    });
  });

  it("deletes by host, host set, and all", async () => {
    const tr = newStore();
    tr.record({ id: "1", ts: 1, host: "a.example.com", method: "GET", url: "http://a.example.com/" });
    tr.record({ id: "2", ts: 2, host: "b.example.com", method: "GET", url: "http://b.example.com/" });

    await withApp(tr, async (auth, inj) => {
      expect((await inj({ method: "DELETE", url: "/api/traffic", headers: auth })).statusCode).toBe(400);
      const byHost = await inj({ method: "DELETE", url: "/api/traffic?host=a.example", headers: auth });
      expect(byHost.json().deleted).toBe(1);

      const bySet = await inj({ method: "DELETE", url: "/api/traffic/hosts", headers: auth, payload: { hosts: ["b.example.com"] } });
      expect(bySet.json().deleted).toBe(1);

      const bad = await inj({ method: "DELETE", url: "/api/traffic/hosts", headers: auth, payload: {} });
      expect(bad.statusCode).toBe(400);

      tr.record({ id: "3", ts: 3, host: "c.example.com", method: "GET", url: "http://c.example.com/" });
      const all = await inj({ method: "DELETE", url: "/api/traffic/all", headers: auth });
      expect(all.json().deleted).toBe(1);
      expect(typeof all.json().reclaimed).toBe("number");
    });
  });

  it("reports disabled when no store is available", async () => {
    await withApp(null, async (auth, inj) => {
      const list = await inj({ method: "GET", url: "/api/traffic", headers: auth });
      expect(list.statusCode).toBe(200);
      expect(list.json()).toEqual({ enabled: false, exchanges: [] });
      expect((await inj({ method: "GET", url: "/api/traffic/hosts", headers: auth })).json()).toEqual({ hosts: [] });
      expect((await inj({ method: "DELETE", url: "/api/traffic?host=x", headers: auth })).statusCode).toBe(404);
    });
  });
});
