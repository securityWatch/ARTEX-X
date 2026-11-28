import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";
import type { Edge, Node } from "../src/db/exploration.js";
import type { Finding } from "../src/db/findings.js";
import type { Asset } from "../src/db/assets.js";
import { edgeDTO, taskNodeDTO } from "../src/dto/exploration.js";
import { assetLabel, findingFromDB } from "../src/dto/finding.js";
import { assetDTO } from "../src/dto/asset.js";

// M5 offline tests: DTO mapping (TaskNode/Edge/Finding/Asset) plus a few
// route-injection smoke cases against a stub pg pool. No real DB or network.

function makeStubPool() {
  const settings = new Map<string, string>();
  const pool = {
    async query(text: string, params: unknown[] = []) {
      const t = text.replace(/\s+/g, " ").trim();
      if (t.startsWith("SELECT value FROM settings WHERE key = $1")) {
        const v = settings.get(String(params[0]));
        return { rows: v === undefined ? [] : [{ value: v }], rowCount: v === undefined ? 0 : 1 };
      }
      if (t.startsWith("INSERT INTO settings(key, value)")) {
        const key = String(params[0]);
        const val = String(params[1]);
        if (t.includes("RETURNING key")) {
          if (settings.has(key)) return { rows: [], rowCount: 0 };
          settings.set(key, val);
          return { rows: [{ key }], rowCount: 1 };
        }
        settings.set(key, val);
        return { rows: [], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    },
  };
  return { pool: pool as unknown as Db };
}

function makeConfig(): AppConfig {
  return {
    httpAddr: ":0",
    httpPort: 0,
    dataDir: "/tmp/artex-x-m5-data",
    skillDir: "/tmp/artex-x-m5-skills",
    baseDir: "/tmp/artex-x-m5-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

function node(over: Partial<Node>): Node {
  return {
    id: 1,
    kind: "intent",
    payload: {},
    priority: 0,
    state: "open",
    origin: "planner",
    owner: null,
    blockedReason: null,
    deleteReason: null,
    createdAt: new Date("2020-01-01T00:00:00.000Z"),
    ...over,
  };
}

function asset(over: Partial<Asset>): Asset {
  return {
    id: 5,
    type: "service",
    companyId: null,
    taskIds: [],
    domain: null,
    rootDomain: null,
    ip: null,
    port: null,
    url: null,
    method: null,
    serviceType: null,
    serviceName: null,
    appName: null,
    bundleId: null,
    statusCode: null,
    pageTitle: null,
    contentLength: null,
    technologies: [],
    extra: {},
    lastSeen: new Date("2020-01-02T00:00:00.000Z"),
    createdAt: new Date("2020-01-01T00:00:00.000Z"),
    ...over,
  };
}

describe("M5 DTO mapping", () => {
  it("maps a node to TaskNodeDTO with a JSON-string payload", () => {
    const d = taskNodeDTO(node({ id: 7, kind: "intent", payload: { summary: "探测" }, priority: 2 }));
    expect(d).toMatchObject({ id: "7", type: "intent", priority: 2, state: "open", origin: "planner" });
    expect(d.ts).toBe("2020-01-01T00:00:00.000Z");
    expect(d.payload).toBe(JSON.stringify({ summary: "探测" }));
  });

  it("maps an edge and labels assets by their most identifying field", () => {
    const e: Edge = { srcId: 1, dstId: 2, rel: "yields" };
    expect(edgeDTO(e)).toEqual({ src: "1", dst: "2", rel: "yields" });

    expect(assetLabel(asset({ url: "https://a/x", method: "GET" }))).toBe("GET https://a/x");
    expect(assetLabel(asset({ domain: "a.com", port: 443 }))).toBe("a.com:443");
    expect(assetLabel(asset({ ip: "10.0.0.1" }))).toBe("10.0.0.1");
    expect(assetLabel(asset({ appName: "MyApp" }))).toBe("MyApp");
  });

  it("maps a finding row with anchored assets and pending status default", () => {
    const f: Finding = {
      id: 11,
      taskId: 3,
      nodeId: 7,
      vulnclass: "xss",
      name: "反射型 XSS",
      severity: "high",
      summary: "反射型跨站脚本",
      evidence: "poc",
      worker: "w1",
      assetIds: [5],
      status: "",
      report: "",
      createdAt: new Date("2020-01-03T00:00:00.000Z"),
    };
    const map = new Map<number, Asset>([[5, asset({ id: 5, domain: "a.com", port: 443 })]]);
    const d = findingFromDB(f, map);
    expect(d).toMatchObject({ id: "11", finding_id: "11", vulnclass: "xss", severity: "high", status: "pending", task_id: "3" });
    expect(d.assets?.[0]).toEqual({ id: "5", type: "service", label: "a.com:443" });
  });

  it("emits snake_case asset keys with ISO timestamps", () => {
    const d = assetDTO(asset({ id: 9, rootDomain: "a.com", taskIds: [1, 2] }));
    expect(d).toMatchObject({ id: 9, root_domain: "a.com", task_ids: [1, 2] });
    expect(typeof d.last_seen).toBe("string");
    expect(d.created_at).toBe("2020-01-01T00:00:00.000Z");
  });
});

describe("M5 routes", () => {
  async function withApp(fn: (token: string, inj: FastifyInstance["inject"]) => Promise<void>) {
    const { pool } = makeStubPool();
    const app = await buildApp(makeConfig(), { pool, jwtKey });
    await app.ready();
    const init = await app.inject({ method: "POST", url: "/api/auth/init", payload: { password: "password123" } });
    const token = init.json().token as string;
    try {
      await fn(token, app.inject.bind(app));
    } finally {
      await app.close();
    }
  }

  it("returns an empty graph for an unknown task and empty companies/counts", async () => {
    await withApp(async (token, inj) => {
      const auth = { authorization: `Bearer ${token}` };

      const graph = await inj({ method: "GET", url: "/api/exploration/graph?task=missing", headers: auth });
      expect(graph.statusCode).toBe(200);
      expect(graph.json()).toEqual({ nodes: [], edges: [] });

      const companies = await inj({ method: "GET", url: "/api/companies", headers: auth });
      expect(companies.statusCode).toBe(200);
      expect(companies.json()).toEqual([]);

      const counts = await inj({ method: "GET", url: "/api/assets/counts", headers: auth });
      expect(counts.statusCode).toBe(200);
      expect(counts.json()).toEqual({});
    });
  });

  it("validates delete-assets body and finding patch input", async () => {
    await withApp(async (token, inj) => {
      const auth = { authorization: `Bearer ${token}` };

      const del = await inj({ method: "DELETE", url: "/api/assets", headers: auth, payload: { ids: [] } });
      expect(del.statusCode).toBe(400);

      const missing = await inj({ method: "GET", url: "/api/exploration/findings/42", headers: auth });
      expect(missing.statusCode).toBe(404);

      const badSev = await inj({
        method: "PATCH",
        url: "/api/exploration/findings/42",
        headers: auth,
        payload: { severity: "nope" },
      });
      expect(badSev.statusCode).toBe(400);
      expect(String(badSev.json().error)).toContain("bad severity");
    });
  });

  it("returns the {workers,sessions,total} token shape for global and unknown tasks", async () => {
    const emptyTotal = { input_tokens: 0, output_tokens: 0, cache_read_tokens: 0, cache_write_tokens: 0 };
    await withApp(async (token, inj) => {
      const auth = { authorization: `Bearer ${token}` };

      // No ?task → global aggregate shape (stub pool has no result rows → zeros).
      const global = await inj({ method: "GET", url: "/api/exploration/tokens", headers: auth });
      expect(global.statusCode).toBe(200);
      expect(global.json()).toEqual({ workers: [], sessions: [], total: emptyTotal });

      // Explicit but unresolved task → same empty totals (not a 404).
      const unknown = await inj({ method: "GET", url: "/api/exploration/tokens?task=missing", headers: auth });
      expect(unknown.statusCode).toBe(200);
      expect(unknown.json()).toEqual({ workers: [], sessions: [], total: emptyTotal });
    });
  });
});
