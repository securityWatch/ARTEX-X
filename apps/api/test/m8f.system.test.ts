import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";
import { validIntelligenceStatus } from "../src/db/intelligence.js";

// M8f: intelligence reads/status + system resource metrics. Intelligence runs
// against a stub pg pool; the metrics route is pure host inspection.

function makeStubPool() {
  const settings = new Map<string, string>();
  const now = new Date("2026-01-01T00:00:00Z");

  const intelRow = {
    id: "10",
    task_id: "1",
    node_id: null,
    kind: "credential",
    title: "admin:admin",
    content: "本站后台默认口令",
    evidence: "登录成功页面",
    confidence: "observed",
    status: "unverified",
    asset_ids: [2],
    worker: "worker-1",
    created_at: now,
    updated_at: now,
    credential_analysis: null,
    source_session: "intent:5",
  };

  const handle = async (text: string, params: unknown[]) => {
    const t = text.replace(/\s+/g, " ").trim();
    const empty = { rows: [], rowCount: 0 };

    if (t.startsWith("SELECT value FROM settings WHERE key = $1")) {
      const v = settings.get(String(params[0]));
      return { rows: v === undefined ? [] : [{ value: v }], rowCount: v === undefined ? 0 : 1 };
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
    if (t.includes("FROM agents WHERE key=$1")) return empty;

    // scope existence
    if (t.includes("EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)")) {
      const ok = Number(params[0]) === 1;
      return { rows: [{ ok }], rowCount: 1 };
    }
    if (t.includes("EXISTS(SELECT 1 FROM assets WHERE id=$1)")) {
      const ok = Number(params[0]) === 2;
      return { rows: [{ ok }], rowCount: 1 };
    }
    if (t.includes("task_relations WHERE task_id=$1 AND source_task_id=$2")) {
      return { rows: [{ ok: true }], rowCount: 1 };
    }

    // intelligence list: counts / get / items / total
    if (t.includes("GROUP BY kind")) {
      return { rows: [{ kind: "credential", n: "3" }], rowCount: 1 };
    }
    if (t.includes("WHERE i.id=$1")) {
      if (Number(params[0]) === 10) return { rows: [intelRow], rowCount: 1 };
      return empty;
    }
    if (t.includes("ORDER BY i.id DESC")) return empty;
    if (t.includes("count(*) AS n")) return { rows: [{ n: "0" }], rowCount: 1 };

    if (t.startsWith("UPDATE task_intelligence SET status=$3")) return { rows: [], rowCount: 1 };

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
    dataDir: "/tmp/artex-x-m8f-data",
    skillDir: "/tmp/artex-x-m8f-skills",
    baseDir: "/tmp/artex-x-m8f-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

describe("M8f intelligence engine", () => {
  it("validates status per kind", () => {
    expect(validIntelligenceStatus("credential", "verified")).toBe(true);
    expect(validIntelligenceStatus("credential", "pending")).toBe(false);
    expect(validIntelligenceStatus("lead", "converted")).toBe(true);
    expect(validIntelligenceStatus("sensitive_data", "confirmed")).toBe(true);
    expect(validIntelligenceStatus("lead", "verified")).toBe(false);
    expect(validIntelligenceStatus("unknown", "verified")).toBe(false);
  });
});

describe("M8f routes", () => {
  async function withApp(fn: (auth: Record<string, string>, inj: FastifyInstance["inject"]) => Promise<void>) {
    const app = await buildApp(makeConfig(), { pool: makeStubPool(), jwtKey });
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

  it("lists intelligence with counts and feature flags", async () => {
    await withApp(async (auth, inj) => {
      const list = await inj({ method: "GET", url: "/api/tasks/1/intelligence", headers: auth });
      expect(list.statusCode).toBe(200);
      expect(list.json()).toMatchObject({
        items: [],
        total: 0,
        counts: { credential: 3, lead: 0, sensitive_data: 0 },
        enabled: false,
        credential_agent_enabled: false,
        credential_traffic_binding: false,
      });

      const assetList = await inj({ method: "GET", url: "/api/assets/2/intelligence", headers: auth });
      expect(assetList.statusCode).toBe(200);
      expect(assetList.json().items).toEqual([]);
    });
  });

  it("validates the scope id and query length", async () => {
    await withApp(async (auth, inj) => {
      const badId = await inj({ method: "GET", url: "/api/tasks/abc/intelligence", headers: auth });
      expect(badId.statusCode).toBe(400);

      const missing = await inj({ method: "GET", url: "/api/tasks/999/intelligence", headers: auth });
      expect(missing.statusCode).toBe(404);
      expect(missing.json().error).toBe("任务或资产不存在");

      const noAsset = await inj({ method: "GET", url: "/api/assets/999/intelligence", headers: auth });
      expect(noAsset.statusCode).toBe(404);

      const longQ = await inj({ method: "GET", url: "/api/tasks/1/intelligence?q=" + "x".repeat(501), headers: auth });
      expect(longQ.statusCode).toBe(400);
      expect(longQ.json().error).toBe("搜索关键词过长");
    });
  });

  it("reads one intelligence row and enforces scope", async () => {
    await withApp(async (auth, inj) => {
      const detail = await inj({ method: "GET", url: "/api/tasks/1/intelligence/10", headers: auth });
      expect(detail.statusCode).toBe(200);
      expect(detail.json()).toMatchObject({
        id: 10,
        task_id: 1,
        kind: "credential",
        asset_ids: [2],
        inherited: false,
        source_session: "intent:5",
      });
      expect(detail.json().node_id).toBeUndefined();

      const assetDetail = await inj({ method: "GET", url: "/api/assets/2/intelligence/10", headers: auth });
      expect(assetDetail.statusCode).toBe(200);
      expect(assetDetail.json().id).toBe(10);

      const missing = await inj({ method: "GET", url: "/api/tasks/1/intelligence/99", headers: auth });
      expect(missing.statusCode).toBe(404);
      expect(missing.json().error).toBe("情报不存在或不属于当前范围");
    });
  });

  it("updates status with per-kind validation", async () => {
    await withApp(async (auth, inj) => {
      const bad = await inj({ method: "PATCH", url: "/api/tasks/1/intelligence/10", headers: auth, payload: { status: "bogus" } });
      expect(bad.statusCode).toBe(400);
      expect(bad.json().error).toBe("invalid intelligence: 状态无效");

      const ok = await inj({ method: "PATCH", url: "/api/tasks/1/intelligence/10", headers: auth, payload: { status: "verified" } });
      expect(ok.statusCode).toBe(200);
      expect(ok.json()).toEqual({ updated: true });

      const foreign = await inj({ method: "PATCH", url: "/api/tasks/999/intelligence/10", headers: auth, payload: { status: "verified" } });
      expect(foreign.statusCode).toBe(404);

      const missing = await inj({ method: "PATCH", url: "/api/tasks/1/intelligence/99", headers: auth, payload: { status: "verified" } });
      expect(missing.statusCode).toBe(404);
    });
  });

  it("serves the system metrics snapshot", async () => {
    await withApp(async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/system/metrics", headers: auth });
      expect(res.statusCode).toBe(200);
      const m = res.json();
      expect(m.scope).toBe("container");
      expect(m.supported).toBe(true);
      expect(typeof m.timestamp).toBe("string");
      expect(typeof m.cpu.percent).toBe("number");
      expect(typeof m.memory.used_bytes).toBe("number");
      expect(m.memory.percent).toBeGreaterThanOrEqual(0);
      expect(m.memory.percent).toBeLessThanOrEqual(100);
      expect(typeof m.disk.total_bytes).toBe("number");
      expect(typeof m.data_disk.total_bytes).toBe("number");
      expect(typeof m.container_metrics).toBe("boolean");
    });
  });
});
