import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { Pool } from "pg";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";
import { buildFindingAssetTree } from "../src/db/findingAssets.js";

// M8y: finding asset tree (GET /api/exploration/findings/asset-tree).
// Mirrors db/finding_assets.go BuildFindingAssetTree: assets carrying a finding
// plus ancestors, with subtree-aggregated counts and an「未关联资产」bucket.

interface AssetSeed {
  id: number;
  type: string;
  company_id?: number;
  domain?: string;
  root_domain?: string;
  ip?: string;
  url?: string;
  port?: number;
  service_type?: string;
  app_name?: string;
}

function assetDbRow(a: AssetSeed) {
  return {
    id: String(a.id),
    type: a.type,
    company_id: String(a.company_id ?? 0),
    domain: a.domain ?? "",
    root_domain: a.root_domain ?? "",
    ip: a.ip ?? "",
    url: a.url ?? "",
    port: a.port ?? 0,
    service_type: a.service_type ?? "",
    app_name: a.app_name ?? "",
  };
}

function hitRow(severity: string, assetIDs: number[], ts = new Date("2024-01-01T00:00:00Z")) {
  return { severity, created_at: ts, asset_ids: JSON.stringify(assetIDs) };
}

interface StubOpts {
  hits?: Array<ReturnType<typeof hitRow>>;
  assets?: AssetSeed[];
  companies?: Array<{ id: number; name: string }>;
}

function makeStubPool(opts: StubOpts = {}): Db {
  const settings = new Map<string, string>();
  const empty = { rows: [] as unknown[], rowCount: 0 };
  const handle = async (text: string, params: unknown[]) => {
    const t = text.replace(/\s+/g, " ").trim();
    if (t === "BEGIN" || t === "COMMIT" || t === "ROLLBACK") return empty;
    if (t.startsWith("SELECT value FROM settings WHERE key = $1")) {
      const v = settings.get(String(params[0]));
      return v === undefined ? empty : { rows: [{ value: v }], rowCount: 1 };
    }
    if (t.startsWith("INSERT INTO settings(key, value)")) {
      const key = String(params[0]);
      if (t.includes("RETURNING key")) {
        if (settings.has(key)) return empty;
        settings.set(key, String(params[1]));
        return { rows: [{ key }], rowCount: 1 };
      }
      settings.set(key, String(params[1]));
      return { rows: [], rowCount: 1 };
    }
    if (t.includes("COALESCE(f.asset_ids::text,'[]')")) {
      const rows = opts.hits ?? [];
      return { rows, rowCount: rows.length };
    }
    if (t.includes("FROM assets a WHERE a.id = ANY($1::bigint[])")) {
      const rows = (opts.assets ?? []).map(assetDbRow);
      return { rows, rowCount: rows.length };
    }
    if (t.includes("a.type='service'") || t.includes("a.type='subdomain'") || t.includes("a.type='ip'") || t.includes("a.type='root_domain'")) {
      return empty;
    }
    if (t.includes("FROM companies WHERE id = ANY")) {
      const rows = (opts.companies ?? []).map((c) => ({ id: String(c.id), name: c.name }));
      return { rows, rowCount: rows.length };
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
    dataDir: "/tmp/artex-x-m8y-data",
    skillDir: "/tmp/artex-x-m8y-skills",
    baseDir: "/tmp/artex-x-m8y-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

describe("finding asset tree", () => {
  it("returns an empty tree over HTTP when there are no findings", async () => {
    const app: FastifyInstance = await buildApp(makeConfig(), { pool: makeStubPool({}), jwtKey, traffic: null });
    await app.ready();
    try {
      const init = await app.inject({ method: "POST", url: "/api/auth/init", payload: { password: "password123" } });
      const auth = { authorization: `Bearer ${init.json().token as string}` };
      const res = await app.inject({ method: "GET", url: "/api/exploration/findings/asset-tree", headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ nodes: [], finding_total: 0, truncated: false });
    } finally {
      await app.close();
    }
  });

  it("builds the endpoint→service→ip parent chain with rolled-up counts", async () => {
    const pool = makeStubPool({
      hits: [hitRow("high", [1])],
      assets: [
        { id: 1, type: "endpoint", url: "http://10.0.0.5/admin" },
        { id: 2, type: "service", ip: "10.0.0.5", port: 8080 },
        { id: 3, type: "ip", ip: "10.0.0.5" },
      ],
    });
    const tree = await buildFindingAssetTree(pool as unknown as Pool, {});
    expect(tree.finding_total).toBe(1);
    expect(tree.truncated).toBe(false);
    const byKey = new Map(tree.nodes.map((n) => [n.key, n]));

    const ep = byKey.get("a:1");
    expect(ep).toBeDefined();
    expect(ep?.kind).toBe("endpoint");
    expect(ep?.label).toBe("http://10.0.0.5/admin");
    expect(ep?.asset_id).toBe(1);
    expect(ep?.parent).toBe("a:2");
    expect(ep?.self).toBe(1);
    expect(ep?.total).toBe(1);
    expect(ep?.high).toBe(1);

    const svc = byKey.get("a:2");
    expect(svc?.kind).toBe("service");
    expect(svc?.label).toBe("10.0.0.5:8080"); // service without URL gets host:port
    expect(svc?.parent).toBe("a:3");
    expect(svc?.total).toBe(1);

    const ip = byKey.get("a:3");
    expect(ip?.kind).toBe("ip");
    expect(ip?.label).toBe("10.0.0.5");
    expect(ip?.parent).toBeUndefined();
    expect(ip?.total).toBe(1);
  });

  it("buckets findings whose asset is missing under 未关联资产", async () => {
    // asset_ids points at id 99, which the assets query never returns → the
    // finding counts into the unassigned bucket (deleted-asset sentinel).
    const pool = makeStubPool({ hits: [hitRow("low", [99])], assets: [] });
    const tree = await buildFindingAssetTree(pool as unknown as Pool, {});
    expect(tree.nodes).toHaveLength(1);
    const unassigned = tree.nodes[0];
    expect(unassigned?.key).toBe("__none__");
    expect(unassigned?.kind).toBe("none");
    expect(unassigned?.label).toBe("未关联资产");
    expect(unassigned?.self).toBe(1);
    expect(unassigned?.total).toBe(1);
    expect(unassigned?.low).toBe(1);
  });

  it("attaches a company parent to a top-level root_domain asset", async () => {
    const pool = makeStubPool({
      hits: [hitRow("critical", [4])],
      assets: [{ id: 4, type: "root_domain", domain: "example.com", company_id: 7 }],
      companies: [{ id: 7, name: "ACME" }],
    });
    const tree = await buildFindingAssetTree(pool as unknown as Pool, {});
    const byKey = new Map(tree.nodes.map((n) => [n.key, n]));
    const root = byKey.get("a:4");
    expect(root?.kind).toBe("root_domain");
    expect(root?.parent).toBe("c:7");
    expect(root?.total).toBe(1);
    const company = byKey.get("c:7");
    expect(company?.kind).toBe("company");
    expect(company?.label).toBe("ACME");
    expect(company?.total).toBe(1);
  });
});
