import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";
import type { Traffic } from "../src/subsystems/traffic/store.js";

// M8q: intelligence credential retry + credential→traffic detail. Contracts
// mirror server/credentials.go; exercised over a stub DB.

interface IntelRow {
  [k: string]: unknown;
}

function intelRow(over: Record<string, unknown> = {}): IntelRow {
  return {
    id: "7",
    task_id: "1",
    node_id: null,
    kind: "credential",
    title: "creds",
    content: "c",
    evidence: "e",
    confidence: "high",
    status: "unverified",
    asset_ids: [5],
    worker: "w",
    created_at: new Date(0),
    updated_at: new Date(0),
    credential_analysis: { state: "ready", traffic: [{ id: "tr1", url: "https://h/x", method: "GET", status: 200, side: "request", excerpt: "ex", accounts: [0] }] },
    source_session: "",
    ...over,
  };
}

interface StubOpts {
  settings?: Record<string, string>;
  intel?: Record<string, IntelRow>;
  assets?: string[];
  tasks?: string[];
}

function makeStubPool(opts: StubOpts = {}): Db {
  const settings = new Map(Object.entries(opts.settings ?? {}));
  const intel = opts.intel ?? {};
  const assets = new Set(opts.assets ?? []);
  const tasks = new Set(opts.tasks ?? ["1"]);

  const handle = async (text: string, params: unknown[]) => {
    const t = text.replace(/\s+/g, " ").trim();
    const empty = { rows: [] as unknown[], rowCount: 0 };
    if (t === "BEGIN" || t === "COMMIT" || t === "ROLLBACK") return empty;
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
    if (t.startsWith("SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL) AS ok")) {
      return { rows: [{ ok: tasks.has(String(params[0])) }], rowCount: 1 };
    }
    if (t.startsWith("SELECT EXISTS(SELECT 1 FROM assets WHERE id=$1) AS ok")) {
      return { rows: [{ ok: assets.has(String(params[0])) }], rowCount: 1 };
    }
    if (t.includes("JOIN tasks t ON t.id=i.task_id AND t.deleted_at IS NULL WHERE i.id=$1")) {
      const row = intel[String(params[0])];
      return row ? { rows: [row], rowCount: 1 } : empty;
    }
    if (t.startsWith("UPDATE task_intelligence i SET credential_analysis")) {
      const row = intel[String(params[0])];
      if (!row) return empty;
      if (String(row.task_id) !== String(params[1])) return empty;
      if (row.kind !== "credential") return empty;
      const state = (row.credential_analysis as { state?: string } | null)?.state ?? "";
      return state === "processing" ? empty : { rows: [], rowCount: 1 };
    }
    if (t.includes("SELECT $1::bigint=$2::bigint OR EXISTS(SELECT 1 FROM task_relations")) {
      return { rows: [{ ok: String(params[0]) === String(params[1]) }], rowCount: 1 };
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
    dataDir: "/tmp/artex-x-m8q-data",
    skillDir: "/tmp/artex-x-m8q-skills",
    baseDir: "/tmp/artex-x-m8q-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

async function withApp(
  opts: StubOpts & { traffic?: Traffic | null },
  fn: (auth: Record<string, string>, inj: FastifyInstance["inject"]) => Promise<void>,
): Promise<void> {
  const app = await buildApp(makeConfig(), {
    pool: makeStubPool(opts),
    jwtKey,
    // null avoids opening a real on-disk store; a fake exercises the live path.
    traffic: opts.traffic ?? null,
  });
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

const ON = { task_intelligence_enabled: "true", credential_agent_enabled: "true" };

describe("credential retry", () => {
  it("409s when the agent switches are off", async () => {
    await withApp({ intel: { "7": intelRow() } }, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/tasks/1/intelligence/7/credentials/retry", headers: auth });
      expect(res.statusCode).toBe(409);
      expect(res.json().error).toBe("请先开启 Agent 开关");
    });
  });

  it("404s for a non-credential intelligence row", async () => {
    await withApp({ settings: ON, intel: { "7": intelRow({ kind: "lead" }) } }, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/tasks/1/intelligence/7/credentials/retry", headers: auth });
      expect(res.statusCode).toBe(404);
    });
  });

  it("404s when the intelligence belongs to another task", async () => {
    await withApp({ settings: ON, intel: { "7": intelRow({ task_id: "2" }) }, tasks: ["1", "2"] }, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/tasks/1/intelligence/7/credentials/retry", headers: auth });
      expect(res.statusCode).toBe(404);
    });
  });

  it("409s while the credential is processing", async () => {
    await withApp(
      { settings: ON, intel: { "7": intelRow({ credential_analysis: { state: "processing" } }) } },
      async (auth, inj) => {
        const res = await inj({ method: "POST", url: "/api/tasks/1/intelligence/7/credentials/retry", headers: auth });
        expect(res.statusCode).toBe(409);
        expect(res.json().error).toBe("该凭据正在整理，请稍后再试");
      },
    );
  });

  it("202-queues a ready credential", async () => {
    await withApp({ settings: ON, intel: { "7": intelRow() } }, async (auth, inj) => {
      const res = await inj({ method: "POST", url: "/api/tasks/1/intelligence/7/credentials/retry", headers: auth });
      expect(res.statusCode).toBe(202);
      expect(res.json()).toEqual({ queued: true });
    });
  });
});

describe("credential traffic detail", () => {
  const fakeTraffic = {
    get: (id: string) => {
      if (id === "tr1") return { req: "REQ", resp: "RESP" };
      throw new Error("no such exchange");
    },
  } as unknown as Traffic;

  it("404s for an unknown intelligence", async () => {
    await withApp({ intel: {} }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/tasks/1/intelligence/7/traffic/tr1", headers: auth });
      expect(res.statusCode).toBe(404);
    });
  });

  it("404s when the intelligence has no credential analysis", async () => {
    await withApp({ intel: { "7": intelRow({ credential_analysis: null }) } }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/tasks/1/intelligence/7/traffic/tr1", headers: auth });
      expect(res.statusCode).toBe(404);
    });
  });

  it("404s when the traffic reference is not bound", async () => {
    await withApp({ intel: { "7": intelRow() }, traffic: fakeTraffic }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/tasks/1/intelligence/7/traffic/nope", headers: auth });
      expect(res.statusCode).toBe(404);
    });
  });

  it("returns the reference plus live excerpt when the capture survives", async () => {
    await withApp({ intel: { "7": intelRow() }, traffic: fakeTraffic }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/tasks/1/intelligence/7/traffic/tr1", headers: auth });
      expect(res.statusCode).toBe(200);
      const body = res.json();
      expect(body.reference.id).toBe("tr1");
      expect(body.req).toBe("REQ");
      expect(body.resp).toBe("RESP");
      expect(body.unavailable).toBe(false);
    });
  });

  it("marks the reference unavailable when the store is disabled", async () => {
    await withApp({ intel: { "7": intelRow() }, traffic: null }, async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/tasks/1/intelligence/7/traffic/tr1", headers: auth });
      expect(res.statusCode).toBe(200);
      const body = res.json();
      expect(body.reference.id).toBe("tr1");
      expect(body.unavailable).toBe(true);
      expect(body.req).toBeUndefined();
    });
  });

  it("serves asset-scoped detail, 404ing outside the asset's intelligence", async () => {
    await withApp({ intel: { "7": intelRow() }, assets: ["5", "6"], traffic: fakeTraffic }, async (auth, inj) => {
      const ok = await inj({ method: "GET", url: "/api/assets/5/intelligence/7/traffic/tr1", headers: auth });
      expect(ok.statusCode).toBe(200);
      expect(ok.json().unavailable).toBe(false);

      const miss = await inj({ method: "GET", url: "/api/assets/6/intelligence/7/traffic/tr1", headers: auth });
      expect(miss.statusCode).toBe(404);
    });
  });
});
