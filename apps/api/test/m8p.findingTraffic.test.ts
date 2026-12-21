import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { Pool } from "pg";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";
import {
  EvidenceError,
  normalizeTrafficRefs,
  trafficSnapshotID,
  type TrafficEvidenceSnapshot,
} from "../src/db/findingTraffic.js";
import { EvidenceStore } from "../src/subsystems/evidence/store.js";
import type { EvidenceExchange, Traffic } from "../src/subsystems/traffic/store.js";

// M8p: finding-traffic evidence binding. Pure helpers (ref normalization,
// content-addressed snapshot ids), the evidence store's fs/hashing roundtrip,
// and the route layer's validation/contracts via a stub DB.

function sha(body: string): string {
  return createHash("sha256").update(Buffer.from(body, "utf8")).digest("hex");
}

describe("finding-traffic helpers", () => {
  it("defaults role to supporting, dedupes by traffic id", () => {
    const refs = normalizeTrafficRefs([
      { traffic_id: " a ", role: "proof", note: "n" },
      { traffic_id: "a" },
      { traffic_id: "b", role: "baseline" },
    ]);
    expect(refs).toEqual([
      { traffic_id: "a", role: "proof", note: "n" },
      { traffic_id: "b", role: "baseline", note: "" },
    ]);
  });

  it("rejects empty ids and invalid roles", () => {
    expect(() => normalizeTrafficRefs([{ traffic_id: "  " }])).toThrow(EvidenceError);
    expect(() => normalizeTrafficRefs([{ traffic_id: "x", role: "bogus" }])).toThrow(EvidenceError);
  });

  it("derives a stable snapshot id independent of id/created_at", () => {
    const base: TrafficEvidenceSnapshot = {
      id: "",
      source_traffic_id: "t1",
      captured_at: 1700000000,
      url: "https://h/x",
      method: "GET",
      status: 200,
      content_type: "text/plain",
      req_head: "GET /x HTTP/1.1\n",
      resp_head: "HTTP/1.1 200 OK\n",
      req_hash: sha("hello"),
      resp_hash: sha("world!"),
      req_len: 5,
      resp_len: 6,
      created_at: new Date(0),
    };
    const a = trafficSnapshotID(base);
    const b = trafficSnapshotID({ ...base, id: "anything", created_at: new Date(1234567890) });
    expect(a).toBe(b);
    expect(a).toMatch(/^[0-9a-f]{64}$/);
    const c = trafficSnapshotID({ ...base, url: "https://h/y" });
    expect(c).not.toBe(a);
  });
});

describe("evidence store fs roundtrip", () => {
  function makeStore(dir: string, exchanges: EvidenceExchange[]): EvidenceStore {
    const fakeTraffic = {
      readEvidence: (ids: readonly string[]) => {
        const byId = new Map(exchanges.map((e) => [e.id, e]));
        return ids.map((id) => {
          const e = byId.get(id);
          if (!e) throw new Error(`exchange ${id} 无正文记录`);
          return e;
        });
      },
    } as unknown as Traffic;
    return new EvidenceStore({} as Pool, () => fakeTraffic, dir);
  }

  it("copies bodies into content-addressed blobs and reads them back", () => {
    const dir = mkdtempSync(join(tmpdir(), "artex-x-ev-"));
    try {
      const store = makeStore(dir, [
        {
          id: "t1",
          ts: 1700000000,
          url: "https://h/x",
          method: "GET",
          status: 200,
          contentType: "text/plain",
          reqHead: "GET /x HTTP/1.1\n",
          respHead: "HTTP/1.1 200 OK\n",
          reqBody: Buffer.from("hello"),
          respBody: Buffer.from("world!"),
          reqLen: 5,
          respLen: 6,
          reqHash: sha("hello"),
          respHash: sha("world!"),
        },
      ]);
      const prepared = store.prepare([{ traffic_id: "t1", role: "proof" }]);
      expect(prepared).toHaveLength(1);
      const snap = prepared[0]!.snapshot;
      expect(snap.id).toBe(trafficSnapshotID(snap));
      expect(prepared[0]!.ref.role).toBe("proof");
      expect(store.openBody(snap, "request").data.toString("utf8")).toBe("hello");
      expect(store.openBody(snap, "response").data.toString("utf8")).toBe("world!");
      const blob = join(dir, "blobs", sha("hello").slice(0, 2), `${sha("hello")}.bin`);
      expect(existsSync(blob)).toBe(true);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects a body whose length does not match the expectation", () => {
    const dir = mkdtempSync(join(tmpdir(), "artex-x-ev-"));
    try {
      const store = makeStore(dir, []);
      expect(() => store.writeBody(Buffer.from("abc"), 9, "")).toThrow(/正文不完整/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

// --- route layer with a stub DB --------------------------------------------

function findingRow(over: Record<string, unknown> = {}) {
  return {
    id: "1",
    task_id: "1",
    node_id: "11",
    vulnclass: "sqli",
    name: "SQLi",
    severity: "high",
    summary: "s",
    evidence: "e",
    worker: "w",
    asset_ids: [],
    status: "pending",
    report: "",
    verification_status: "unverified",
    verification_note: "",
    proof_quote: "",
    poe_level: 0,
    created_at: new Date(0),
    ...over,
  };
}

function makeStubPool() {
  const settings = new Map<string, string>();
  const handle = async (text: string, params: unknown[]) => {
    const t = text.replace(/\s+/g, " ").trim();
    const empty = { rows: [], rowCount: 0 };
    if (t === "BEGIN" || t === "COMMIT" || t === "ROLLBACK") return empty;
    if (t.startsWith("SELECT pg_advisory_xact_lock")) return empty;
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
    if (t.includes("FROM findings WHERE id = $1") && !t.includes("evidence_version")) {
      return String(params[0]) === "1" ? { rows: [findingRow()], rowCount: 1 } : empty;
    }
    if (t.startsWith("SELECT evidence_version,report_evidence_version FROM findings WHERE id = $1")) {
      return String(params[0]) === "1"
        ? { rows: [{ evidence_version: "0", report_evidence_version: "0" }], rowCount: 1 }
        : empty;
    }
    if (t.includes("FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots")) {
      return empty;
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
    dataDir: "/tmp/artex-x-m8p-data",
    skillDir: "/tmp/artex-x-m8p-skills",
    baseDir: "/tmp/artex-x-m8p-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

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

describe("finding-traffic routes", () => {
  it("returns an empty binding list for a finding with no evidence", async () => {
    await withApp(async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/findings/1/traffic", headers: auth });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ finding_id: "1", version: 0, report_version: 0, bindings: [] });
    });
  });

  it("404s for a missing finding", async () => {
    await withApp(async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/exploration/findings/999/traffic", headers: auth });
      expect(res.statusCode).toBe(404);
      expect(res.json().error).toBe("finding not found");
    });
  });

  it("400s on empty or malformed bind bodies", async () => {
    await withApp(async (auth, inj) => {
      const empty = await inj({ method: "POST", url: "/api/exploration/findings/1/traffic", headers: auth, payload: { traffic_refs: [] } });
      expect(empty.statusCode).toBe(400);
      expect(empty.json().error).toBe("请选择流量");

      const malformed = await inj({ method: "POST", url: "/api/exploration/findings/1/traffic", headers: auth, payload: { nope: 1 } });
      expect(malformed.statusCode).toBe(400);
      expect(malformed.json().error).toBe("invalid body");
    });
  });

  it("400s when PATCH omits version or PUT omits binding_ids", async () => {
    await withApp(async (auth, inj) => {
      const patch = await inj({ method: "PATCH", url: "/api/exploration/findings/1/traffic/5", headers: auth, payload: { role: "proof" } });
      expect(patch.statusCode).toBe(400);
      expect(patch.json().error).toBe("version 和有效请求体必填");

      const put = await inj({ method: "PUT", url: "/api/exploration/findings/1/traffic/order", headers: auth, payload: { version: 1 } });
      expect(put.statusCode).toBe(400);
      expect(put.json().error).toBe("binding_ids 必填");
    });
  });

  it("400s on a non-numeric binding id", async () => {
    await withApp(async (auth, inj) => {
      const res = await inj({ method: "DELETE", url: "/api/exploration/findings/1/traffic/abc", headers: auth, payload: { version: 1 } });
      expect(res.statusCode).toBe(400);
      expect(res.json().error).toBe("invalid binding id");
    });
  });
});
