import { describe, expect, it } from "vitest";
import { createServer, type Server } from "node:http";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";
import { maskSecrets, validateProxyURL } from "../src/subsystems/proxy/validate.js";
import { parseProxyBatch } from "../src/subsystems/proxy/pool.js";
import { probeEgress } from "../src/subsystems/proxy/egress.js";
import { egressWarnings, isLoopbackProxy, judgeEgress, type EgressCheck } from "../src/subsystems/proxy/egressReport.js";

// M8h: proxy-pool management (settings-backed) + egress probe. Pool state lives
// in the settings map of the stub pool; the egress probe is exercised directly
// against a loopback IP-echo server (no proxy) so it is fully offline.

function makeStubPool() {
  const settings = new Map<string, string>();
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
    dataDir: "/tmp/artex-x-m8h-data",
    skillDir: "/tmp/artex-x-m8h-skills",
    baseDir: "/tmp/artex-x-m8h-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

function startIpEcho(ip: string): Promise<{ server: Server; port: number }> {
  return new Promise((resolve) => {
    const server = createServer((_req, res) => {
      res.statusCode = 200;
      res.setHeader("Content-Type", "application/json");
      res.end(JSON.stringify({ ip }));
    });
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      resolve({ server, port });
    });
  });
}

describe("M8h proxy helpers", () => {
  it("masks userinfo and validates proxy URLs", () => {
    expect(maskSecrets("http://user:pass@1.2.3.4:8080")).toBe("http://***@1.2.3.4:8080");
    expect(maskSecrets("socks5://1.2.3.4:1080")).toBe("socks5://1.2.3.4:1080");

    expect(validateProxyURL("http://10.0.0.1:8080").hostname).toBe("10.0.0.1");
    expect(() => validateProxyURL("10.0.0.1:8080")).toThrow(/缺少协议/);
    expect(() => validateProxyURL("ftp://10.0.0.1")).toThrow(/不支持的代理协议/);
  });

  it("parses batches with dedupe and errors", () => {
    const text = [
      "# comment",
      "http://10.0.0.1:8080|name1|remark1",
      "http://10.0.0.1:8080",
      "badline",
      "socks5://10.0.0.2:1080",
    ].join("\n");
    const { entries, errors } = parseProxyBatch(text);
    expect(entries).toHaveLength(2);
    expect(entries[0]!.name).toBe("name1");
    expect(entries[0]!.remark).toBe("remark1");
    expect(errors).toHaveLength(2);
    expect(errors.map((e) => e.error).some((m) => m.includes("重复"))).toBe(true);
  });

  it("probes a loopback IP echo directly", async () => {
    const { server, port } = await startIpEcho("203.0.113.7");
    try {
      const res = await probeEgress("", [`http://127.0.0.1:${port}/`], 5000);
      expect(res.ok).toBe(true);
      expect(res.exit_ip).toBe("203.0.113.7");
      expect(res.via).toBe("direct");
      expect(res.probes).toHaveLength(1);
      expect(res.probes[0]!.ok).toBe(true);
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });

  it("reports an unparseable proxy inline", async () => {
    const res = await probeEgress("ftp://1.2.3.4", ["http://127.0.0.1:1/"], 1000);
    expect(res.ok).toBe(false);
    expect(res.error).toContain("不支持的代理协议");
    expect(res.probes).toEqual([]);
  });
});

describe("M8h proxy-pool routes", () => {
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

  it("starts empty and imports with defaults", async () => {
    await withApp(async (auth, inj) => {
      const empty = await inj({ method: "GET", url: "/api/settings/proxy-pool", headers: auth });
      expect(empty.statusCode).toBe(200);
      const e = empty.json();
      expect(e.entries).toEqual([]);
      expect(e.active_id).toBe("");
      expect(e.strategy).toBe("sequential");
      expect(e.interval_seconds).toBe(30);

      const imp = await inj({
        method: "POST",
        url: "/api/settings/proxy-pool/import",
        headers: auth,
        payload: { text: "http://10.0.0.1:8080|n1|r1\nhttp://10.0.0.1:8080\nbadline" },
      });
      expect(imp.statusCode).toBe(200);
      const body = imp.json();
      expect(body.entries).toHaveLength(1);
      expect(body.entries[0].name).toBe("n1");
      expect(body.errors).toHaveLength(2);
      expect(body.active_id).toBe(body.entries[0].id);

      const got = await inj({ method: "GET", url: "/api/settings/proxy-pool", headers: auth });
      expect(got.json().entries).toHaveLength(1);
      expect(got.json().active_proxy).toContain("10.0.0.1:8080");
    });
  });

  it("rejects bad rotation settings on import", async () => {
    await withApp(async (auth, inj) => {
      const bad = await inj({
        method: "POST",
        url: "/api/settings/proxy-pool/import",
        headers: auth,
        payload: { text: "http://10.0.0.1:8080", interval_seconds: 1 },
      });
      expect(bad.statusCode).toBe(400);
      expect(bad.json().error).toContain("不能小于");
    });
  });

  it("updates, activates, and deletes entries", async () => {
    await withApp(async (auth, inj) => {
      const imp = await inj({
        method: "POST",
        url: "/api/settings/proxy-pool/import",
        headers: auth,
        payload: { text: "http://10.0.0.1:8080\nhttp://10.0.0.2:8080" },
      });
      const entries = imp.json().entries as Array<{ id: string }>;
      expect(entries).toHaveLength(2);
      const first = entries[0]!.id;
      const second = entries[1]!.id;

      const rename = await inj({ method: "PUT", url: `/api/settings/proxy-pool/${first}`, headers: auth, payload: { name: "renamed" } });
      expect(rename.statusCode).toBe(200);
      expect(rename.json().entry.name).toBe("renamed");

      const disable = await inj({ method: "PUT", url: `/api/settings/proxy-pool/${first}`, headers: auth, payload: { enabled: false } });
      expect(disable.json().entry.enabled).toBe(false);
      expect(disable.json().entry.health).toBe("disabled");

      const actDisabled = await inj({ method: "POST", url: `/api/settings/proxy-pool/${first}/activate`, headers: auth });
      expect(actDisabled.statusCode).toBe(400);

      const actOk = await inj({ method: "POST", url: `/api/settings/proxy-pool/${second}/activate`, headers: auth });
      expect(actOk.statusCode).toBe(200);
      expect(actOk.json().active_id).toBe(second);

      const del = await inj({ method: "DELETE", url: `/api/settings/proxy-pool/${second}`, headers: auth });
      expect(del.statusCode).toBe(200);
      expect(del.json().ok).toBe(true);

      const missing = await inj({ method: "DELETE", url: `/api/settings/proxy-pool/nope`, headers: auth });
      expect(missing.statusCode).toBe(404);
    });
  });

  it("tests a missing entry and an empty test-all", async () => {
    await withApp(async (auth, inj) => {
      const t = await inj({ method: "POST", url: `/api/settings/proxy-pool/nope/test`, headers: auth });
      expect(t.statusCode).toBe(404);

      const all = await inj({ method: "POST", url: `/api/settings/proxy-pool/test-all`, headers: auth });
      expect(all.statusCode).toBe(200);
      expect(all.json().entries).toEqual([]);
    });
  });

  it("reports egress against a loopback probe (direct only)", async () => {
    const { server, port } = await startIpEcho("198.51.100.9");
    try {
      await withApp(async (auth, inj) => {
        const put = await inj({
          method: "PUT",
          url: "/api/settings",
          headers: auth,
          payload: { egress_probe_url: `http://127.0.0.1:${port}/` },
        });
        expect(put.statusCode).toBe(200);

        const res = await inj({ method: "POST", url: "/api/settings/proxy/test", headers: auth, payload: {} });
        expect(res.statusCode).toBe(200);
        const rep = res.json();
        expect(rep.ok).toBe(true);
        expect(rep.capture).toBe(false);
        expect(rep.checks).toHaveLength(2);
        expect(rep.checks[0].key).toBe("direct");
        expect(rep.checks[0].result.ok).toBe(true);
        expect(rep.checks[0].result.exit_ip).toBe("198.51.100.9");
        expect(rep.checks[1].key).toBe("global");
        expect(rep.checks[1].skipped).toBe(true);
        expect(rep.checks[1].skip_code).toBe("no_proxy");
      });
    } finally {
      await new Promise<void>((r) => server.close(() => r()));
    }
  });
});

describe("M8i egress report helpers", () => {
  function check(key: string, ok: boolean, exitIP?: string, skipped = false): EgressCheck {
    return { key, label: key, skipped, result: { ok, latency_ms: 0, exit_ip: exitIP, probes: [] } };
  }

  it("judges global first, then direct", () => {
    expect(judgeEgress([check("direct", true), check("global", false)])).toBe(false);
    expect(judgeEgress([check("direct", true), check("global", false, undefined, true)])).toBe(true);
    expect(judgeEgress([check("direct", false), check("global", false, undefined, true)])).toBe(false);
  });

  it("emits same-ip and pending warnings", () => {
    const warnings = egressWarnings([check("direct", true, "1.2.3.4"), check("global", true, "1.2.3.4")], {
      capture: false,
      configured: "http://10.0.0.1:8080",
      savedProxy: "http://9.9.9.9:8080",
      pending: true,
    });
    expect(warnings.some((w) => w.includes("尚未保存"))).toBe(true);
    expect(warnings.some((w) => w.includes("相同"))).toBe(true);
  });

  it("detects loopback proxy hosts", () => {
    expect(isLoopbackProxy("http://127.0.0.1:8080")).toBe(true);
    expect(isLoopbackProxy("http://localhost:8080")).toBe(true);
    expect(isLoopbackProxy("http://10.0.0.1:8080")).toBe(false);
  });
});
