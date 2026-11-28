import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";
import { parseUpdateProxy } from "../src/subsystems/update/settings.js";
import { compareToLatest, LATEST_VERSION } from "../src/routes/update.js";

// M8j: self-update network settings + per-task proxy test. Settings persist in
// the stub settings map; the task proxy test resolves a task through the tasks
// table and reports "direct" when no global proxy is configured.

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
    if (t === "SELECT id FROM tasks WHERE id=$1 AND deleted_at IS NULL") {
      const id = Number(params[0]);
      if (id === 1) return { rows: [{ id: "1" }], rowCount: 1 };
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
    dataDir: "/tmp/artex-x-m8j-data",
    skillDir: "/tmp/artex-x-m8j-skills",
    baseDir: "/tmp/artex-x-m8j-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

describe("M8j update settings", () => {
  it("validates the update proxy", () => {
    expect(parseUpdateProxy("")).toBe("");
    expect(parseUpdateProxy("http://10.0.0.1:8080")).toBe("http://10.0.0.1:8080");
    expect(parseUpdateProxy("socks5://10.0.0.1:1080")).toBe("socks5://10.0.0.1:1080");
    expect(() => parseUpdateProxy("ftp://10.0.0.1")).toThrow(/协议/);
    expect(() => parseUpdateProxy("http://10.0.0.1:8080/path")).toThrow(/不能包含路径/);
    expect(() => parseUpdateProxy("http://10.0.0.1:8080/?q=1")).toThrow(/不能包含路径/);
  });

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

  it("defaults empty and round-trips a proxy", async () => {
    await withApp(async (auth, inj) => {
      const def = await inj({ method: "GET", url: "/api/update/settings", headers: auth });
      expect(def.statusCode).toBe(200);
      expect(def.json()).toEqual({ proxy: "" });

      const put = await inj({
        method: "PUT",
        url: "/api/update/settings",
        headers: auth,
        payload: { proxy: "http://10.0.0.1:8080" },
      });
      expect(put.statusCode).toBe(200);
      expect(put.json()).toEqual({ proxy: "http://10.0.0.1:8080" });

      const got = await inj({ method: "GET", url: "/api/update/settings", headers: auth });
      expect(got.json()).toEqual({ proxy: "http://10.0.0.1:8080" });

      const bad = await inj({
        method: "PUT",
        url: "/api/update/settings",
        headers: auth,
        payload: { proxy: "http://10.0.0.1:8080/path" },
      });
      expect(bad.statusCode).toBe(400);
      expect(bad.json().error).toContain("不能包含路径");
    });
  });

  it("reports direct task proxy when no global proxy is set", async () => {
    await withApp(async (auth, inj) => {
      const ok = await inj({ method: "POST", url: "/api/tasks/1/proxy/test", headers: auth });
      expect(ok.statusCode).toBe(200);
      expect(ok.json()).toEqual({ ok: true, direct: true });

      const missing = await inj({ method: "POST", url: "/api/tasks/999/proxy/test", headers: auth });
      expect(missing.statusCode).toBe(404);
      expect(missing.json().error).toBe("task not found");
    });
  });

  it("compares running version against the advertised latest", () => {
    expect(compareToLatest("0.3.31")).toEqual({ comparable: true, hasUpdate: true });
    expect(compareToLatest("v0.3.32")).toEqual({ comparable: true, hasUpdate: false });
    expect(compareToLatest("0.4.0")).toEqual({ comparable: true, hasUpdate: false });
    expect(compareToLatest("dev")).toEqual({ comparable: false, hasUpdate: false });
    expect(LATEST_VERSION).toBe("v0.3.32");
  });

  it("serves the reference-matching update card payload", async () => {
    await withApp(async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/update/check", headers: auth });
      expect(res.statusCode).toBe(200);
      const b = res.json();
      expect(b.mode).toBe("docker");
      expect(b.latest).toBe(LATEST_VERSION);
      expect(b.asset).toBe("artex-x-0.3.32-linux-amd64.zip");
      expect(b.asset_available).toBe(true);
      // VERSION is "dev" under test → not semver, so no update is advertised.
      expect(b.comparable).toBe(false);
      expect(b.has_update).toBe(false);
    });
  });

  it("persists a settings-backed ScopeSentry datasource", async () => {
    await withApp(async (auth, inj) => {
      const empty = await inj({ method: "GET", url: "/api/sync/scopesentry/status", headers: auth });
      expect(empty.json()).toEqual({
        exists: true,
        configured: false,
        enabled: false,
        reachable: false,
        url: "",
        tools: [],
      });

      const save = await inj({
        method: "POST",
        url: "/api/sync/scopesentry/datasource",
        headers: auth,
        payload: { url: "https://ss.example.com/mcp", api_key: "ssk_abc" },
      });
      expect(save.statusCode).toBe(200);
      expect(save.json()).toEqual({ id: 1, enabled: true });

      const after = await inj({ method: "GET", url: "/api/sync/scopesentry/status", headers: auth });
      expect(after.json().configured).toBe(true);
      expect(after.json().enabled).toBe(true);
      expect(after.json().url).toBe("https://ss.example.com/mcp");

      // Placeholder create ({}) must not clear the saved configuration.
      const placeholder = await inj({
        method: "POST",
        url: "/api/sync/scopesentry/datasource",
        headers: auth,
        payload: {},
      });
      expect(placeholder.json()).toEqual({ id: 1, enabled: true });
    });
  });
});
