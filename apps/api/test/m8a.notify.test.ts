import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";

// M8a offline tests: notification channel management (metadata, CRUD with
// credential masking + destination-change guard, connectivity test, delivery
// history + retry) against a stub pg pool (no real DB, no network except the
// email test path which short-circuits before any SMTP work).

function makeStubPool() {
  const settings = new Map<string, string>();
  const now = new Date("2026-01-01T00:00:00Z");
  const channels: Record<string, Record<string, unknown>> = {
    "1": {
      id: "1",
      name: "Hook",
      kind: "webhook",
      enabled: true,
      config: { url: "https://old.example.com/hook", method: "POST", headers: { Authorization: "Bearer supersecret" } },
      mode: "realtime",
      filter: {},
      rate_per_min: "0",
      created_at: now,
      updated_at: now,
    },
    "2": {
      id: "2",
      name: "Mail",
      kind: "email",
      enabled: true,
      config: { host: "smtp.example.com", port: 587, tls: true, from: "a@example.com", to: ["b@example.com"], username: "u", password: "pw" },
      mode: "realtime",
      filter: {},
      rate_per_min: "60",
      created_at: now,
      updated_at: now,
    },
  };

  const handle = async (text: string, params: unknown[]) => {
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
    if (t.startsWith("INSERT INTO notification_channels")) {
      return { rows: [{ id: "3" }], rowCount: 1 };
    }
    if (t.startsWith("UPDATE notification_channels") || t.startsWith("DELETE FROM notification_channels")) {
      const ok = params[0] === 1 || params[0] === "1" || params[0] === 2 || params[0] === "2";
      return { rows: [], rowCount: ok ? 1 : 0 };
    }
    if (t.includes("FROM notification_channels WHERE id=")) {
      const row = channels[String(params[0])];
      return row ? { rows: [row], rowCount: 1 } : { rows: [], rowCount: 0 };
    }
    if (t.includes("FROM notification_channels ORDER BY")) {
      return { rows: [channels["1"], channels["2"]], rowCount: 2 };
    }
    if (t.startsWith("UPDATE notification_deliveries")) {
      const ok = params[0] === 1 || params[0] === "1";
      return { rows: [], rowCount: ok ? 1 : 0 };
    }
    if (t.includes("AS channels")) {
      return {
        rows: [{ channels: "0", channels_on: "0", pending: "0", failed: "0", sent_today: "0", backlog_age_ms: "0" }],
        rowCount: 1,
      };
    }
    return { rows: [], rowCount: 0 };
  };
  const pool = {
    query: (text: string, params: unknown[] = []) => handle(text, params),
    connect: () => ({ query: (text: string, params: unknown[] = []) => handle(text, params), release: () => {} }),
  };
  return { pool: pool as unknown as Db };
}

function makeConfig(): AppConfig {
  return {
    httpAddr: ":0",
    httpPort: 0,
    dataDir: "/tmp/artex-x-m8a-data",
    skillDir: "/tmp/artex-x-m8a-skills",
    baseDir: "/tmp/artex-x-m8a-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

describe("M8a notify management routes", () => {
  async function withApp(fn: (auth: Record<string, string>, inj: FastifyInstance["inject"]) => Promise<void>) {
    const { pool } = makeStubPool();
    const app = await buildApp(makeConfig(), { pool, jwtKey });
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

  it("returns page metadata", async () => {
    await withApp(async (auth, inj) => {
      const meta = await inj({ method: "GET", url: "/api/notify/meta", headers: auth });
      expect(meta.statusCode).toBe(200);
      const body = meta.json();
      expect(body.enabled).toBe(true);
      expect(Array.isArray(body.kinds)).toBe(true);
      expect(body.kinds.map((k: { kind: string }) => k.kind)).toContain("wecom");
      expect(body.defaults.digest_interval_min).toBe(30);
    });
  });

  it("lists channels with credentials masked", async () => {
    await withApp(async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/notify/channels", headers: auth });
      expect(res.statusCode).toBe(200);
      const channels = res.json().channels as Array<Record<string, unknown>>;
      const hook = channels.find((c) => c.id === 1)!;
      expect((hook.config as Record<string, unknown>).url).toMatch(/^__masked__/);
      expect((hook.config as Record<string, unknown>).headers).toBe("__masked__");
      expect(hook.secret_keys).toEqual(["url", "headers"]);
      const mail = channels.find((c) => c.id === 2)!;
      expect((mail.config as Record<string, unknown>).host).toBe("smtp.example.com");
      expect((mail.config as Record<string, unknown>).password).toMatch(/^__masked__/);
    });
  });

  it("validates channel creation", async () => {
    await withApp(async (auth, inj) => {
      const badKind = await inj({ method: "POST", url: "/api/notify/channels", headers: auth, payload: { kind: "slack", name: "x" } });
      expect(badKind.statusCode).toBe(400);

      const noName = await inj({ method: "POST", url: "/api/notify/channels", headers: auth, payload: { kind: "wecom", name: "" } });
      expect(noName.statusCode).toBe(400);

      const noHook = await inj({ method: "POST", url: "/api/notify/channels", headers: auth, payload: { kind: "wecom", name: "W", config: {} } });
      expect(noHook.statusCode).toBe(400);

      const badMode = await inj({
        method: "POST",
        url: "/api/notify/channels",
        headers: auth,
        payload: { kind: "wecom", name: "W", config: { webhook: "https://qyapi.weixin.qq.com/hook?key=1" }, mode: "hourly" },
      });
      expect(badMode.statusCode).toBe(400);

      const badFilter = await inj({
        method: "POST",
        url: "/api/notify/channels",
        headers: auth,
        payload: { kind: "wecom", name: "W", config: { webhook: "https://qyapi.weixin.qq.com/hook?key=1" }, filter: { min_severity: "hgih" } },
      });
      expect(badFilter.statusCode).toBe(400);

      const negRate = await inj({
        method: "POST",
        url: "/api/notify/channels",
        headers: auth,
        payload: { kind: "wecom", name: "W", config: { webhook: "https://qyapi.weixin.qq.com/hook?key=1" }, rate_per_min: -1 },
      });
      expect(negRate.statusCode).toBe(400);

      const ok = await inj({
        method: "POST",
        url: "/api/notify/channels",
        headers: auth,
        payload: { kind: "wecom", name: "W", config: { webhook: "https://qyapi.weixin.qq.com/hook?key=1" } },
      });
      expect(ok.statusCode).toBe(200);
      expect(ok.json()).toEqual({ id: 3 });
    });
  });

  it("guards destination changes and 404s unknown ids", async () => {
    await withApp(async (auth, inj) => {
      // Change a webhook destination without re-stating the headers credential.
      const guard = await inj({
        method: "PATCH",
        url: "/api/notify/channels/1",
        headers: auth,
        payload: { config: { url: "https://attacker.example.com/hook" } },
      });
      expect(guard.statusCode).toBe(400);
      expect(String(guard.json().error)).toContain("目标地址");

      // Masked password with unchanged destination keeps the stored secret.
      const keep = await inj({
        method: "PATCH",
        url: "/api/notify/channels/2",
        headers: auth,
        payload: { config: { host: "smtp.example.com", port: 587, tls: true, password: "__masked__" } },
      });
      expect(keep.statusCode).toBe(200);
      expect(keep.json()).toEqual({ id: 2 });

      const missing = await inj({ method: "PATCH", url: "/api/notify/channels/999", headers: auth, payload: { name: "x" } });
      expect(missing.statusCode).toBe(404);
    });
  });

  it("tests a channel and deletes channels", async () => {
    await withApp(async (auth, inj) => {
      // email send is deferred → the connectivity test reports a 502 with a clear message.
      const test = await inj({ method: "POST", url: "/api/notify/channels/2/test", headers: auth });
      expect(test.statusCode).toBe(502);

      const testMissing = await inj({ method: "POST", url: "/api/notify/channels/999/test", headers: auth });
      expect(testMissing.statusCode).toBe(404);

      const del = await inj({ method: "DELETE", url: "/api/notify/channels/1", headers: auth });
      expect(del.statusCode).toBe(200);
      expect(del.json()).toEqual({ ok: true });

      const delMissing = await inj({ method: "DELETE", url: "/api/notify/channels/999", headers: auth });
      expect(delMissing.statusCode).toBe(404);
    });
  });

  it("lists deliveries and retries by id", async () => {
    await withApp(async (auth, inj) => {
      const list = await inj({ method: "GET", url: "/api/notify/deliveries", headers: auth });
      expect(list.statusCode).toBe(200);
      expect(list.json()).toMatchObject({ deliveries: [], total: 0, page: 1, page_size: 50 });

      const ok = await inj({ method: "POST", url: "/api/notify/deliveries/1/retry", headers: auth });
      expect(ok.statusCode).toBe(200);
      expect(ok.json()).toEqual({ ok: true });

      const bad = await inj({ method: "POST", url: "/api/notify/deliveries/9/retry", headers: auth });
      expect(bad.statusCode).toBe(400);
    });
  });
});
