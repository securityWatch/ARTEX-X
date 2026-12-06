import { describe, expect, it } from "vitest";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";

// In-memory stub of the pg Pool covering only the settings SQL used by the auth
// + basic-auth paths, so the full auth lifecycle can run without a real database.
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
  return { pool: pool as unknown as Db, settings };
}

function makeConfig(): AppConfig {
  return {
    httpAddr: ":0",
    httpPort: 0,
    dataDir: "/tmp/artex-x-test-data",
    skillDir: "/tmp/artex-x-test-skills",
    baseDir: "/tmp/artex-x-test-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

describe("auth + core REST", () => {
  it("boots, gates JWT, and runs the full password lifecycle", async () => {
    const { pool } = makeStubPool();
    const app = await buildApp(makeConfig(), { pool, jwtKey });
    await app.ready();
    const inj = (opts: Parameters<typeof app.inject>[0]) => app.inject(opts);

    // Health is open; version requires a token.
    expect((await inj({ method: "GET", url: "/api/health" })).json()).toEqual({ ok: true });
    const noAuth = await inj({ method: "GET", url: "/api/version" });
    expect(noAuth.statusCode).toBe(401);
    expect(noAuth.json().code).toBe("unauthorized");

    // Not yet initialized.
    expect((await inj({ method: "GET", url: "/api/auth/status" })).json()).toEqual({ initialized: false });

    // Initialize sets the password and returns a token.
    const init = await inj({ method: "POST", url: "/api/auth/init", payload: { password: "password123" } });
    expect(init.statusCode).toBe(200);
    const token = init.json().token as string;
    expect(typeof token).toBe("string");

    // A second init is rejected.
    const init2 = await inj({ method: "POST", url: "/api/auth/init", payload: { password: "password123" } });
    expect(init2.statusCode).toBe(403);
    expect(init2.json().code).toBe("password_already_set");

    // Status flips; version now works with the Bearer token.
    expect((await inj({ method: "GET", url: "/api/auth/status" })).json()).toEqual({ initialized: true });
    const ver = await inj({ method: "GET", url: "/api/version", headers: { authorization: `Bearer ${token}` } });
    expect(ver.statusCode).toBe(200);

    // Login rejects wrong credentials and accepts the right ones.
    const bad = await inj({ method: "POST", url: "/api/auth/login", payload: { username: "artex-x", password: "nope" } });
    expect(bad.statusCode).toBe(401);
    const good = await inj({ method: "POST", url: "/api/auth/login", payload: { username: "artex-x", password: "password123" } });
    expect(good.statusCode).toBe(200);
    expect(typeof good.json().token).toBe("string");

    // Short new password is rejected by validation.
    const weak = await inj({
      method: "POST",
      url: "/api/auth/change-password",
      headers: { authorization: `Bearer ${token}` },
      payload: { old_password: "password123", new_password: "short" },
    });
    expect(weak.statusCode).toBe(400);
    expect(weak.json().code).toBe("password_too_short");

    // Valid change succeeds; the old password then fails to log in.
    const changed = await inj({
      method: "POST",
      url: "/api/auth/change-password",
      headers: { authorization: `Bearer ${token}` },
      payload: { old_password: "password123", new_password: "newpassword123" },
    });
    expect(changed.statusCode).toBe(200);
    const oldLogin = await inj({ method: "POST", url: "/api/auth/login", payload: { username: "artex-x", password: "password123" } });
    expect(oldLogin.statusCode).toBe(401);

    // Basic auth settings are readable and default to disabled.
    const ba = await inj({ method: "GET", url: "/api/settings/basic-auth", headers: { authorization: `Bearer ${token}` } });
    expect(ba.statusCode).toBe(200);
    expect(ba.json()).toMatchObject({ enabled: false });

    await app.close();
  });
});
