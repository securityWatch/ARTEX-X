import { createHmac, randomUUID } from "node:crypto";
import type { FastifyReply, FastifyRequest } from "fastify";
import { jwtVerify, SignJWT } from "jose";
import type { Queryable } from "../db/query.js";
import { getSetting, setSetting } from "../db/settings.js";
import { comparePassword, hashPassword, MAX_PASSWORD_BYTES } from "./password.js";

// Optional HTTP Basic Auth gate in front of the whole app (mirrors
// server/basic_auth.go). One config row (auth.http_basic) is cached in memory and
// published only after a successful save; request checks use the snapshot.

export const BASIC_AUTH_SETTING_KEY = "auth.http_basic";
export const BASIC_AUTH_COOKIE = "artex-x_basic_auth";
const BASIC_AUTH_TTL_SECONDS = 12 * 3600;
const BASIC_AUTH_AUDIENCE = "artex-x-basic-auth";
const BASIC_AUTH_SIGN_LABEL = "artex-x/http-basic-auth/session/v1";

export interface BasicAuthConfig {
  enabled: boolean;
  username: string;
  passwordHash: string;
  revision: string;
}

export interface BasicAuthPublic {
  enabled: boolean;
  username: string;
  password_set: boolean;
}

export function validBasicUsername(username: string): boolean {
  return (
    username.trim() !== "" &&
    username.length <= 128 &&
    !username.includes(":") &&
    // no control characters
    ![...username].some((c) => c.charCodeAt(0) < 0x20 || c.charCodeAt(0) === 0x7f)
  );
}

/** Derives a separate signing key so a gate cookie can't be used as an admin JWT. */
export function basicAuthSigningKey(jwtKey: Uint8Array): Uint8Array {
  return createHmac("sha256", Buffer.from(jwtKey)).update(BASIC_AUTH_SIGN_LABEL).digest();
}

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = decodeURIComponent(v);
  }
  return out;
}

export function getCookie(req: FastifyRequest, name: string): string {
  return parseCookies(req.headers.cookie)[name] ?? "";
}

export class BasicAuthGate {
  private cfg: BasicAuthConfig = { enabled: false, username: "", passwordHash: "", revision: "" };
  private jwtKey: Uint8Array = new Uint8Array();

  /** Loads the config row, validating an enabled config's completeness. */
  async load(pool: Queryable, jwtKey: Uint8Array): Promise<void> {
    this.jwtKey = jwtKey;
    const raw = await getSetting(pool, BASIC_AUTH_SETTING_KEY);
    let cfg: BasicAuthConfig = { enabled: false, username: "", passwordHash: "", revision: "" };
    if (raw) {
      try {
        cfg = { ...cfg, ...(JSON.parse(raw) as Partial<BasicAuthConfig>) };
      } catch {
        throw new Error("invalid HTTP Basic Auth configuration");
      }
    }
    if (cfg.enabled) {
      if (!validBasicUsername(cfg.username) || cfg.revision === "") {
        throw new Error("incomplete HTTP Basic Auth configuration");
      }
      if (!cfg.passwordHash) throw new Error("invalid HTTP Basic Auth password hash");
    }
    this.cfg = cfg;
  }

  snapshot(): BasicAuthConfig {
    return { ...this.cfg };
  }

  publicSettings(): BasicAuthPublic {
    return { enabled: this.cfg.enabled, username: this.cfg.username, password_set: this.cfg.passwordHash !== "" };
  }

  /** Returns true when a valid, unexpired gate cookie is present. */
  async validCookie(req: FastifyRequest): Promise<boolean> {
    const cfg = this.cfg;
    if (cfg.revision === "") return false;
    const token = getCookie(req, BASIC_AUTH_COOKIE);
    if (!token) return false;
    try {
      await jwtVerify(token, basicAuthSigningKey(this.jwtKey), {
        algorithms: ["HS256"],
        audience: BASIC_AUTH_AUDIENCE,
        subject: cfg.revision,
      });
      return true;
    } catch {
      return false;
    }
  }

  /** Issues (or clears, when disabled) the gate cookie. */
  async setCookie(reply: FastifyReply, req: FastifyRequest): Promise<void> {
    const secure = req.protocol === "https";
    let value = "";
    let maxAge = -1;
    if (this.cfg.enabled) {
      const now = Date.now();
      value = await new SignJWT({})
        .setProtectedHeader({ alg: "HS256" })
        .setSubject(this.cfg.revision)
        .setAudience(BASIC_AUTH_AUDIENCE)
        .setIssuedAt()
        .setExpirationTime(Math.floor(now / 1000) + BASIC_AUTH_TTL_SECONDS)
        .sign(basicAuthSigningKey(this.jwtKey));
      maxAge = BASIC_AUTH_TTL_SECONDS;
    }
    const parts = [`${BASIC_AUTH_COOKIE}=${encodeURIComponent(value)}`, "Path=/", "HttpOnly", "SameSite=Strict", `Max-Age=${maxAge}`];
    if (secure) parts.push("Secure");
    reply.header("Set-Cookie", parts.join("; "));
  }

  /** Validates raw Basic credentials against the current snapshot. */
  async checkCredentials(username: string, password: string): Promise<boolean> {
    const cfg = this.cfg;
    if (!cfg.enabled) return true;
    if (Buffer.byteLength(password, "utf8") > MAX_PASSWORD_BYTES) return false;
    if (username !== cfg.username) return false;
    return comparePassword(cfg.passwordHash, password);
  }

  /**
   * Applies a save request and persists a fresh revision. Returns an error code
   * (with an HTTP-friendly message) when the new config is rejected.
   */
  async save(
    pool: Queryable,
    input: { enabled?: boolean; username?: string; password?: string },
  ): Promise<{ ok: true } | { ok: false; status: number; code: string; message: string; params?: Record<string, unknown> }> {
    const cfg = this.snapshot();
    if (input.enabled !== undefined) cfg.enabled = input.enabled;
    if (input.username !== undefined) cfg.username = input.username.trim();
    if ((cfg.enabled || cfg.username !== "") && !validBasicUsername(cfg.username)) {
      return {
        ok: false,
        status: 400,
        code: "basic_auth_username_invalid",
        message: "Basic Auth 用户名不能为空、超过 128 字节或包含冒号及控制字符",
      };
    }
    if (input.password !== undefined && input.password !== "") {
      const msg = validatePasswordForBasic(input.password);
      if (msg) {
        return { ok: false, status: 400, code: "password_invalid", message: msg };
      }
      cfg.passwordHash = await hashPassword(input.password);
    }
    if (cfg.enabled && cfg.passwordHash === "") {
      return { ok: false, status: 400, code: "basic_auth_password_required", message: "请先设置 Basic Auth 密码" };
    }
    cfg.revision = randomUUID();
    await setSetting(pool, BASIC_AUTH_SETTING_KEY, JSON.stringify(cfg));
    this.cfg = cfg;
    return { ok: true };
  }
}

// Local copy to avoid importing the validation-code shape twice.
function validatePasswordForBasic(pw: string): string {
  if ([...pw].length < 8) return "密码长度至少 8 位";
  if (Buffer.byteLength(pw, "utf8") > 72) return "密码长度不能超过 72 字节";
  return "";
}
