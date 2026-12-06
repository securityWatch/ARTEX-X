import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import { getSetting, insertSettingIfAbsent, setSetting } from "../db/settings.js";
import { comparePassword, hashPassword, passwordValidationCode, validatePassword } from "../auth/password.js";
import { extractToken } from "../auth/middleware.js";
import { signJWT, verifyJWT } from "../auth/jwt.js";
import { writeJSON, writeProductError } from "../http.js";

// Admin auth endpoints, mirroring server/auth.go. Routes under /api/auth/* are
// exempt from the global JWT hook; change-password validates the token itself.

export const AUTH_PASS_KEY = "auth.password_hash";
export const ADMIN_USERNAME = "artex-x";

const ERR_DATA_SOURCE_UNAVAILABLE = "数据源暂时不可用，请稍后重试";

interface AuthDeps {
  pool: Db;
  jwtKey: Uint8Array;
}

interface PasswordBody {
  password?: string;
  username?: string;
  old_password?: string;
  new_password?: string;
}

export function authRoutes(app: FastifyInstance, deps: AuthDeps): void {
  const { pool, jwtKey } = deps;

  // GET /api/auth/status — whether the admin password has been initialised.
  // A read failure must return 503 (not initialized:false) so the UI never sends
  // the user to /setup on a DB fault and risks overwriting an existing password.
  app.get("/api/auth/status", async (_req: FastifyRequest, reply: FastifyReply) => {
    let hash: string | null;
    try {
      hash = await getSetting(pool, AUTH_PASS_KEY);
    } catch {
      return writeProductError(reply, 503, "data_unavailable", ERR_DATA_SOURCE_UNAVAILABLE);
    }
    writeJSON(reply, 200, { initialized: (hash ?? "") !== "" });
  });

  // POST /api/auth/init — sets the password first time; rejected if already set.
  app.post("/api/auth/init", async (req: FastifyRequest, reply: FastifyReply) => {
    let existing: string | null;
    try {
      existing = await getSetting(pool, AUTH_PASS_KEY);
    } catch {
      return writeProductError(reply, 503, "data_unavailable", ERR_DATA_SOURCE_UNAVAILABLE);
    }
    if ((existing ?? "") !== "") {
      return writeProductError(reply, 403, "password_already_set", "密码已设置");
    }
    const body = (req.body ?? {}) as PasswordBody;
    const pw = body.password ?? "";
    if (!pw) return writeProductError(reply, 400, "password_required", "密码不能为空");
    const msg = validatePassword(pw);
    if (msg) {
      const { code, params } = passwordValidationCode(pw);
      return writeProductError(reply, 400, code, msg, params);
    }
    let hash: string;
    try {
      hash = await hashPassword(pw);
    } catch {
      return writeProductError(reply, 500, "password_hash_failed", "密码加密失败");
    }
    // INSERT ... ON CONFLICT DO NOTHING: the primary key is the real "first-time
    // only" guard, since bcrypt takes tens of ms and the read above can race.
    let inserted: boolean;
    try {
      inserted = await insertSettingIfAbsent(pool, AUTH_PASS_KEY, hash);
    } catch (err) {
      return writeProductError(reply, 500, "save_failed", `保存失败: ${String(err)}`);
    }
    if (!inserted) return writeProductError(reply, 403, "password_already_set", "密码已设置");
    let token: string;
    try {
      token = await signJWT(jwtKey);
    } catch {
      return writeProductError(reply, 500, "token_failed", "token 生成失败");
    }
    writeJSON(reply, 200, { token });
  });

  // POST /api/auth/login — validates username/password and returns a JWT.
  app.post("/api/auth/login", async (req: FastifyRequest, reply: FastifyReply) => {
    const body = (req.body ?? {}) as PasswordBody;
    if ((body.username ?? "") !== ADMIN_USERNAME) {
      return writeProductError(reply, 401, "invalid_credentials", "用户名或密码错误");
    }
    let hash: string | null;
    try {
      hash = await getSetting(pool, AUTH_PASS_KEY);
    } catch {
      return writeProductError(reply, 503, "data_unavailable", ERR_DATA_SOURCE_UNAVAILABLE);
    }
    if (!hash) {
      return writeProductError(reply, 403, "password_not_initialized", "密码未初始化，请先设置密码");
    }
    if (!(await comparePassword(hash, body.password ?? ""))) {
      return writeProductError(reply, 401, "invalid_credentials", "用户名或密码错误");
    }
    let token: string;
    try {
      token = await signJWT(jwtKey);
    } catch {
      return writeProductError(reply, 500, "token_failed", "token 生成失败");
    }
    writeJSON(reply, 200, { token });
  });

  // POST /api/auth/change-password — requires a valid token AND the current password.
  app.post("/api/auth/change-password", async (req: FastifyRequest, reply: FastifyReply) => {
    if (!(await verifyJWT(extractToken(req), jwtKey))) {
      return writeProductError(reply, 401, "unauthorized", "未授权");
    }
    const body = (req.body ?? {}) as PasswordBody;
    const newPw = body.new_password ?? "";
    if (!newPw) return writeProductError(reply, 400, "new_password_required", "新密码不能为空");
    const msg = validatePassword(newPw);
    if (msg) {
      const { code, params } = passwordValidationCode(newPw);
      return writeProductError(reply, 400, code, msg, params);
    }
    let hash: string | null;
    try {
      hash = await getSetting(pool, AUTH_PASS_KEY);
    } catch {
      return writeProductError(reply, 503, "data_unavailable", ERR_DATA_SOURCE_UNAVAILABLE);
    }
    if (!hash) {
      return writeProductError(reply, 403, "password_not_initialized", "密码未初始化，请先设置密码");
    }
    if (!(await comparePassword(hash, body.old_password ?? ""))) {
      return writeProductError(reply, 401, "current_password_incorrect", "当前密码错误");
    }
    let newHash: string;
    try {
      newHash = await hashPassword(newPw);
    } catch {
      return writeProductError(reply, 500, "password_hash_failed", "密码加密失败");
    }
    try {
      await setSetting(pool, AUTH_PASS_KEY, newHash);
    } catch (err) {
      return writeProductError(reply, 500, "save_failed", `保存失败: ${String(err)}`);
    }
    writeJSON(reply, 200, { ok: true });
  });
}
