import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { BasicAuthGate } from "./basicAuth.js";
import { getCookie } from "./basicAuth.js";
import { TOKEN_COOKIE, verifyJWT } from "./jwt.js";

// Global onRequest hooks mirroring server/auth.go requireAuth and
// server/basic_auth.go requireBasicAuth. The Basic Auth gate runs first (outer),
// then the admin JWT check; /api/auth/*, /api/health and /api/basic-auth/check are
// exempt from the JWT check (the /api/auth/* handlers validate the token themselves
// where required).

/** Reads the JWT from Authorization: Bearer, the artex-x_token cookie, or ?token=. */
export function extractToken(req: FastifyRequest): string {
  const auth = req.headers.authorization;
  if (auth && auth.startsWith("Bearer ")) return auth.slice("Bearer ".length);
  const cookie = getCookie(req, TOKEN_COOKIE);
  if (cookie) return cookie;
  const q = (req.query as Record<string, unknown> | undefined)?.token;
  return typeof q === "string" ? q : "";
}

function pathOf(req: FastifyRequest): string {
  const u = req.url;
  const i = u.indexOf("?");
  return i === -1 ? u : u.slice(0, i);
}

function isJwtExempt(path: string): boolean {
  return path.startsWith("/api/auth/") || path === "/api/health" || path === "/api/basic-auth/check";
}

/** Installs the optional Basic Auth gate as an outer onRequest hook. */
export function registerBasicAuthHook(app: FastifyInstance, gate: BasicAuthGate): void {
  app.addHook("onRequest", async (req: FastifyRequest, reply: FastifyReply) => {
    const cfg = gate.snapshot();
    const path = pathOf(req);
    if (!cfg.enabled || (req.method === "OPTIONS" && path.startsWith("/api/"))) return;
    // /mcp has its own API-token + source-allowlist gate; MCP clients cannot
    // complete an interactive Basic Auth challenge.
    if (path === "/mcp") return;

    reply.header("Cache-Control", "no-store");
    if (await gate.validCookie(req)) return;

    let ok = false;
    const auth = req.headers.authorization;
    if (auth && auth.startsWith("Basic ")) {
      try {
        const decoded = Buffer.from(auth.slice("Basic ".length), "base64").toString("utf8");
        const idx = decoded.indexOf(":");
        if (idx !== -1) ok = await gate.checkCredentials(decoded.slice(0, idx), decoded.slice(idx + 1));
      } catch {
        ok = false;
      }
    }
    if (!ok) {
      reply.header("X-Artex-X-Auth", "basic");
      // Only challenge browser navigations; background API calls use Bearer and a
      // Basic challenge would trap them in repeated native dialogs.
      if (!path.startsWith("/api/") || path === "/api/basic-auth/check" || path === "/api/health") {
        reply.header("WWW-Authenticate", `Basic realm="Restricted", charset="UTF-8"`);
      }
      reply.code(401).send({ error: "请先完成 HTTP Basic Auth 验证", code: "basic_auth_required" });
      return;
    }
    await gate.setCookie(reply, req);
  });
}

/** Installs the admin JWT gate as an onRequest hook (after the Basic Auth hook). */
export function registerJwtHook(app: FastifyInstance, jwtKey: Uint8Array): void {
  app.addHook("onRequest", async (req: FastifyRequest, reply: FastifyReply) => {
    const path = pathOf(req);
    if (!path.startsWith("/api/")) return; // only the API is JWT-protected
    if (req.method === "OPTIONS") return; // CORS preflight carries no credentials
    if (isJwtExempt(path)) return;

    const tok = extractToken(req);
    if (!tok) {
      reply.code(401).send({ error: "未授权", code: "unauthorized" });
      return;
    }
    if (!(await verifyJWT(tok, jwtKey))) {
      reply.code(401).send({ error: "token 无效或已过期", code: "token_expired" });
      return;
    }
  });
}
