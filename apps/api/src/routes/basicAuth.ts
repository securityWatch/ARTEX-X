import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import type { BasicAuthGate } from "../auth/basicAuth.js";
import { writeJSON, writeProductError } from "../http.js";

// HTTP Basic Auth gate settings + the preflight check, mirroring
// server/basic_auth.go handlers.

interface BasicAuthDeps {
  pool: Db;
  gate: BasicAuthGate;
}

interface SaveBody {
  enabled?: boolean;
  username?: string;
  password?: string;
}

export function basicAuthRoutes(app: FastifyInstance, deps: BasicAuthDeps): void {
  const { pool, gate } = deps;

  // GET /api/basic-auth/check — 204 once the gate is satisfied (exempt from JWT).
  app.get("/api/basic-auth/check", async (_req: FastifyRequest, reply: FastifyReply) => {
    reply.header("Cache-Control", "no-store");
    reply.code(204).send();
  });

  app.get("/api/settings/basic-auth", async (_req: FastifyRequest, reply: FastifyReply) => {
    reply.header("Cache-Control", "no-store");
    writeJSON(reply, 200, gate.publicSettings());
  });

  app.put("/api/settings/basic-auth", async (req: FastifyRequest, reply: FastifyReply) => {
    const body = (req.body ?? {}) as SaveBody;
    const result = await gate.save(pool, {
      enabled: body.enabled,
      username: body.username,
      password: body.password,
    });
    if (!result.ok) {
      return writeProductError(reply, result.status, result.code, result.message, result.params);
    }
    await gate.setCookie(reply, req);
    reply.header("Cache-Control", "no-store");
    writeJSON(reply, 200, gate.publicSettings());
  });
}
