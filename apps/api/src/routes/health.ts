import type { FastifyInstance } from "fastify";
import { VERSION } from "../version.js";

export async function healthRoutes(app: FastifyInstance): Promise<void> {
  // GET /api/health — liveness probe (matches reference {"ok":true}).
  app.get("/api/health", async () => ({ ok: true }));

  // GET /api/version — reported in the frontend top bar.
  app.get("/api/version", async () => ({ version: VERSION }));
}
