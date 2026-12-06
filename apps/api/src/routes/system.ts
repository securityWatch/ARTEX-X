import type { FastifyInstance } from "fastify";
import { writeErr, writeJSON } from "../http.js";
import { systemMetricsSnapshot } from "../subsystems/system/metrics.js";

// System resource metrics (mirrors GET /api/system/metrics). backup/restore and
// self-update endpoints are documented in server.go but land with their own
// subsystems; this route serves the live host snapshot plus backup status stubs
// so the system-settings page loads without 404 noise.

interface SystemDeps {
  dataDir: string;
}

export function systemRoutes(app: FastifyInstance, deps: SystemDeps): void {
  app.get("/api/system/metrics", async (_req, reply) => {
    reply.header("Cache-Control", "no-store");
    writeJSON(reply, 200, await systemMetricsSnapshot(deps.dataDir));
  });

  // GET /api/system/backup/status → { pending, last_restore }. One-click
  // backup/restore is a deferred subsystem; report an idle, no-pending state
  // so the settings card renders (mirrors server/system_backup.go shape).
  app.get("/api/system/backup/status", async (_req, reply) => {
    reply.header("Cache-Control", "no-store");
    writeJSON(reply, 200, { pending: false, last_restore: null });
  });

  // backup export/restore are not wired in this build; return a clear conflict
  // instead of 404 if the user clicks the (disabled) action. GET also answers
  // HEAD (Fastify auto-exposes it).
  app.get("/api/system/backup/export", async (_req, reply) => {
    writeErr(reply, 409, "当前构建未启用一键备份");
  });
  app.post("/api/system/backup/restore", async (_req, reply) => {
    writeErr(reply, 409, "当前构建未启用一键恢复");
  });
}
