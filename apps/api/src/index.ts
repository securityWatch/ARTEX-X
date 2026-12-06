import { loadConfig } from "./config.js";
import { logger } from "./logger.js";
import { VERSION } from "./version.js";
import { createPool, ensureDatabase } from "./db/pool.js";
import { applySchema } from "./db/schema.js";
import { logSink } from "./logsink.js";
import { loadOrCreateJWTKey } from "./auth/jwt.js";
import { buildApp } from "./app.js";

function splitAddr(addr: string): { host: string; port: number } {
  const idx = addr.lastIndexOf(":");
  if (idx === -1) return { host: "0.0.0.0", port: Number(addr) || 8787 };
  return {
    host: addr.slice(0, idx) || "0.0.0.0",
    port: Number(addr.slice(idx + 1)) || 8787,
  };
}

async function main(): Promise<void> {
  const config = loadConfig();
  logger.info({ version: VERSION, addr: config.httpAddr, runtime: process.version }, "artex-x starting");

  await ensureDatabase(config.pgDsn);
  const pool = await createPool(config.pgDsn);
  await applySchema(pool);
  logger.info("database ready (schema applied)");

  // Restore recent log history into the sink and enable async persistence.
  await logSink.attachDb(pool);

  // Load/create the JWT signing key (persisted next to the app, not the workspace).
  const jwtKey = await loadOrCreateJWTKey(config.baseDir, config.dataDir);

  const app = await buildApp(config, { pool, jwtKey });

  const shutdown = async (signal: string): Promise<void> => {
    logger.info({ signal }, "shutting down");
    try {
      await app.close();
      await pool.end();
    } finally {
      process.exit(0);
    }
  };
  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));

  const { host, port } = splitAddr(config.httpAddr);
  await app.listen({ host, port });
  logger.info({ host, port }, "artex-x listening");
}

main().catch((err) => {
  logger.error({ err }, "fatal startup error");
  process.exit(1);
});
