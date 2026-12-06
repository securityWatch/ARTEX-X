import pino from "pino";
import { sinkStream } from "./logsink.js";

// Shared application logger. Every structured line is teed into the in-memory
// log sink (logsink.ts) so /api/logs and /api/logs/stream can surface it, while
// the normal stream keeps writing to stdout for terminal/container logs.
const level = process.env.ARTEX_X_LOG_LEVEL?.trim() || "info";

export const logger = pino(
  { level, base: { app: "artex-x" }, timestamp: pino.stdTimeFunctions.isoTime },
  pino.multistream([
    { level, stream: process.stdout },
    { level, stream: sinkStream },
  ]),
);

export type Logger = typeof logger;
