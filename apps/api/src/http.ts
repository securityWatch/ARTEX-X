import type { FastifyReply, FastifyRequest } from "fastify";
import type { ServerResponse } from "node:http";

// Small HTTP helpers shared by the route modules. These keep the JSON/error and
// SSE shapes identical to the reference (server/server.go writeJSON/writeErr and
// product_errors.go writeProductError).

/** Writes a JSON body with the given status. */
export function writeJSON(reply: FastifyReply, code: number, body: unknown): void {
  reply.code(code).type("application/json; charset=utf-8").send(body);
}

/** Writes `{"error": msg}`. */
export function writeErr(reply: FastifyReply, code: number, msg: string): void {
  writeJSON(reply, code, { error: msg });
}

/** Writes `{"error": message, "code": code, "params"?: {...}}`. */
export function writeProductError(
  reply: FastifyReply,
  status: number,
  code: string,
  message: string,
  params?: Record<string, unknown>,
): void {
  const payload: Record<string, unknown> = { error: message, code };
  if (params && Object.keys(params).length > 0) payload.params = params;
  writeJSON(reply, status, payload);
}

/** Reads a query param as an int with a fallback (mirrors atoiDefault). */
export function queryInt(req: FastifyRequest, name: string, def: number): number {
  const raw = (req.query as Record<string, unknown> | undefined)?.[name];
  if (typeof raw !== "string" || raw === "") return def;
  const n = Number.parseInt(raw, 10);
  return Number.isNaN(n) ? def : n;
}

/** Reads a query param string (empty when absent). */
export function queryStr(req: FastifyRequest, name: string): string {
  const raw = (req.query as Record<string, unknown> | undefined)?.[name];
  return typeof raw === "string" ? raw : "";
}

export interface SseConn {
  raw: ServerResponse;
  /** Writes a `data:` frame (optionally with an `id:` line). */
  send(data: string, id?: number | string): void;
  /** Writes a comment heartbeat. */
  ping(): void;
  /** Ends the response. */
  close(): void;
  /** Registers a cleanup callback fired on client disconnect. */
  onClose(cb: () => void): void;
}

/**
 * Hijacks the reply and starts a text/event-stream response (mirrors the Go
 * handlers setting Content-Type/Connection/X-Accel-Buffering and flushing).
 */
export function startSSE(reply: FastifyReply): SseConn {
  reply.hijack();
  const raw = reply.raw;
  raw.statusCode = 200;
  raw.setHeader("Content-Type", "text/event-stream");
  raw.setHeader("Cache-Control", "no-cache");
  raw.setHeader("Connection", "keep-alive");
  raw.setHeader("X-Accel-Buffering", "no");
  raw.flushHeaders?.();

  let closed = false;
  return {
    raw,
    send(data: string, id?: number | string): void {
      if (closed) return;
      if (id !== undefined) raw.write(`id: ${id}\n`);
      raw.write(`data: ${data}\n\n`);
    },
    ping(): void {
      if (closed) return;
      raw.write(": ping\n\n");
    },
    close(): void {
      if (closed) return;
      closed = true;
      try {
        raw.end();
      } catch {
        /* already gone */
      }
    },
    onClose(cb: () => void): void {
      raw.on("close", () => {
        closed = true;
        cb();
      });
    },
  };
}
