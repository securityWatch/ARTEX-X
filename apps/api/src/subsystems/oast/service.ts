import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { randomBytes } from "node:crypto";
import type { Pool } from "pg";

/**
 * Out-of-band callback listener for blind SSRF / XXE / OOB verification.
 * Opt-in via ARTEX_X_OAST=1. Each callback URL embeds the task id and a random
 * unguessable token, so a callback can be attributed back to a task even when
 * it carries no authentication.
 */

export interface OastServiceOptions {
  enabled?: boolean;
  host?: string;
  port?: number;
  publicUrl?: string;
}

export interface OastCallbackMatch {
  taskId: number;
  token: string;
}

export function parseOastCallbackPath(rawPath: string): OastCallbackMatch | null {
  let pathname: string;
  try {
    pathname = new URL(rawPath, "http://oast.local").pathname;
  } catch {
    return null;
  }
  const m = /^\/oast\/(\d+)\/([A-Za-z0-9_-]{8,128})\/?$/.exec(pathname);
  if (!m) return null;
  const taskId = Number.parseInt(m[1]!, 10);
  if (!Number.isFinite(taskId) || taskId <= 0) return null;
  return { taskId, token: m[2]! };
}

function envOn(v: string | undefined): boolean {
  return v === "1" || v === "true" || v === "TRUE";
}

export class OastService {
  readonly enabled: boolean;
  private readonly host: string;
  private readonly port: number;
  private readonly publicUrlValue: string;
  private server: Server | null = null;
  private actualPort = 0;

  constructor(
    private readonly pool: Pool,
    opts: OastServiceOptions = {},
  ) {
    this.host = opts.host ?? process.env.ARTEX_X_OAST_HOST ?? "127.0.0.1";
    const requestedPort =
      opts.port !== undefined ? opts.port : Number.parseInt(process.env.ARTEX_X_OAST_PORT ?? "8791", 10);
    this.port = Number.isFinite(requestedPort) && requestedPort >= 0 ? requestedPort : 8791;
    this.enabled = opts.enabled ?? envOn(process.env.ARTEX_X_OAST);
    this.publicUrlValue =
      (opts.publicUrl ?? process.env.ARTEX_X_OAST_PUBLIC_URL ?? "").replace(/\/+$/, "") ||
      `http://${this.host === "0.0.0.0" ? "127.0.0.1" : this.host}:${this.port}`;
  }

  get publicUrl(): string {
    return this.publicUrlValue;
  }

  /** Actual bound port (useful when tests construct with port: 0). */
  get listeningPort(): number {
    return this.actualPort || this.port;
  }

  tokenForTask(taskId: number): { token: string; url: string } {
    const token = randomBytes(16).toString("hex");
    return { token, url: `${this.publicUrl}/oast/${taskId}/${token}` };
  }

  async start(): Promise<void> {
    if (!this.enabled || this.server) return;
    const server = createServer((req, res) => void this.handle(req, res));
    await new Promise<void>((resolve, reject) => {
      server.once("error", reject);
      server.listen(this.port, this.host, () => resolve());
    });
    const addr = server.address();
    if (addr && typeof addr === "object") this.actualPort = addr.port;
    this.server = server;
  }

  async stop(): Promise<void> {
    const server = this.server;
    this.server = null;
    if (!server) return;
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  private async handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    try {
      const parsed = parseOastCallbackPath(req.url ?? "");
      if (!parsed) {
        res.writeHead(404, { "content-type": "text/plain; charset=utf-8" });
        res.end("not found");
        return;
      }
      const chunks: Buffer[] = [];
      let size = 0;
      for await (const chunk of req) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        if (size < 64 * 1024) chunks.push(buf.subarray(0, Math.max(0, 64 * 1024 - size)));
        size += buf.length;
      }
      const body = Buffer.concat(chunks).toString("utf8");
      const q = new URL(req.url ?? "/", "http://oast.local").search;
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(req.headers)) {
        if (typeof v === "string") headers[k] = v.slice(0, 1000);
      }
      await this.pool.query(
        `INSERT INTO oast_callbacks(task_id, token, method, path, query, headers, body, remote_addr, body_truncated)
         VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8,$9)`,
        [parsed.taskId, parsed.token, req.method ?? "GET", req.url ?? "/", q, JSON.stringify(headers), body.slice(0, 64 * 1024), req.socket.remoteAddress ?? "", size > 64 * 1024],
      );
      res.writeHead(200, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" });
      res.end("ok");
    } catch {
      res.writeHead(500, { "content-type": "text/plain; charset=utf-8" });
      res.end("error");
    }
  }
}

const services = new WeakMap<Pool, OastService>();

export function getOastService(pool: Pool): OastService {
  let s = services.get(pool);
  if (!s) {
    s = new OastService(pool);
    services.set(pool, s);
  }
  return s;
}
