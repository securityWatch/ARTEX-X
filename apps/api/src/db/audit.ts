import { createHash } from "node:crypto";
import type { FastifyRequest } from "fastify";
import type { Pool } from "pg";
import { exec } from "./query.js";

// Durable request audit for the two security-sensitive entry points: admin
// login and task creation. Passwords are never stored; bearer/cookie tokens are
// reduced to a short SHA-256 fingerprint so the same session can be correlated.

export type AuditKind = "auth_login" | "auth_change_password" | "task_create";

export interface AuditInput {
  kind: AuditKind;
  method: string;
  path: string;
  statusCode: number;
  remoteAddr: string;
  forwardedFor: string;
  userAgent: string;
  tokenFingerprint: string;
  username: string;
  taskId: number | null;
  requestId: string;
  detail: Record<string, unknown>;
}

export function tokenFingerprint(token: string): string {
  if (!token) return "";
  return createHash("sha256").update(token).digest("hex").slice(0, 16);
}

export function headerText(value: string | string[] | undefined): string {
  if (Array.isArray(value)) return value.join(", ");
  return value ?? "";
}

/** Best-effort audit write; a failed audit must never break the API request. */
export async function recordAudit(pool: Pool, input: AuditInput): Promise<void> {
  try {
    await exec(
      pool,
      `INSERT INTO request_audit
         (kind, method, path, status_code, remote_addr, forwarded_for, user_agent,
          token_fingerprint, username, task_id, request_id, detail)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb)`,
      [
        input.kind,
        input.method,
        input.path,
        input.statusCode,
        input.remoteAddr,
        input.forwardedFor,
        input.userAgent,
        input.tokenFingerprint,
        input.username,
        input.taskId,
        input.requestId,
        JSON.stringify(input.detail ?? {}),
      ],
    );
  } catch {
    /* audit must be best-effort */
  }
}

export function usernameFromBody(req: FastifyRequest): string {
  const body = req.body as Record<string, unknown> | undefined;
  const username = body?.username;
  return typeof username === "string" ? username.slice(0, 200) : "";
}
