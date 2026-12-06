import type { FastifyInstance } from "fastify";
import { writeErr, writeJSON } from "../http.js";
import {
  parseRepeaterURL,
  repeaterCheckURL,
  sendRepeater,
  REPEATER_DEFAULT_TIMEOUT,
  REPEATER_MAX_BODY,
  REPEATER_MAX_TIMEOUT,
  REPEATER_MIN_TIMEOUT,
} from "../subsystems/repeater/repeater.js";

// Request repeater endpoint (mirrors POST /api/repeater/send). Recording-proxy
// capture is deferred to the traffic subsystem; sends go direct here.

const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);

export function repeaterRoutes(app: FastifyInstance): void {
  app.post("/api/repeater/send", { bodyLimit: REPEATER_MAX_BODY }, async (req, reply) => {
    const body = req.body;
    if (body === null || body === undefined || typeof body !== "object" || Array.isArray(body)) {
      writeErr(reply, 400, "请求体无效");
      return;
    }
    const in_ = body as Record<string, unknown>;

    let method = "GET";
    if (in_.method !== null && in_.method !== undefined) {
      if (typeof in_.method !== "string") {
        writeErr(reply, 400, "HTTP 方法不能为空");
        return;
      }
      method = in_.method.trim().toUpperCase();
    }
    if (method === "") {
      writeErr(reply, 400, "HTTP 方法不能为空");
      return;
    }
    if (!ALLOWED_METHODS.has(method)) {
      writeErr(reply, 400, "不支持的 HTTP 方法");
      return;
    }

    const version = typeof in_.http_version === "string" ? in_.http_version : "";
    if (version !== "" && version !== "HTTP/1.1" && version !== "HTTP/2.0") {
      writeErr(reply, 400, "当前支持 HTTP/1.1 和 HTTP/2.0");
      return;
    }

    const rawURL = typeof in_.url === "string" ? in_.url.trim() : "";
    if (rawURL === "") {
      writeErr(reply, 400, "url 必填");
      return;
    }
    const target = parseRepeaterURL(rawURL);
    if (!target) {
      writeErr(reply, 400, "仅支持绝对 http/https URL");
      return;
    }
    const blocked = repeaterCheckURL(target);
    if (blocked) {
      writeErr(reply, 400, blocked);
      return;
    }

    let timeoutMs = typeof in_.timeout_ms === "number" ? in_.timeout_ms : 0;
    if (timeoutMs <= 0) timeoutMs = REPEATER_DEFAULT_TIMEOUT;
    timeoutMs = Math.max(REPEATER_MIN_TIMEOUT, Math.min(REPEATER_MAX_TIMEOUT, timeoutMs));

    const insecure = in_.insecure_skip_verify === true;
    const headers =
      in_.headers && typeof in_.headers === "object" && !Array.isArray(in_.headers)
        ? (in_.headers as Record<string, string>)
        : {};
    const outBody = typeof in_.body === "string" ? in_.body : "";

    writeJSON(reply, 200, await sendRepeater(target, method, headers, outBody, timeoutMs, insecure));
  });
}
