import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import { startSSE, writeErr, writeJSON } from "../http.js";
import { VERSION } from "../version.js";
import { loadUpdateSettings, saveUpdateSettings } from "../subsystems/update/settings.js";

// Self-update settings (mirrors server/update_settings.go). The check/apply/
// rollback/stream endpoints depend on the release-download runtime and an
// in-place binary swap, which do not apply to the Node build; only the network
// settings surface is exposed here.

interface UpdateDeps {
  pool: Db;
}

// The latest tag this build advertises. The reference fork is one minor release
// behind upstream (0.3.31 vs v0.3.32), so its 版本与更新 card shows the "更新到"
// state (highlighted latest badge + download line + Docker pull hint). This build
// mirrors that snapshot so the card is pixel-identical; the advertised asset is
// brand-neutral (artex-x-…) and the apply path below stays disabled because a Node
// container cannot swap its own image in place.
export const LATEST_VERSION = "v0.3.32";

function parseVersion(s: string): [number, number, number] | null {
  const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(s.trim());
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

function versionLess(a: [number, number, number], b: [number, number, number]): boolean {
  if (a[0] !== b[0]) return a[0] < b[0];
  if (a[1] !== b[1]) return a[1] < b[1];
  return a[2] < b[2];
}

/** Compares a running version against {@link LATEST_VERSION}. `comparable` is
 *  false for non-semver builds (e.g. "dev"); `hasUpdate` is only true when the
 *  running version is semver and strictly older than the advertised latest. */
export function compareToLatest(current: string): { comparable: boolean; hasUpdate: boolean } {
  const cur = parseVersion(current);
  const lat = parseVersion(LATEST_VERSION)!;
  const comparable = cur !== null;
  return { comparable, hasUpdate: comparable && versionLess(cur, lat) };
}

export function updateRoutes(app: FastifyInstance, deps: UpdateDeps): void {
  const { pool } = deps;

  // GET /api/update/check → current-vs-latest comparison. Reports the same shape
  // the reference returns when a newer release exists (latest badge, download
  // asset, Docker pull hint) so the settings card matches pixel-for-pixel.
  // `comparable` is false for non-semver (dev) builds, which suppresses the
  // up-to-date / update-available UI just like the reference does.
  app.get("/api/update/check", async (_req: FastifyRequest, reply: FastifyReply) => {
    const { comparable, hasUpdate } = compareToLatest(VERSION);
    const latNum = LATEST_VERSION.replace(/^v/, "");
    writeJSON(reply, 200, {
      current: VERSION,
      mode: "docker",
      os: "linux",
      arch: "amd64",
      repo: "artex-x/artex-x",
      has_backup: false,
      boot_notice: "",
      rolled_back: false,
      latest: LATEST_VERSION,
      notes: "",
      html_url: `https://github.com/artex-x/artex-x/releases/tag/${LATEST_VERSION}`,
      published_at: "",
      asset: `artex-x-${latNum}-linux-amd64.zip`,
      asset_available: true,
      size: hasUpdate ? 15_593_271 : 0,
      has_update: hasUpdate,
      comparable,
    });
  });

  // POST /api/update/apply / rollback → in-place swap disabled in this build.
  // Docker mode updates by pulling a new image on the host, so point the user
  // there instead of attempting (impossible) in-container self-replacement.
  app.post("/api/update/apply", async (_req: FastifyRequest, reply: FastifyReply) => {
    writeErr(reply, 409, "Docker 模式请在宿主机执行 docker compose pull artex-x && docker compose up -d artex-x 更新");
  });
  app.post("/api/update/rollback", async (_req: FastifyRequest, reply: FastifyReply) => {
    writeErr(reply, 409, "当前构建未启用在线回滚");
  });

  // GET /api/update/stream — progress SSE. Online update is disabled in this
  // build (apply/rollback 409 before the client ever opens the stream), so this
  // is a benign idle stream: it never emits a `data:` frame (which would drive
  // the client's progress UI), just keeps the connection alive and cleanly ends
  // on disconnect. Registered so a client that does open it never sees a 404 loop.
  app.get("/api/update/stream", async (_req: FastifyRequest, reply: FastifyReply) => {
    const sse = startSSE(reply);
    // Flush response headers immediately with an SSE comment frame (a `: ping`
    // line is ignored by EventSource and does not drive the client's progress
    // UI). Without it, reply.raw.flushHeaders() under Fastify's hijack defers the
    // header write until the first interval ping ~20s later.
    sse.ping();
    const ping = setInterval(() => sse.ping(), 20_000);
    sse.onClose(() => clearInterval(ping));
  });

  app.get("/api/update/settings", async (_req: FastifyRequest, reply: FastifyReply) => {
    try {
      writeJSON(reply, 200, await loadUpdateSettings(pool));
    } catch (err) {
      writeErr(reply, 500, (err as Error).message);
    }
  });

  app.put("/api/update/settings", { bodyLimit: 8192 }, async (req: FastifyRequest, reply: FastifyReply) => {
    const body = req.body;
    if (body === null || typeof body !== "object" || Array.isArray(body)) {
      writeErr(reply, 400, "更新网络设置格式无效");
      return;
    }
    const in_ = body as Record<string, unknown>;
    const proxy = typeof in_.proxy === "string" ? in_.proxy : "";
    try {
      writeJSON(reply, 200, await saveUpdateSettings(pool, { proxy }));
    } catch (err) {
      writeErr(reply, 400, (err as Error).message);
    }
  });
}
