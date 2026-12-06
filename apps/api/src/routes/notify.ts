import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import {
  deleteNotificationChannel,
  listNotificationChannels,
  listNotificationDeliveries,
  notificationChannelByID,
  notificationStatsSnapshot,
  retryNotificationDelivery,
  saveNotificationChannel,
  setNotificationChannelEnabled,
  type NotificationChannel,
  type NotificationDelivery,
} from "../db/notify.js";
import { getBool, getSetting } from "../db/settings.js";
import { queryInt, queryStr, writeErr, writeJSON } from "../http.js";
import { getChannel, sendTest, validNotifyKind } from "../subsystems/notify/channels.js";
import { maskConfig, prepareConfigUpdate } from "../subsystems/notify/mask.js";
import {
  NOTIFY_KINDS,
  parseFilter,
  testMessage,
  validNotifyMode,
  validateFilter,
} from "../subsystems/notify/types.js";

// Notification management REST (mirrors server/notify_api.go). The actual
// fan-out/digest dispatcher is deferred; this surface covers channel CRUD
// (with credential masking + destination-change guard), the synchronous
// connectivity test, delivery history + manual retry, and page metadata.

export interface NotifyRoutesDeps {
  pool: Db;
}

const SETTING_ENABLED = "notify_enabled";
const SETTING_BASE_URL = "notify_public_base_url";
const SETTING_DIGEST = "notify_digest_interval_min";
const DEFAULT_DIGEST_MIN = 30;

function pathInt(req: FastifyRequest, name: string): number | null {
  const raw = (req.params as Record<string, string | undefined>)[name];
  const n = Number.parseInt(raw ?? "", 10);
  return Number.isFinite(n) && n > 0 ? n : null;
}

function asConfigObj(v: unknown): Record<string, unknown> {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

function channelDTO(ch: NotificationChannel): Record<string, unknown> {
  const meta = getChannel(ch.kind);
  return {
    id: ch.id,
    name: ch.name,
    kind: ch.kind,
    enabled: ch.enabled,
    mode: ch.mode,
    config: maskConfig(ch.kind, ch.config),
    filter: parseFilter(ch.filter),
    rate_per_min: ch.ratePerMin,
    created_at: ch.createdAt.toISOString(),
    updated_at: ch.updatedAt.toISOString(),
    secret_keys: meta ? meta.secretKeys : [],
  };
}

function deliveryDTO(dl: NotificationDelivery): Record<string, unknown> {
  const snap = dl.snapshot ?? {};
  const name = typeof snap.name === "string" ? snap.name : "";
  const vulnclass = typeof snap.vulnclass === "string" ? snap.vulnclass : "";
  const severity = typeof snap.severity === "string" ? snap.severity : "";
  const dto: Record<string, unknown> = {
    id: dl.id,
    finding_id: String(dl.findingId),
    event_kind: dl.eventKind,
    channel_id: dl.channelId,
    channel_name: dl.channelName,
    channel_kind: dl.channelKind,
    state: dl.state,
    attempts: dl.attempts,
    last_error: dl.lastError,
    created_at: dl.createdAt.toISOString(),
    next_attempt_at: dl.nextAttemptAt.toISOString(),
    title: name !== "" ? name : vulnclass,
    severity,
  };
  if (dl.batchId !== null) dto.batch_id = dl.batchId;
  if (dl.sentAt) dto.sent_at = dl.sentAt.toISOString();
  return dto;
}

function trimTrailingSlash(s: string): string {
  return s.replace(/\/+$/, "");
}

export function notifyRoutes(app: FastifyInstance, deps: NotifyRoutesDeps): void {
  const { pool } = deps;

  app.get("/api/notify/meta", async (_req: FastifyRequest, reply: FastifyReply) => {
    const kinds = NOTIFY_KINDS.map((k) => {
      const ch = getChannel(k)!;
      return { kind: k, default_rate_per_min: ch.defaultRatePerMin, secret_keys: ch.secretKeys };
    });
    const baseURL = (await getSetting(pool, SETTING_BASE_URL)) ?? "";
    const digest = (await getSetting(pool, SETTING_DIGEST)) ?? "";
    const stats = await notificationStatsSnapshot(pool);
    writeJSON(reply, 200, {
      kinds,
      enabled: await getBool(pool, SETTING_ENABLED, true),
      public_base_url: baseURL,
      digest_interval_min: digest,
      defaults: { digest_interval_min: DEFAULT_DIGEST_MIN },
      stats,
    });
  });

  app.get("/api/notify/channels", async (_req: FastifyRequest, reply: FastifyReply) => {
    const channels = await listNotificationChannels(pool);
    writeJSON(reply, 200, { channels: channels.map(channelDTO) });
  });

  app.post("/api/notify/channels", async (req: FastifyRequest, reply: FastifyReply) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const kind = String(b.kind ?? "");
    if (!validNotifyKind(kind)) {
      writeErr(reply, 400, `渠道类型无效，可选：${NOTIFY_KINDS.join(" / ")}`);
      return;
    }
    const name = String(b.name ?? "").trim();
    if (name === "") {
      writeErr(reply, 400, "缺少渠道名称");
      return;
    }
    const meta = getChannel(kind)!;
    const config = asConfigObj(b.config);
    const cfgErr = meta.validate(config);
    if (cfgErr) {
      writeErr(reply, 400, cfgErr);
      return;
    }

    let mode = "realtime";
    if (b.mode !== undefined) {
      if (!validNotifyMode(String(b.mode))) {
        writeErr(reply, 400, "推送模式无效，可选：realtime / digest");
        return;
      }
      mode = String(b.mode);
    }
    let ratePerMin = meta.defaultRatePerMin;
    if (b.rate_per_min !== undefined) {
      const r = Number(b.rate_per_min);
      if (!Number.isFinite(r) || r < 0) {
        writeErr(reply, 400, "限流值不能为负");
        return;
      }
      ratePerMin = Math.trunc(r);
    }
    let filterObj: Record<string, unknown> = {};
    if (b.filter !== undefined) {
      const fv = validateFilter(parseFilter(b.filter));
      if (fv) {
        writeErr(reply, 400, fv);
        return;
      }
      filterObj = asConfigObj(b.filter);
    }
    const enabled = typeof b.enabled === "boolean" ? b.enabled : true;

    const id = await saveNotificationChannel(pool, {
      id: 0,
      name,
      kind,
      mode,
      config,
      filter: filterObj,
      enabled,
      ratePerMin,
    });
    writeJSON(reply, 200, { id });
  });

  app.patch("/api/notify/channels/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = pathInt(req, "id");
    if (id === null) {
      writeErr(reply, 400, "渠道 id 无效");
      return;
    }
    const current = await notificationChannelByID(pool, id);
    if (!current) {
      writeErr(reply, 404, "通知渠道不存在");
      return;
    }
    const b = (req.body ?? {}) as Record<string, unknown>;

    let kind = current.kind;
    if (b.kind !== undefined) {
      if (!validNotifyKind(String(b.kind))) {
        writeErr(reply, 400, `渠道类型无效，可选：${NOTIFY_KINDS.join(" / ")}`);
        return;
      }
      kind = String(b.kind);
    }
    const meta = getChannel(kind)!;

    const incoming = asConfigObj(b.config);
    const stored = kind === current.kind ? current.config : {};
    const prep = prepareConfigUpdate(kind, stored, incoming);
    if (prep.error !== undefined) {
      writeErr(reply, 400, prep.error);
      return;
    }
    const merged = prep.config!;
    const cfgErr = meta.validate(merged);
    if (cfgErr) {
      writeErr(reply, 400, cfgErr);
      return;
    }

    let name = current.name;
    if (b.name !== undefined) {
      name = String(b.name).trim();
      if (name === "") {
        writeErr(reply, 400, "渠道名称不能为空");
        return;
      }
    }
    let mode = current.mode;
    if (b.mode !== undefined) {
      if (!validNotifyMode(String(b.mode))) {
        writeErr(reply, 400, "推送模式无效，可选：realtime / digest");
        return;
      }
      mode = String(b.mode);
    }
    let ratePerMin = current.ratePerMin;
    if (b.rate_per_min !== undefined) {
      const r = Number(b.rate_per_min);
      if (!Number.isFinite(r) || r < 0) {
        writeErr(reply, 400, "限流值不能为负");
        return;
      }
      ratePerMin = Math.trunc(r);
    }
    let filterObj = current.filter;
    if (b.filter !== undefined) {
      const fv = validateFilter(parseFilter(b.filter));
      if (fv) {
        writeErr(reply, 400, fv);
        return;
      }
      filterObj = asConfigObj(b.filter);
    }
    let enabled = current.enabled;
    if (typeof b.enabled === "boolean") enabled = b.enabled;

    if (enabled !== current.enabled) {
      // Persist config first with the OLD enabled, then flip the switch so the
      // disable path can mark pending deliveries skipped (avoids two writers).
      await saveNotificationChannel(pool, {
        id,
        name,
        kind,
        mode,
        config: merged,
        filter: filterObj,
        enabled: current.enabled,
        ratePerMin,
      });
      await setNotificationChannelEnabled(pool, id, enabled);
    } else {
      await saveNotificationChannel(pool, {
        id,
        name,
        kind,
        mode,
        config: merged,
        filter: filterObj,
        enabled,
        ratePerMin,
      });
    }
    writeJSON(reply, 200, { id });
  });

  app.delete("/api/notify/channels/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = pathInt(req, "id");
    if (id === null) {
      writeErr(reply, 400, "渠道 id 无效");
      return;
    }
    const ok = await deleteNotificationChannel(pool, id);
    if (!ok) {
      writeErr(reply, 404, "通知渠道不存在");
      return;
    }
    writeJSON(reply, 200, { ok: true });
  });

  app.post("/api/notify/channels/:id/test", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = pathInt(req, "id");
    if (id === null) {
      writeErr(reply, 400, "渠道 id 无效");
      return;
    }
    const ch = await notificationChannelByID(pool, id);
    if (!ch) {
      writeErr(reply, 404, "通知渠道不存在");
      return;
    }
    const meta = getChannel(ch.kind);
    if (!meta) {
      writeErr(reply, 400, `渠道类型 "${ch.kind}" 未注册`);
      return;
    }
    const cfgErr = meta.validate(ch.config);
    if (cfgErr) {
      writeErr(reply, 400, cfgErr);
      return;
    }
    const baseURL = trimTrailingSlash((await getSetting(pool, SETTING_BASE_URL)) ?? "");
    const start = Date.now();
    const err = await sendTest(ch.kind, ch.config, testMessage(baseURL));
    if (err !== null) {
      writeErr(reply, 502, err);
      return;
    }
    writeJSON(reply, 200, { ok: true, latency_ms: Date.now() - start });
  });

  app.get("/api/notify/deliveries", async (req: FastifyRequest, reply: FastifyReply) => {
    const page = queryInt(req, "page", 1);
    const pageSize = queryInt(req, "page_size", 50);
    const channelID = queryInt(req, "channel_id", 0);
    const { deliveries, total } = await listNotificationDeliveries(
      pool,
      { channelId: channelID, state: queryStr(req, "state"), eventKind: queryStr(req, "event_kind") },
      page,
      pageSize,
    );
    writeJSON(reply, 200, {
      deliveries: deliveries.map(deliveryDTO),
      total,
      page: page < 1 ? 1 : page,
      page_size: pageSize <= 0 || pageSize > 200 ? 50 : pageSize,
    });
  });

  app.post("/api/notify/deliveries/:id/retry", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = pathInt(req, "id");
    if (id === null) {
      writeErr(reply, 400, "投递 id 无效");
      return;
    }
    const ok = await retryNotificationDelivery(pool, id);
    if (!ok) {
      writeErr(reply, 400, `投递 ${id} 不存在或当前状态不允许重发`);
      return;
    }
    writeJSON(reply, 200, { ok: true });
  });
}
