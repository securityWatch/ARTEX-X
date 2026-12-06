import type { Db } from "./pool.js";
import { cleanJson, exec, query, queryOne, toNum, withTx, type Queryable } from "./query.js";
import { STATE_FAILED, STATE_PENDING, STATE_SENDING, STATE_SENT, STATE_SKIPPED } from "../subsystems/notify/types.js";

// Notification channels + delivery history (mirrors db/notification.go and
// db/notification_delivery.go). The dispatcher (fan-out / claim / send) is a
// runtime concern deferred to a later sub-phase; this layer covers the
// management surface: channel CRUD, enable/disable, delivery listing + manual
// retry, and the health snapshot for the notify page header.

export interface NotificationChannel {
  id: number;
  name: string;
  kind: string;
  mode: string;
  config: Record<string, unknown>;
  filter: Record<string, unknown>;
  enabled: boolean;
  ratePerMin: number;
  createdAt: Date;
  updatedAt: Date;
}

export interface NotificationDelivery {
  id: number;
  eventId: number;
  channelId: number;
  state: string;
  attempts: number;
  nextAttemptAt: Date;
  lastError: string;
  batchId: number | null;
  createdAt: Date;
  sentAt: Date | null;
  snapshot: Record<string, unknown> | null;
  findingId: number;
  eventKind: string;
  channelName: string;
  channelKind: string;
}

export interface NotificationDeliveryFilter {
  channelId: number;
  state: string;
  eventKind: string;
}

export interface NotificationStats {
  channels: number;
  channels_on: number;
  pending: number;
  failed: number;
  sent_today: number;
  backlog_age_ms: number;
}

export interface SaveChannelInput {
  id: number; // 0 = insert
  name: string;
  kind: string;
  mode: string;
  config: Record<string, unknown>;
  filter: Record<string, unknown>;
  enabled: boolean;
  ratePerMin: number;
}

const CHANNEL_COLS = `id, name, kind, enabled, config, mode, filter, rate_per_min, created_at, updated_at`;

function asObj(v: unknown): Record<string, unknown> {
  if (v && typeof v === "object" && !Array.isArray(v)) return v as Record<string, unknown>;
  if (typeof v === "string") {
    try {
      const parsed = JSON.parse(v);
      return parsed && typeof parsed === "object" ? (parsed as Record<string, unknown>) : {};
    } catch {
      return {};
    }
  }
  return {};
}

function mapChannel(r: Record<string, unknown>): NotificationChannel {
  return {
    id: toNum(r.id),
    name: String(r.name ?? ""),
    kind: String(r.kind ?? ""),
    mode: String(r.mode ?? "realtime"),
    config: asObj(r.config),
    filter: asObj(r.filter),
    enabled: r.enabled !== false,
    ratePerMin: toNum(r.rate_per_min),
    createdAt: r.created_at as Date,
    updatedAt: r.updated_at as Date,
  };
}

/** Lists all channels: enabled first, then by id (stable order for UI + dispatcher). */
export async function listNotificationChannels(pool: Queryable): Promise<NotificationChannel[]> {
  const rows = await query(pool, `SELECT ${CHANNEL_COLS} FROM notification_channels ORDER BY enabled DESC, id`);
  return rows.map(mapChannel);
}

export async function notificationChannelByID(pool: Queryable, id: number): Promise<NotificationChannel | null> {
  const row = await queryOne(pool, `SELECT ${CHANNEL_COLS} FROM notification_channels WHERE id=$1`, [id]);
  return row ? mapChannel(row) : null;
}

/** Inserts (id=0) or updates a channel; returns its id. Throws on negative rate. */
export async function saveNotificationChannel(pool: Queryable, c: SaveChannelInput): Promise<number> {
  if (c.ratePerMin < 0) throw new Error("限流值不能为负");
  const cfg = JSON.stringify(cleanJson(c.config ?? {}));
  const filter = JSON.stringify(cleanJson(c.filter ?? {}));
  const mode = c.mode === "" ? "realtime" : c.mode;
  if (c.id === 0) {
    const row = await queryOne<{ id: string }>(
      pool,
      `INSERT INTO notification_channels(name, kind, enabled, config, mode, filter, rate_per_min)
       VALUES ($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
      [c.name, c.kind, c.enabled, cfg, mode, filter, c.ratePerMin],
    );
    return toNum(row?.id);
  }
  const n = await exec(
    pool,
    `UPDATE notification_channels
       SET name=$2, kind=$3, enabled=$4, config=$5, mode=$6, filter=$7, rate_per_min=$8
     WHERE id=$1`,
    [c.id, c.name, c.kind, c.enabled, cfg, mode, filter, c.ratePerMin],
  );
  if (n === 0) throw new Error("通知渠道不存在");
  return c.id;
}

/**
 * Toggles a channel. Disabling also marks its still-pending/sending deliveries
 * as skipped so re-enabling does not flood the operator with stale backlog.
 * Returns false when the channel does not exist.
 */
export async function setNotificationChannelEnabled(pool: Db, id: number, enabled: boolean): Promise<boolean> {
  return withTx(pool, async (tx) => {
    const n = await exec(tx, `UPDATE notification_channels SET enabled=$2 WHERE id=$1`, [id, enabled]);
    if (n === 0) return false;
    if (!enabled) {
      await exec(
        tx,
        `UPDATE notification_deliveries SET state=$2, last_error=$3
         WHERE channel_id=$1 AND state IN ($4,$5)`,
        [id, STATE_SKIPPED, "渠道已停用", STATE_PENDING, STATE_SENDING],
      );
    }
    return true;
  });
}

/** Deletes a channel (its delivery history cascades). Returns false if absent. */
export async function deleteNotificationChannel(pool: Queryable, id: number): Promise<boolean> {
  const n = await exec(pool, `DELETE FROM notification_channels WHERE id=$1`, [id]);
  return n > 0;
}

function deliveryWhere(f: NotificationDeliveryFilter): { where: string; args: unknown[] } {
  const conds: string[] = [];
  const args: unknown[] = [];
  if (f.channelId > 0) {
    args.push(f.channelId);
    conds.push(`d.channel_id=$${args.length}`);
  }
  if (f.state !== "") {
    args.push(f.state);
    conds.push(`d.state=$${args.length}`);
  }
  if (f.eventKind !== "") {
    args.push(f.eventKind);
    conds.push(`e.kind=$${args.length}`);
  }
  return { where: conds.length === 0 ? "" : " WHERE " + conds.join(" AND "), args };
}

function mapDelivery(r: Record<string, unknown>): NotificationDelivery {
  return {
    id: toNum(r.id),
    eventId: toNum(r.event_id),
    channelId: toNum(r.channel_id),
    state: String(r.state ?? ""),
    attempts: toNum(r.attempts),
    nextAttemptAt: r.next_attempt_at as Date,
    lastError: String(r.last_error ?? ""),
    batchId: r.batch_id === null || r.batch_id === undefined ? null : toNum(r.batch_id),
    createdAt: r.created_at as Date,
    sentAt: r.sent_at ? (r.sent_at as Date) : null,
    snapshot: r.snapshot === null || r.snapshot === undefined ? null : asObj(r.snapshot),
    findingId: toNum(r.finding_id),
    eventKind: String(r.event_kind ?? ""),
    channelName: String(r.channel_name ?? ""),
    channelKind: String(r.channel_kind ?? ""),
  };
}

/** Paginated delivery history, newest first, with event snapshot + channel name. */
export async function listNotificationDeliveries(
  pool: Queryable,
  f: NotificationDeliveryFilter,
  page: number,
  pageSize: number,
): Promise<{ deliveries: NotificationDelivery[]; total: number }> {
  if (page < 1) page = 1;
  if (pageSize <= 0 || pageSize > 200) pageSize = 50;
  const { where, args } = deliveryWhere(f);

  const totalRow = await queryOne<{ c: string }>(
    pool,
    `SELECT count(*) AS c FROM notification_deliveries d JOIN notification_events e ON e.id = d.event_id${where}`,
    args,
  );
  const total = toNum(totalRow?.c);

  const rows = await query(
    pool,
    `SELECT d.id, d.event_id, d.channel_id, d.state, d.attempts, d.next_attempt_at,
            d.last_error, d.batch_id, d.created_at, d.sent_at,
            e.snapshot, e.kind AS event_kind, e.finding_id,
            c.name AS channel_name, c.kind AS channel_kind
     FROM notification_deliveries d
     JOIN notification_events e ON e.id = d.event_id
     JOIN notification_channels c ON c.id = d.channel_id${where}
     ORDER BY d.id DESC LIMIT $${args.length + 1} OFFSET $${args.length + 2}`,
    [...args, pageSize, (page - 1) * pageSize],
  );
  return { deliveries: rows.map(mapDelivery), total };
}

/**
 * Manual retry: reset to pending, zero the attempt counter, due immediately.
 * Only allowed from failed/skipped. Returns false if absent or wrong state.
 */
export async function retryNotificationDelivery(pool: Queryable, id: number): Promise<boolean> {
  const n = await exec(
    pool,
    `UPDATE notification_deliveries
       SET state=$2, attempts=0, next_attempt_at=now(), last_error=''
     WHERE id=$1 AND state IN ($3,$4)`,
    [id, STATE_PENDING, STATE_FAILED, STATE_SKIPPED],
  );
  return n > 0;
}

/** Health snapshot for the notify page header. */
export async function notificationStatsSnapshot(pool: Queryable): Promise<NotificationStats> {
  const row = await queryOne<Record<string, unknown>>(
    pool,
    `SELECT
       (SELECT count(*) FROM notification_channels) AS channels,
       (SELECT count(*) FROM notification_channels WHERE enabled) AS channels_on,
       (SELECT count(*) FROM notification_deliveries WHERE state IN ($1,$2)) AS pending,
       (SELECT count(*) FROM notification_deliveries WHERE state=$3) AS failed,
       (SELECT count(*) FROM notification_deliveries WHERE state=$4 AND sent_at >= date_trunc('day', now())) AS sent_today,
       COALESCE((SELECT EXTRACT(EPOCH FROM (now() - min(created_at))) * 1000 FROM notification_deliveries WHERE state=$1), 0)::bigint AS backlog_age_ms`,
    [STATE_PENDING, STATE_SENDING, STATE_FAILED, STATE_SENT],
  );
  return {
    channels: toNum(row?.channels),
    channels_on: toNum(row?.channels_on),
    pending: toNum(row?.pending),
    failed: toNum(row?.failed),
    sent_today: toNum(row?.sent_today),
    backlog_age_ms: toNum(row?.backlog_age_ms),
  };
}
