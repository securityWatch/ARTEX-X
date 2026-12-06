// Notification vocabulary shared by the DB layer, channel registry and routes.
// Mirrors notify/notify.go + notify/filter.go + notify/event.go (Snapshot).

export type NotifyKind = "dingtalk" | "feishu" | "wecom" | "webhook" | "telegram" | "email";

// Sorted for a stable dropdown order (matches notify.Kinds()).
export const NOTIFY_KINDS: NotifyKind[] = ["dingtalk", "email", "feishu", "telegram", "webhook", "wecom"];

export type NotifyMode = "realtime" | "digest";
export function validNotifyMode(m: string): m is NotifyMode {
  return m === "realtime" || m === "digest";
}

export const EVENT_FINDING_CREATED = "finding_created";
export const EVENT_FINDING_STATUS_CHANGED = "finding_status_changed";

// Delivery states (db/notification.go).
export const STATE_PENDING = "pending";
export const STATE_SENDING = "sending";
export const STATE_SENT = "sent";
export const STATE_FAILED = "failed";
export const STATE_SKIPPED = "skipped";

/** Immutable event fact attached to a delivery (notify.Snapshot). */
export interface Snapshot {
  kind: string;
  finding_id: number;
  task_id: number;
  vulnclass: string;
  name: string;
  severity: string;
  summary: string;
  asset_ids: number[];
  from_status?: string;
  to_status?: string;
}

/** Channel filter contract (notification_channels.filter JSONB). */
export interface NotifyFilter {
  min_severity: string;
  task_ids: number[];
  asset_ids: number[];
  vulnclass_include: string[];
  vulnclass_exclude: string[];
  on_status_change: boolean;
}

const SEVERITY_RANK: Record<string, number> = { low: 1, medium: 2, high: 3, critical: 4 };

export function severityRank(severity: string): number {
  return SEVERITY_RANK[severity] ?? 0;
}

/** Severity ordinal gate; empty min → always pass. Unknown severity ranks 0. */
export function atLeast(severity: string, min: string): boolean {
  if (min === "") return true;
  return severityRank(severity) >= severityRank(min);
}

export function severityLabel(severity: string): string {
  switch (severity) {
    case "critical":
      return "🔴 严重";
    case "high":
      return "🟠 高危";
    case "medium":
      return "🟡 中危";
    case "low":
      return "🔵 低危";
    default:
      return severity;
  }
}

export function statusLabel(status: string): string {
  switch (status) {
    case "pending":
      return "待处理";
    case "in_progress":
      return "处理中";
    case "confirmed":
      return "已确认";
    case "resolved":
      return "已处理";
    case "fixed":
      return "已修复";
    case "false_positive":
      return "误报";
    case "ignored":
      return "忽略";
    case "duplicate":
      return "重复";
    case "risk_accepted":
      return "风险接受";
    default:
      return status;
  }
}

// --- filter parse/validate -------------------------------------------------

function asString(v: unknown): string {
  return typeof v === "string" ? v : "";
}
function asBool(v: unknown): boolean {
  return typeof v === "boolean" ? v : v === "true" || v === 1;
}
function asIntArr(v: unknown): number[] {
  if (!Array.isArray(v)) return [];
  const out: number[] = [];
  for (const x of v) {
    const n = typeof x === "number" ? x : Number.parseInt(String(x), 10);
    if (Number.isFinite(n)) out.push(n);
  }
  return out;
}
function asStrArr(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  return v.map((x) => String(x)).filter((s) => s.trim() !== "");
}

/**
 * Tolerant parse of the filter JSONB. NEVER throws: a malformed filter degrades
 * to the zero value (= no filtering = deliver everything). For a vulnerability
 * notifier, over-delivering beats silently dropping a high-severity finding.
 */
export function parseFilter(raw: unknown): NotifyFilter {
  const o = raw && typeof raw === "object" ? (raw as Record<string, unknown>) : {};
  return {
    min_severity: asString(o.min_severity),
    task_ids: asIntArr(o.task_ids),
    asset_ids: asIntArr(o.asset_ids),
    vulnclass_include: asStrArr(o.vulnclass_include),
    vulnclass_exclude: asStrArr(o.vulnclass_exclude),
    on_status_change: asBool(o.on_status_change),
  };
}

export function validMinSeverity(s: string): boolean {
  return s === "" || s in SEVERITY_RANK;
}

/** Write-path validation; returns an error string or null. Read path stays tolerant. */
export function validateFilter(f: NotifyFilter): string | null {
  if (!validMinSeverity(f.min_severity)) {
    return `最低级别 "${f.min_severity}" 无效，可选：low / medium / high / critical，或留空表示不限`;
  }
  return null;
}

/** Whether an event passes the filter (mirrors notify.Match; never throws). */
export function matchFilter(f: NotifyFilter, s: Snapshot): boolean {
  if (s.kind === EVENT_FINDING_STATUS_CHANGED && !f.on_status_change) return false;
  if (!atLeast(s.severity, f.min_severity)) return false;
  if (f.task_ids.length > 0 && !f.task_ids.includes(s.task_id)) return false;
  if (f.asset_ids.length > 0 && !s.asset_ids.some((id) => f.asset_ids.includes(id))) return false;
  const lower = s.vulnclass.toLowerCase();
  const hit = (kws: string[]): boolean =>
    kws.some((kw) => {
      const k = kw.trim().toLowerCase();
      return k !== "" && lower.includes(k);
    });
  if (f.vulnclass_exclude.length > 0 && hit(f.vulnclass_exclude)) return false;
  if (f.vulnclass_include.length > 0 && !hit(f.vulnclass_include)) return false;
  return true;
}

// --- message shapes (test message) -----------------------------------------

export interface NotifyItem {
  finding_id: number;
  name: string;
  vulnclass: string;
  severity: string;
  summary: string;
  assets: string[];
  detail_url: string;
}

export interface NotifyMessage {
  title: string;
  items: NotifyItem[];
  home_url: string;
}

/** A message that is unmistakably a connectivity test (not a real finding). */
export function testMessage(baseURL: string): NotifyMessage {
  return {
    title: "测试消息 · 渠道配置正常",
    items: [
      {
        finding_id: 0,
        name: "测试消息 · 渠道配置正常",
        vulnclass: "连通性测试",
        severity: "low",
        summary: "这是 artex-x 推送渠道的测试消息，收到即表示该渠道配置可用。",
        assets: ["artex-x.example.com"],
        detail_url: baseURL,
      },
    ],
    home_url: baseURL,
  };
}
