import type { TaskSchedule } from "../db/schedules.js";

// Pure window computation for task schedules (mirrors the reference's
// time.NewTicker-driven runner semantics). A schedule describes a time window:
//   - once:   a single `run_date` with [start_time, end_time]
//   - weekly: recurring on `weekdays` (ISO 1=Mon..7=Sun) with [start_time, end_time]
// An end_time that is empty means "until end of day"; an end_time <= start_time
// means the window crosses midnight (ends on the next calendar day).
//
// All comparisons are done in the schedule's own timezone:
//   - beijing → fixed UTC+8 (Asia/Shanghai, no DST)
//   - system  → the server's local offset

export interface WindowInfo {
  /** True when `now` falls inside an active window. */
  active: boolean;
  /** Stable identifier of the currently-active (or most-recent) window. */
  windowKey: string;
  /** UTC instants of the active/most-recent window (null when no window exists). */
  windowStart: Date | null;
  windowEnd: Date | null;
  /** UTC instants of the next upcoming window (null when none). */
  nextStart: Date | null;
  nextEnd: Date | null;
}

function offsetMinutes(mode: "beijing" | "system"): number {
  if (mode === "beijing") return 480;
  // getTimezoneOffset() is minutes behind UTC (UTC+8 → -480); negate for +east.
  return -new Date().getTimezoneOffset();
}

interface TzParts {
  y: number;
  mo: number; // 1-12
  d: number;
  h: number;
  mi: number;
  s: number;
  isoDow: number; // 1=Mon..7=Sun
}

function partsAt(instant: Date, off: number): TzParts {
  const shifted = new Date(instant.getTime() + off * 60000);
  const utcDow = shifted.getUTCDay(); // 0=Sun..6=Sat
  return {
    y: shifted.getUTCFullYear(),
    mo: shifted.getUTCMonth() + 1,
    d: shifted.getUTCDate(),
    h: shifted.getUTCHours(),
    mi: shifted.getUTCMinutes(),
    s: shifted.getUTCSeconds(),
    isoDow: utcDow === 0 ? 7 : utcDow,
  };
}

/** Converts a wall-clock time in the target zone to the equivalent UTC instant. */
function instantOf(
  y: number,
  mo: number,
  d: number,
  h: number,
  mi: number,
  s: number,
  off: number,
): Date {
  return new Date(Date.UTC(y, mo - 1, d, h, mi, s) - off * 60000);
}

function parseTime(raw: string): { h: number; mi: number; s: number } | null {
  const m = /^(\d{1,2}):(\d{2})(?::(\d{2}))?$/.exec((raw ?? "").trim());
  if (!m) return null;
  const h = Number(m[1]);
  const mi = Number(m[2]);
  const s = m[3] ? Number(m[3]) : 0;
  if (h > 23 || mi > 59 || s > 59) return null;
  return { h, mi, s };
}

function parseDate(raw: string): { y: number; mo: number; d: number } | null {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec((raw ?? "").trim());
  if (!m) return null;
  return { y: Number(m[1]), mo: Number(m[2]), d: Number(m[3]) };
}

interface WindowSpan {
  start: Date;
  end: Date;
  key: string;
}

/** Computes the window rooted at a given local start-date (advanced by `dayAdd`). */
function spanFor(
  startDate: { y: number; mo: number; d: number },
  dayAdd: number,
  start: { h: number; mi: number; s: number },
  end: { h: number; mi: number; s: number } | null,
  off: number,
  prefix: string,
): WindowSpan {
  // Normalize the start day by constructing a UTC date at noon first, then add days.
  const base = new Date(Date.UTC(startDate.y, startDate.mo - 1, startDate.d + dayAdd, 12, 0, 0));
  const sy = base.getUTCFullYear();
  const smo = base.getUTCMonth() + 1;
  const sd = base.getUTCDate();
  const startInstant = instantOf(sy, smo, sd, start.h, start.mi, start.s, off);
  let endInstant: Date;
  if (!end) {
    endInstant = instantOf(sy, smo, sd, 23, 59, 59, off);
  } else {
    endInstant = instantOf(sy, smo, sd, end.h, end.mi, end.s, off);
    if (endInstant.getTime() <= startInstant.getTime()) {
      // Crosses midnight: end on the following calendar day.
      const next = new Date(Date.UTC(sy, smo - 1, sd + 1, 12, 0, 0));
      endInstant = instantOf(next.getUTCFullYear(), next.getUTCMonth() + 1, next.getUTCDate(), end.h, end.mi, end.s, off);
    }
  }
  const key = `${prefix}:${sy}-${String(smo).padStart(2, "0")}-${String(sd).padStart(2, "0")}T${String(
    start.h,
  ).padStart(2, "0")}:${String(start.mi).padStart(2, "0")}:${String(start.s).padStart(2, "0")}`;
  return { start: startInstant, end: endInstant, key };
}

/**
 * Computes the window state for a schedule at `now` (UTC). Returns the active
 * window if any, plus the next upcoming window; `windowKey` always identifies the
 * active (or most-recent expired) window so the runner can dedupe per window.
 */
export function computeScheduleWindow(s: TaskSchedule, now: Date): WindowInfo {
  const off = offsetMinutes(s.timezoneMode);
  const start = parseTime(s.startTime);
  const empty: WindowInfo = {
    active: false,
    windowKey: "",
    windowStart: null,
    windowEnd: null,
    nextStart: null,
    nextEnd: null,
  };
  if (!start) return empty;
  const end = s.endTime && s.endTime.trim() !== "" ? parseTime(s.endTime) : null;

  const spans: WindowSpan[] = [];

  if (s.scheduleType === "once") {
    const rd = parseDate(s.runDate);
    if (!rd) return empty;
    spans.push(spanFor(rd, 0, start, end, off, "O"));
  } else {
    // Weekly: enumerate candidate start-days from -1 (cross-midnight carryover)
    // through +8 days, keeping only days whose ISO weekday is selected.
    if (!Array.isArray(s.weekdays) || s.weekdays.length === 0) return empty;
    const today = partsAt(now, off);
    const endDate = parseDate(s.endDate);
    for (let delta = -1; delta <= 8; delta++) {
      const probe = new Date(Date.UTC(today.y, today.mo - 1, today.d + delta, 12, 0, 0));
      const probeDow = probe.getUTCDay() === 0 ? 7 : probe.getUTCDay();
      if (!s.weekdays.includes(probeDow)) continue;
      if (endDate) {
        const candidate = { y: probe.getUTCFullYear(), mo: probe.getUTCMonth() + 1, d: probe.getUTCDate() };
        const candKey = candidate.y * 10000 + candidate.mo * 100 + candidate.d;
        const endKey = endDate.y * 10000 + endDate.mo * 100 + endDate.d;
        if (candKey > endKey) continue;
      }
      spans.push(
        spanFor({ y: probe.getUTCFullYear(), mo: probe.getUTCMonth() + 1, d: probe.getUTCDate() }, 0, start, end, off, "W"),
      );
    }
  }

  if (spans.length === 0) return empty;
  spans.sort((a, b) => a.start.getTime() - b.start.getTime());

  const nowMs = now.getTime();
  let active: WindowSpan | null = null;
  let lastExpired: WindowSpan | null = null;
  let next: WindowSpan | null = null;
  for (const sp of spans) {
    if (sp.start.getTime() <= nowMs && nowMs <= sp.end.getTime()) {
      active = sp;
    } else if (sp.end.getTime() < nowMs) {
      if (!lastExpired || sp.end.getTime() > lastExpired.end.getTime()) lastExpired = sp;
    } else if (sp.start.getTime() > nowMs) {
      if (!next || sp.start.getTime() < next.start.getTime()) next = sp;
    }
  }

  const ref = active ?? lastExpired;
  return {
    active: active !== null,
    windowKey: ref ? ref.key : next ? next.key : "",
    windowStart: ref ? ref.start : next ? next.start : null,
    windowEnd: ref ? ref.end : next ? next.end : null,
    nextStart: next ? next.start : null,
    nextEnd: next ? next.end : null,
  };
}
