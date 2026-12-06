import { describe, expect, it } from "vitest";
import { computeScheduleWindow } from "../src/engine/scheduleWindow.js";
import type { TaskSchedule } from "../src/db/schedules.js";

function sched(over: Partial<TaskSchedule>): TaskSchedule {
  return {
    id: 1,
    name: "s",
    remark: "",
    enabled: true,
    timezoneMode: "beijing",
    scheduleType: "weekly",
    runDate: "",
    endDate: "",
    weekdays: [1],
    startTime: "09:00:00",
    endTime: "18:00:00",
    startImmediately: false,
    status: "waiting",
    lastWindowKey: "",
    lastTransitionAt: null,
    lastError: "",
    createdAt: new Date(0),
    updatedAt: new Date(0),
    taskIds: [],
    ...over,
  };
}

describe("computeScheduleWindow", () => {
  it("is active inside a weekly window (Beijing tz)", () => {
    // 2026-11-30 is a Monday; 02:00Z == 10:00 Beijing, inside 09:00-18:00.
    const w = computeScheduleWindow(sched({ weekdays: [1] }), new Date("2026-11-30T02:00:00Z"));
    expect(w.active).toBe(true);
    expect(w.windowKey).toBe("W:2026-11-30T09:00:00");
    expect(w.windowStart?.toISOString()).toBe("2026-11-30T01:00:00.000Z");
    expect(w.windowEnd?.toISOString()).toBe("2026-11-30T10:00:00.000Z");
  });

  it("reports the next window before it opens", () => {
    // 00:30Z == 08:30 Beijing, before 09:00.
    const w = computeScheduleWindow(sched({ weekdays: [1] }), new Date("2026-11-30T00:30:00Z"));
    expect(w.active).toBe(false);
    expect(w.nextStart?.toISOString()).toBe("2026-11-30T01:00:00.000Z");
    expect(w.nextEnd?.toISOString()).toBe("2026-11-30T10:00:00.000Z");
  });

  it("handles a window that crosses midnight", () => {
    // Monday 22:00 -> Tuesday 02:00 Beijing. now = Tue 01:00 Beijing = Mon 17:00Z.
    const w = computeScheduleWindow(
      sched({ weekdays: [1], startTime: "22:00:00", endTime: "02:00:00" }),
      new Date("2026-11-30T17:00:00Z"),
    );
    expect(w.active).toBe(true);
    expect(w.windowKey).toBe("W:2026-11-30T22:00:00");
    expect(w.windowEnd?.toISOString()).toBe("2026-11-30T18:00:00.000Z"); // Tue 02:00 Beijing
  });

  it("treats an empty end_time as end-of-day", () => {
    const w = computeScheduleWindow(
      sched({ weekdays: [1], startTime: "09:00:00", endTime: "" }),
      new Date("2026-11-30T15:00:00Z"), // 23:00 Beijing
    );
    expect(w.active).toBe(true);
    expect(w.windowEnd?.toISOString()).toBe("2026-11-30T15:59:59.000Z");
  });

  it("marks a once plan inactive after its date and exposes the last window", () => {
    const w = computeScheduleWindow(
      sched({ scheduleType: "once", runDate: "2026-11-29", weekdays: [], startTime: "10:00:00", endTime: "12:00:00" }),
      new Date("2026-11-30T02:00:00Z"),
    );
    expect(w.active).toBe(false);
    expect(w.windowStart?.toISOString()).toBe("2026-11-29T02:00:00.000Z");
    expect(w.windowEnd?.toISOString()).toBe("2026-11-29T04:00:00.000Z");
    expect(w.nextStart).toBeNull();
  });

  it("returns an empty result for a weekly plan with no weekdays", () => {
    const w = computeScheduleWindow(sched({ weekdays: [] }), new Date("2026-11-30T02:00:00Z"));
    expect(w.active).toBe(false);
    expect(w.nextStart).toBeNull();
  });
});
