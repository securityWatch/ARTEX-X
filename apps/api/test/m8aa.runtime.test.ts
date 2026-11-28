import { describe, expect, it } from "vitest";
import type { Db } from "../src/db/pool.js";
import { setStatus, setPaused } from "../src/db/tasks.js";

// Run-time accounting parity: the reference persists `active_run_seconds` on
// completion/pause (verified live: reference done task had active_run_seconds =
// wall clock). Our previous setStatus cleared the run segment WITHOUT adding the
// elapsed time, leaving every finished task at run_seconds = 0. These tests pin
// the accumulate-on-terminal / settle-on-pause behavior via a recording pool.

function recordingPool() {
  const calls: { text: string; params: unknown[] }[] = [];
  const pool = {
    async query(text: string, params: unknown[] = []) {
      calls.push({ text: text.replace(/\s+/g, " ").trim(), params });
      return { rows: [], rowCount: 0 };
    },
  };
  return { pool: pool as unknown as Db, calls };
}

const ACCUM = "active_run_seconds = active_run_seconds +";

describe("run-time accounting", () => {
  it("setStatus(done) settles the run segment into active_run_seconds", async () => {
    const { pool, calls } = recordingPool();
    await setStatus(pool, 1, "done", "goal met");
    expect(calls).toHaveLength(1);
    expect(calls[0].text).toContain(ACCUM);
    expect(calls[0].text).toContain("run_segment_started_at = NULL");
    expect(calls[0].text).toContain("completed_at = now()");
  });

  it("setStatus(failed/timeout) also settles the segment", async () => {
    for (const status of ["failed", "timeout"] as const) {
      const { pool, calls } = recordingPool();
      await setStatus(pool, 1, status, "x");
      expect(calls[0].text).toContain(ACCUM);
    }
  });

  it("setStatus(running) leaves the run segment untouched", async () => {
    const { pool, calls } = recordingPool();
    await setStatus(pool, 1, "running");
    expect(calls[0].text).not.toContain(ACCUM);
  });

  it("setPaused(true) settles the segment (paused time excluded)", async () => {
    const { pool, calls } = recordingPool();
    await setPaused(pool, 1, true, "user");
    expect(calls[0].text).toContain(ACCUM);
    expect(calls[0].text).toContain("run_segment_started_at = NULL");
  });

  it("setPaused(false) does not settle the segment", async () => {
    const { pool, calls } = recordingPool();
    await setPaused(pool, 1, false, "");
    expect(calls[0].text).not.toContain(ACCUM);
  });
});
