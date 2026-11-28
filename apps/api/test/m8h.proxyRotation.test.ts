import { describe, expect, it } from "vitest";
import { applyProbeResult, eligibleForProbe, isCoolingExpired, nextRotation } from "../src/subsystems/proxy/rotation.js";
import type { ProxyPoolStoredEntry } from "../src/subsystems/proxy/pool.js";

function entry(over: Partial<ProxyPoolStoredEntry> & { id: string }): ProxyPoolStoredEntry {
  return {
    id: over.id,
    url: "http://***:***@h:1",
    raw_url: "http://u:p@h:1",
    enabled: true,
    consecutive_failures: 0,
    health: "healthy",
    ...over,
  };
}

describe("applyProbeResult", () => {
  it("resets the failure streak and marks healthy on success", () => {
    const e = entry({ id: "a", consecutive_failures: 4, health: "unhealthy-cooling", last_error: "x" });
    applyProbeResult(e, { ok: true, latency_ms: 12, exit_ip: "1.2.3.4" }, 3);
    expect(e.health).toBe("healthy");
    expect(e.consecutive_failures).toBe(0);
    expect(e.last_error).toBe("");
    expect(e.egress_ip).toBe("1.2.3.4");
    expect(e.latency_ms).toBe(12);
    expect(typeof e.last_checked_at).toBe("string");
  });

  it("increments failures and cools once the threshold is reached", () => {
    const e = entry({ id: "b", consecutive_failures: 2 });
    applyProbeResult(e, { ok: false, latency_ms: 5, error: "boom" }, 3);
    expect(e.consecutive_failures).toBe(3);
    expect(e.health).toBe("unhealthy-cooling");
    expect(e.last_error).toBe("boom");
  });

  it("keeps health unchanged below the threshold", () => {
    const e = entry({ id: "c", consecutive_failures: 0, health: "healthy" });
    applyProbeResult(e, { ok: false, latency_ms: 5, error: "x" }, 3);
    expect(e.consecutive_failures).toBe(1);
    expect(e.health).toBe("healthy");
  });
});

describe("isCoolingExpired / eligibleForProbe", () => {
  const now = Date.parse("2026-11-28T12:00:00Z");

  it("returns false before cooldown and true after", () => {
    const e = entry({ id: "a", health: "unhealthy-cooling", last_checked_at: new Date(now - 10_000).toISOString() });
    expect(isCoolingExpired(e, now, 60)).toBe(false);
    const e2 = entry({ id: "b", health: "unhealthy-cooling", last_checked_at: new Date(now - 61_000).toISOString() });
    expect(isCoolingExpired(e2, now, 60)).toBe(true);
  });

  it("excludes disabled, empty-url, and still-cooling entries", () => {
    expect(eligibleForProbe(entry({ id: "a", enabled: false }), now, 60)).toBe(false);
    expect(eligibleForProbe(entry({ id: "b", raw_url: "" }), now, 60)).toBe(false);
    const cooling = entry({ id: "c", health: "unhealthy-cooling", last_checked_at: new Date(now - 1000).toISOString() });
    expect(eligibleForProbe(cooling, now, 60)).toBe(false);
    const warmed = entry({ id: "d", health: "unhealthy-cooling", last_checked_at: new Date(now - 90_000).toISOString() });
    expect(eligibleForProbe(warmed, now, 60)).toBe(true);
  });
});

describe("nextRotation", () => {
  it("advances sequentially and wraps", () => {
    const es = [entry({ id: "a" }), entry({ id: "b" }), entry({ id: "c" })];
    expect(nextRotation(es, "a", "sequential")).toBe("b");
    expect(nextRotation(es, "c", "sequential")).toBe("a");
  });

  it("starts at the first usable entry when the active id is unknown", () => {
    const es = [entry({ id: "a" }), entry({ id: "b" })];
    expect(nextRotation(es, "zzz", "sequential")).toBe("a");
  });

  it("skips disabled and cooling entries", () => {
    const es = [
      entry({ id: "a" }),
      entry({ id: "b", enabled: false }),
      entry({ id: "c", health: "unhealthy-cooling" }),
      entry({ id: "d" }),
    ];
    expect(nextRotation(es, "a", "sequential")).toBe("d");
  });

  it("random never returns the active id when alternatives exist", () => {
    const es = [entry({ id: "a" }), entry({ id: "b" }), entry({ id: "c" })];
    for (let i = 0; i < 30; i++) expect(nextRotation(es, "a", "random")).not.toBe("a");
  });

  it("returns the active id when there is no alternative", () => {
    expect(nextRotation([entry({ id: "a" })], "a", "sequential")).toBe("a");
    expect(nextRotation([entry({ id: "a" }), entry({ id: "b", enabled: false })], "a", "random")).toBe("a");
  });
});
