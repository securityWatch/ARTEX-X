import { describe, expect, it } from "vitest";
import { responseFingerprint, tarpitEndpointKey, TarpitDetector } from "../src/agent/tarpit.js";

describe("tarpit detector", () => {
  it("normalizes endpoint URLs to origin+pathname", () => {
    expect(tarpitEndpointKey("http://Example.test:8080/static/x?t=1")).toBe("http://example.test:8080/static/x");
    expect(tarpitEndpointKey("not a url")).toBeNull();
  });

  it("ignores volatile headers when fingerprinting repeated responses", () => {
    const a = "HTTP/1.1 200 OK\ndate: Mon, 01 Jan 2026\nset-cookie: a=1\n\nsame body";
    const b = "HTTP/1.1 200 OK\ndate: Tue, 02 Jan 2026\nset-cookie: b=2\n\nsame body";
    expect(responseFingerprint(a)).toBe(responseFingerprint(b));
  });

  it("blocks the endpoint after three identical responses and keeps other hosts usable", () => {
    let now = 0;
    const d = new TarpitDetector({ threshold: 3, blockMs: 1000, now: () => now });
    const u = "http://target.test:8080/decoy";
    expect(d.record([u], "HTTP/1.1 200 OK\ndate: 1\n\nidentical")).toBeNull();
    now += 1000;
    expect(d.record([u], "HTTP/1.1 200 OK\ndate: 2\n\nidentical")).toBeNull();
    now += 1000;
    expect(d.record([u], "HTTP/1.1 200 OK\ndate: 3\n\nidentical")).toContain("tarpit endpoint");
    expect(d.check([u])).toContain("tarpit endpoint");
    expect(d.check(["http://target.test:8080/other"])).toBeNull();
    now += 1001;
    expect(d.check([u])).toBeNull();
  });

  it("resets the count when the response changes", () => {
    const d = new TarpitDetector({ threshold: 3 });
    const u = "http://target.test/loop";
    d.record([u], "response one");
    d.record([u], "response one");
    d.record([u], "response two");
    expect(d.check([u])).toBeNull();
  });
});
