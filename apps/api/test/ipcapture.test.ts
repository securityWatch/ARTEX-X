import { describe, expect, it } from "vitest";
import { extractIpv4, isPlausibleAssetIp } from "../src/agent/toolset.js";

// Deterministic IPv4 asset capture: worker tool outputs are scanned for IPv4 literals
// so discovered IPs are recorded as `ip` assets regardless of model behaviour. These
// unit tests lock the extraction + plausibility filters (loopback/link-local/reserved
// must never become assets).

describe("IPv4 asset capture", () => {
  it("extracts distinct, plausible IPv4 literals from arbitrary tool output", () => {
    const out = [
      "connected to 203.0.113.83:8080 (target)",
      "SSRF echo: 127.0.0.1 169.254.1.1 0.0.0.0",
      "Location: http://192.168.1.5/admin",
      "resolver A: 8.8.8.8; again 203.0.113.83",
    ].join("\n");
    const ips = extractIpv4(out).sort();
    expect(ips).toEqual(["203.0.113.83", "192.168.1.5", "8.8.8.8"].sort());
  });

  it("rejects loopback / link-local / this-network / reserved ranges", () => {
    expect(isPlausibleAssetIp("127.0.0.1")).toBe(false);
    expect(isPlausibleAssetIp("0.0.0.0")).toBe(false);
    expect(isPlausibleAssetIp("169.254.169.254")).toBe(false);
    expect(isPlausibleAssetIp("224.0.0.1")).toBe(false);
    expect(isPlausibleAssetIp("255.255.255.255")).toBe(false);
    expect(isPlausibleAssetIp("203.0.113.83")).toBe(true);
    expect(isPlausibleAssetIp("172.17.0.2")).toBe(true);
  });

  it("ignores octet-overflow and non-IPv4 strings", () => {
    expect(extractIpv4("version 1.2.3.400 and 999.1.1.1")).toEqual([]);
    expect(extractIpv4("no addresses here")).toEqual([]);
  });
});
