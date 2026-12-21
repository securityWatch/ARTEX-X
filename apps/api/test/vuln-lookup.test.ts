import { describe, expect, it } from "vitest";
import { searchVulnIntel, VULN_CATALOG_VERSION } from "../src/agent/vuln-lookup.js";

describe("bundled KEV vulnerability lookup", () => {
  it("finds a CVE by exact identifier", () => {
    expect(VULN_CATALOG_VERSION).toMatch(/^\d{4}\.\d{2}\.\d{2}$/);
    const hits = searchVulnIntel("CVE-2021-44228", 3);
    expect(hits[0]?.cve_id).toBe("CVE-2021-44228");
  });

  it("matches vendor/product text and respects the limit", () => {
    const hits = searchVulnIntel("Log4j", 5);
    expect(hits.length).toBeGreaterThan(0);
    expect(hits.length).toBeLessThanOrEqual(5);
    expect(hits.some((v) => v.cve_id === "CVE-2021-44228")).toBe(true);
    expect(searchVulnIntel("this-product-does-not-exist-xyz", 5)).toEqual([]);
  });
});
