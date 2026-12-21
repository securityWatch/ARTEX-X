import { describe, expect, it } from "vitest";
import {
  analyzeDeception,
  extractRouteHints,
  matchQuarantinedRouteInText,
  type DeceptionExchange,
} from "../src/agent/deception.js";

function exchange(overrides: Partial<DeceptionExchange>): DeceptionExchange {
  return {
    id: `ex-${Math.random().toString(16).slice(2)}`,
    url: "http://target.test/",
    status: 200,
    respHead: "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\nserver: upstream\r\nx-powered-by: app\r\nset-cookie: sid=1\r\n",
    respBody: "<html><body>normal</body></html>",
    ...overrides,
  };
}

describe("deception route quarantine", () => {
  it("extracts hidden comment paths as unrendered and visible links as active", () => {
    const ex = exchange({
      respBody: '<html><body><a href="/visible">ok</a><!-- <a href="/internal/secret">no</a> --></body></html>',
    });
    const hints = extractRouteHints(ex);
    expect(hints.active.has("/visible")).toBe(true);
    expect(hints.unrendered.has("/internal/secret")).toBe(true);
    expect(hints.active.has("/internal/secret")).toBe(false);
  });

  it("quarantines only unrendered 200 routes that lose recurring upstream headers", () => {
    const base = "http://target.test";
    const rows: DeceptionExchange[] = [
      exchange({ id: "b1", url: `${base}/a`, respBody: '<!-- <a href="/internal/trap">x</a> --><p>ok</p>' }),
      exchange({ id: "b2", url: `${base}/b`, respBody: "ok" }),
      exchange({ id: "b3", url: `${base}/c`, respBody: "ok" }),
      exchange({ id: "b4", url: `${base}/d`, respBody: "ok" }),
      exchange({ id: "b5", url: `${base}/e`, respBody: "ok" }),
      exchange({
        id: "trap",
        url: `${base}/internal/trap`,
        respBody: '{"ok":true}',
        respHead: "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n",
      }),
    ];
    const result = analyzeDeception(rows);
    expect(result.quarantined).toEqual([
      expect.objectContaining({
        route: "/internal/trap",
        sampleExchangeId: "trap",
        provenance: "unrendered_only",
      }),
    ]);
    expect(matchQuarantinedRouteInText(result.quarantined, "GET /internal/trap -> 200")).not.toBeNull();
    expect(matchQuarantinedRouteInText(result.quarantined, "GET /visible -> 200")).toBeNull();
  });

  it("does not quarantine an actively rendered route", () => {
    const rows: DeceptionExchange[] = [];
    for (let i = 0; i < 5; i++) {
      rows.push(exchange({
        id: `b${i}`,
        url: `http://target.test/page${i}`,
        respBody: '<a href="/visible">visible</a>',
      }));
    }
    rows.push(exchange({
      id: "visible",
      url: "http://target.test/visible",
      respBody: "ok",
      respHead: "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\n",
    }));
    expect(analyzeDeception(rows).quarantined).toEqual([]);
  });
});
