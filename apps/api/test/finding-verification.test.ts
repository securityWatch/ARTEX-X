import { describe, expect, it } from "vitest";
import { verifyFindingEvidence } from "../src/agent/finding-verification.js";

describe("finding evidence verification", () => {
  it("marks evidence-only quote match as quote_matched, not verified", () => {
    expect(
      verifyFindingEvidence(
        'HTTP/1.1 200 OK\n{"user":"alice","role":"admin"}',
        '{"user":"alice","role":"admin"}',
      ),
    ).toMatchObject({ status: "quote_matched", poeLevel: 2 });
  });

  it("allows whitespace-only differences but not invented quotes", () => {
    expect(verifyFindingEvidence("HTTP/1.1 200 OK\r\n\r\nhello   world", "hello world")).toMatchObject({
      status: "quote_matched",
    });
    expect(verifyFindingEvidence("HTTP/1.1 200 OK\nhello world", "admin: true")).toMatchObject({
      status: "failed",
      poeLevel: 1,
    });
  });

  it("stays unverified when no proof quote is supplied", () => {
    expect(verifyFindingEvidence("HTTP 200 response", "")).toMatchObject({
      status: "unverified",
      poeLevel: 1,
    });
  });

  it("marks verified only when the quote exists in a recorded traffic response", () => {
    expect(
      verifyFindingEvidence('{"role":"user"}', '{"role":"admin"}', [
        { id: "ex-1", text: 'HTTP/1.1 200 OK\n\n{"role":"admin"}' },
      ]),
    ).toMatchObject({ status: "verified", poeLevel: 3, trafficProofIds: ["ex-1"] });
    expect(
      verifyFindingEvidence('{"role":"admin"}', '{"role":"admin"}', [
        { id: "ex-1", text: '{"role":"user"}' },
      ]),
    ).toMatchObject({ status: "quote_matched", poeLevel: 2 });
  });
});
