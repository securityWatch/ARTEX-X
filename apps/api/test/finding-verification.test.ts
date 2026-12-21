import { describe, expect, it } from "vitest";
import { verifyFindingEvidence } from "../src/agent/finding-verification.js";

describe("finding evidence verification", () => {
  it("marks a finding verified only when the proof quote appears verbatim", () => {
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
});
