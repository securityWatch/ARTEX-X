import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import { decodeHttpBody, matchQuoteInRecorded, proofTextsFromExchanges } from "../src/agent/traffic-proof.js";

describe("traffic-bound proof decoding", () => {
  it("decodes gzip/deflate response bodies before matching the quote", () => {
    const raw = JSON.stringify({ user: "admin", token: "s3cr3t-proof" });
    const gz = gzipSync(Buffer.from(raw));
    const texts = proofTextsFromExchanges([
      { id: "ex-gzip", respHead: "HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\n", respBody: gz },
    ]);
    expect(decodeHttpBody("HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\n", gz)).toContain("s3cr3t-proof");
    expect(matchQuoteInRecorded("s3cr3t-proof", texts)?.id).toBe("ex-gzip");
  });

  it("does not match a quote that only exists in the model-written evidence", () => {
    expect(matchQuoteInRecorded("imaginary", [{ id: "ex1", text: '{"hello":"world"}' }])).toBeNull();
  });
});
