import { brotliDecompressSync, gunzipSync, inflateRawSync, inflateSync } from "node:zlib";
import { parseRespHead } from "./deception.js";

/**
 * Decode a recorded HTTP response body before quote matching. Browsers and
 * HTTP clients transparently decompress gzip/deflate/br; a proof quote from a
 * decompressed response must match the same bytes in the traffic record.
 */
export function decodeHttpBody(respHead: string, body: Uint8Array | string): string {
  let buf = typeof body === "string" ? Buffer.from(body) : Buffer.from(body);
  const enc = (parseRespHead(respHead)["content-encoding"] ?? "").toLowerCase().trim();
  try {
    if (enc.includes("gzip")) buf = gunzipSync(buf);
    else if (enc.includes("deflate")) {
      try { buf = inflateSync(buf); } catch { buf = inflateRawSync(buf); }
    } else if (enc.includes("br")) buf = brotliDecompressSync(buf);
  } catch {
    // A partial/corrupt compressed capture falls back to the raw bytes; quote
    // matching below will simply fail instead of throwing.
  }
  return buf.toString("utf8");
}

export interface RecordedProofText {
  id: string;
  text: string;
}

export interface RecordedProofMatch {
  id: string;
  text: string;
}

function norm(s: string): string {
  return s.replace(/\r\n/g, "\n").replace(/[ \t]+/g, " ").trim();
}

/** Find the quote in recorded response bodies, ignoring whitespace differences. */
export function matchQuoteInRecorded(
  quote: string,
  records: readonly RecordedProofText[],
): RecordedProofMatch | null {
  const q = quote.trim();
  if (!q) return null;
  const nq = norm(q);
  for (const r of records) {
    if (r.text.includes(q) || norm(r.text).includes(nq)) return r;
  }
  return null;
}

/** Extract proof texts from Traffic.readEvidence results; search response and request. */
export function proofTextsFromExchanges(
  exchanges: readonly { id: string; respHead: string; respBody: Uint8Array | string; reqHead?: string; reqBody?: Uint8Array | string }[],
): RecordedProofText[] {
  return exchanges.map((e) => ({ id: e.id, text: decodeHttpBody(e.respHead, e.respBody) }));
}
