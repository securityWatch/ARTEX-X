/** Server-side verification for reported findings: a proof quote must appear in
 *  the recorded evidence text before a finding can be marked verified. The
 *  model's own claim is never trusted as verification. */
import { matchQuoteInRecorded, type RecordedProofText } from "./traffic-proof.js";

export type FindingVerificationStatus = "unverified" | "quote_matched" | "verified" | "failed";

export interface FindingVerification {
  status: FindingVerificationStatus;
  poeLevel: number;
  note: string;
  proofQuote: string;
  /** IDs of recorded traffic responses that carried the quote (verified only). */
  trafficProofIds?: string[];
}

function normalizeWhitespace(s: string): string {
  return s.replace(/\r\n/g, "\n").replace(/[ \t]+/g, " ").trim();
}

export function verifyFindingEvidence(
  evidence: string,
  proofQuote?: string,
  recorded?: readonly RecordedProofText[],
): FindingVerification {
  const quote = (proofQuote ?? "").trim();
  if (!quote) {
    return {
      status: "unverified",
      poeLevel: evidence.trim() ? 1 : 0,
      note: "未提供 proof_quote，无法做原文逐字校验",
      proofQuote: "",
    };
  }
  const recordedMatch = matchQuoteInRecorded(quote, recorded ?? []);
  if (recordedMatch) {
    return {
      status: "verified",
      poeLevel: 3,
      note: `proof_quote 在已录制流量响应 ${recordedMatch.id} 中匹配（压缩响应已先解码）`,
      proofQuote: quote,
      trafficProofIds: [recordedMatch.id],
    };
  }
  if (evidence.includes(quote)) {
    return {
      status: "quote_matched",
      poeLevel: 2,
      note: "proof_quote 在 evidence 原文中逐字匹配（仅引文校验，不等同真实漏洞确认）",
      proofQuote: quote,
    };
  }
  if (normalizeWhitespace(evidence).includes(normalizeWhitespace(quote))) {
    return {
      status: "quote_matched",
      poeLevel: 2,
      note: "proof_quote 在 evidence 中匹配（仅忽略空白/换行差异，不等同真实漏洞确认）",
      proofQuote: quote,
    };
  }
  return {
    status: "failed",
    poeLevel: evidence.trim() ? 1 : 0,
    note: "proof_quote 未在 evidence 原文中找到，未标记 verified",
    proofQuote: quote,
  };
}
