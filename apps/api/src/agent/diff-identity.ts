import { createHash } from "node:crypto";

/**
 * Deterministic comparison of two recorded HTTP exchanges for BOLA/IDOR triage:
 * same endpoint + both successful + different response bodies is a strong lead
 * to verify, not a conclusion by itself.
 */

export interface IdentityExchange {
  id: string;
  url: string;
  method: string;
  status: number;
  contentType: string;
  respText: string;
  reqHead?: string;
  respHead?: string;
  ts?: number;
}

function hashText(s: string): string {
  return createHash("sha256").update(s).digest("hex");
}

function endpoint(u: string): string {
  try {
    const x = new URL(u);
    return `${x.origin}${x.pathname}`;
  } catch {
    return u;
  }
}

function flattenJson(v: unknown, prefix = "", out: Record<string, string> = {}, depth = 0): Record<string, string> {
  if (Object.keys(out).length >= 500 || depth > 8) return out;
  if (v === null || typeof v !== "object") {
    out[prefix || "$"] = JSON.stringify(v);
    return out;
  }
  if (Array.isArray(v)) {
    for (let i = 0; i < Math.min(v.length, 200); i++) flattenJson(v[i], `${prefix}[${i}]`, out, depth + 1);
    if (v.length === 0) out[prefix || "$"] = "[]";
    return out;
  }
  for (const [k, val] of Object.entries(v as Record<string, unknown>).slice(0, 200)) {
    flattenJson(val, prefix ? `${prefix}.${k}` : k, out, depth + 1);
  }
  return out;
}

export interface IdentityDiff {
  left: { id: string; url: string; method: string; status: number; body_sha256: string; body_length: number };
  right: { id: string; url: string; method: string; status: number; body_sha256: string; body_length: number };
  same_endpoint: boolean;
  same_url: boolean;
  status_changed: boolean;
  body_changed: boolean;
  length_delta: number;
  changed_paths: string[];
  only_left_paths: string[];
  only_right_paths: string[];
  changed_lines: { left: string; right: string }[];
  possible_authorization_difference: boolean;
  note: string;
}

function side(e: IdentityExchange) {
  return {
    id: e.id,
    url: e.url,
    method: e.method,
    status: e.status,
    body_sha256: hashText(e.respText),
    body_length: Buffer.byteLength(e.respText, "utf8"),
  };
}

export function compareIdentityExchanges(a: IdentityExchange, b: IdentityExchange): IdentityDiff {
  const sameEndpoint = endpoint(a.url) === endpoint(b.url);
  const sameUrl = a.url === b.url;
  const sameBody = a.respText === b.respText;
  let changedPaths: string[] = [];
  let onlyLeft: string[] = [];
  let onlyRight: string[] = [];
  let changedLines: { left: string; right: string }[] = [];

  if (!sameBody) {
    try {
      const ja = JSON.parse(a.respText);
      const jb = JSON.parse(b.respText);
      const fa = flattenJson(ja);
      const fb = flattenJson(jb);
      const keys = new Set([...Object.keys(fa), ...Object.keys(fb)]);
      for (const k of keys) {
        if (!(k in fa)) onlyRight.push(k);
        else if (!(k in fb)) onlyLeft.push(k);
        else if (fa[k] !== fb[k]) changedPaths.push(k);
      }
    } catch {
      const la = a.respText.split(/\r?\n/);
      const lb = b.respText.split(/\r?\n/);
      const n = Math.min(la.length, lb.length);
      for (let i = 0; i < n && changedLines.length < 40; i++) {
        if (la[i] !== lb[i]) changedLines.push({ left: la[i]!.slice(0, 300), right: lb[i]!.slice(0, 300) });
      }
      if (la.length !== lb.length) {
        changedLines.push({ left: `... lines ${la.length}`, right: `... lines ${lb.length}` });
      }
    }
  }

  const bothSuccessful = a.status >= 200 && a.status < 300 && b.status >= 200 && b.status < 300;
  const possible = sameEndpoint && bothSuccessful && !sameBody;
  return {
    left: side(a),
    right: side(b),
    same_endpoint: sameEndpoint,
    same_url: sameUrl,
    status_changed: a.status !== b.status,
    body_changed: !sameBody,
    length_delta: b.respText.length - a.respText.length,
    changed_paths: changedPaths.slice(0, 50),
    only_left_paths: onlyLeft.slice(0, 50),
    only_right_paths: onlyRight.slice(0, 50),
    changed_lines: changedLines.slice(0, 20),
    possible_authorization_difference: possible,
    note: possible
      ? "同一端点在两个身份上下文中都成功但响应不同：这是 BOLA/IDOR 的候选线索，仍需人工/进一步证据确认授权差异。"
      : sameEndpoint
        ? "同一端点响应未表现出可利用的身份差异。"
        : "两个流量不是同一端点，不能直接用于身份差异判断。",
  };
}
