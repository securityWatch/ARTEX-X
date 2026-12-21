import { describe, expect, it } from "vitest";
import {
  normalizeFactOutcome,
  normalizeFactScope,
  scopeObservation,
  verifiedScopeFor,
  verifiedScopeLabel,
} from "../src/agent/fact-scope.js";

describe("scoped negative facts", () => {
  it("downgrades an unscoped negative claim to inconclusive", () => {
    const outcome = normalizeFactOutcome("negative", "未发现 SQL 注入");
    expect(scopeObservation(outcome, null)).toMatchObject({
      outcome: "inconclusive",
      warning: expect.stringContaining("requires host/route/method"),
    });
  });

  it("keeps a scoped negative fact and renders the exact tested tuple", () => {
    const scope = normalizeFactScope({
      host: "app.test", route: "/login?id=1", method: "post", status: "200",
      principal: "anonymous", mode: "sequential",
    });
    expect(scope).toEqual({
      host: "app.test", route: "/login", method: "POST", status: 200,
      principal: "anonymous", mode: "sequential",
    });
    expect(scopeObservation("negative", scope)).toMatchObject({ outcome: "negative", scope });
    const vs = verifiedScopeFor(scope)!;
    expect(verifiedScopeLabel(vs)).toBe(
      "[verified_scope: principal=anonymous mode=sequential method=POST status=200]",
    );
  });

  it("infers negative only from text when no explicit outcome is supplied", () => {
    expect(normalizeFactOutcome(undefined, "端点未发现注入")).toBe("negative");
    expect(normalizeFactOutcome(undefined, "拿到管理员会话")).toBe("observed");
    expect(normalizeFactOutcome("incomplete", "预算到限")).toBe("incomplete");
  });
});
