import { describe, expect, it } from "vitest";
import { computeExtraFrontierSpots } from "../src/agent/frontier.js";

describe("extra frontier completeness blind spots", () => {
  it("flags an unscoped negative claim and a sensitive anonymous-only negative", () => {
    const spots = computeExtraFrontierSpots([
      { id: 1, summary: "未发现注入", outcome: "inconclusive", scopeWarning: "negative fact requires scope" },
      {
        id: 2, summary: "admin 未发现越权", outcome: "negative",
        scope: { host: "app.test", route: "/admin/users", method: "GET", principal: "anonymous" },
      },
      { id: 3, summary: "拿到管理员会话", outcome: "observed" },
    ]);
    expect(spots.map((s) => s.kind)).toEqual(["unscoped_negative_claim", "anonymous_only_sensitive"]);
    expect(spots.every((s) => s.missingVector.length > 0)).toBe(true);
  });

  it("does not flag an observed fact or a negative fact tested with a real principal", () => {
    expect(computeExtraFrontierSpots([
      { id: 4, summary: "正常观测", outcome: "observed" },
      {
        id: 5, summary: "已登录用户仍未越权", outcome: "negative",
        scope: { host: "app.test", route: "/admin/users", method: "GET", principal: "user:alice" },
      },
    ])).toEqual([]);
  });
});
