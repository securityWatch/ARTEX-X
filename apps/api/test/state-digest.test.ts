import { describe, expect, it } from "vitest";
import { buildEndpointStateDigests } from "../src/agent/state-digest.js";

describe("planner history endpoint state digest", () => {
  it("folds older facts per endpoint and keeps outcome/method/status without evidence", () => {
    const digests = buildEndpointStateDigests([
      { id: 1, payload: { summary: "anonymous GET /admin 返回 200", outcome: "observed", observation_scope: { host: "app.test", route: "/admin", method: "get", status: 200 } } },
      { id: 2, payload: { summary: "anonymous GET /admin 未发现越权", outcome: "negative", observation_scope: { host: "app.test", route: "/admin", method: "GET", status: 403 } } },
      { id: 3, payload: { summary: "用户登录后 /admin 可访问", outcome: "observed", observation_scope: { host: "app.test", route: "/admin", method: "GET", status: 200 } } },
    ]);
    expect(digests).toHaveLength(1);
    expect(digests[0]).toMatchObject({
      host: "app.test", route: "/admin", factCount: 3,
      outcomes: { observed: 2, negative: 1 },
      methods: ["GET"], statuses: [200, 403], firstFactId: 1, lastFactId: 3,
    });
    expect(JSON.stringify(digests[0])).not.toContain("evidence");
  });

  it("truncates and redacts secrets in retained summaries", () => {
    const d = buildEndpointStateDigests([
      { id: 1, payload: { summary: "Authorization: Bearer supersecret token=abc123", detail: "x", observation_scope: { host: "a", route: "/x" } } },
    ]);
    expect(d[0]!.latestSummary).not.toContain("supersecret");
    expect(d[0]!.latestSummary).not.toContain("abc123");
  });
});
