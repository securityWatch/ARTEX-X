import { describe, expect, it } from "vitest";
import { compareIdentityExchanges, type IdentityExchange } from "../src/agent/diff-identity.js";

function ex(over: Partial<IdentityExchange> = {}): IdentityExchange {
  return {
    id: "a",
    url: "http://target/api/users/42",
    method: "GET",
    status: 200,
    contentType: "application/json",
    respText: '{"id":42,"user":"alice","role":"user"}',
    ...over,
  };
}

describe("diff_identity", () => {
  it("flags the same endpoint returning different successful bodies as an authorization lead", () => {
    const d = compareIdentityExchanges(
      ex(),
      ex({ id: "b", respText: '{"id":42,"user":"bob","role":"admin"}' }),
    );
    expect(d.same_endpoint).toBe(true);
    expect(d.body_changed).toBe(true);
    expect(d.possible_authorization_difference).toBe(true);
    expect(d.changed_paths).toEqual(["user", "role"]);
  });

  it("does not flag identical bodies or different endpoints", () => {
    expect(compareIdentityExchanges(ex(), ex({ id: "b" })).possible_authorization_difference).toBe(false);
    const other = compareIdentityExchanges(ex(), ex({ id: "b", url: "http://target/api/other", respText: "x" }));
    expect(other.same_endpoint).toBe(false);
    expect(other.possible_authorization_difference).toBe(false);
  });

  it("produces a bounded line diff for non-JSON responses", () => {
    const d = compareIdentityExchanges(ex({ respText: "line1\nline2" }), ex({ respText: "line1\nchanged" }));
    expect(d.changed_lines).toEqual([{ left: "line2", right: "changed" }]);
  });
});
