import { describe, expect, it } from "vitest";
import type { Pool } from "pg";
import { exploration } from "../src/db/exploration.js";
import {
  coverageMatrixBlock,
  digestBlock,
  plannerSystem,
  systematicExploitBlock,
  VULN_CLASS_MATRIX,
  workerSystem,
} from "../src/agent/prompts.js";

// Coverage + depth + digest parity: the planner gets an explicit vuln-class
// matrix reconciled against covered_vulnclasses, the worker gets a systematic
// exploitation checklist, and the planner can compact long runs into digest
// nodes. These pin the code-owned tails and the store methods that back them.

function makeTxPool() {
  const calls: string[] = [];
  const client = {
    async query(text: string) {
      const t = text.replace(/\s+/g, " ").trim();
      calls.push(t);
      if (t.includes("INSERT INTO exploration_nodes") && t.includes("'digest'") && t.includes("RETURNING id")) {
        return { rows: [{ id: "42" }], rowCount: 1 };
      }
      return { rows: [], rowCount: 1 };
    },
    release() {
      /* no-op */
    },
  };
  const pool = {
    async query(text: string) {
      calls.push(text.replace(/\s+/g, " ").trim());
      return { rows: [], rowCount: 3 };
    },
    async connect() {
      return client;
    },
  };
  return { pool: pool as unknown as Pool, calls };
}

describe("coverage matrix + systematic exploit prompts", () => {
  it("matrix enumerates the high-value classes and tells the planner to reconcile coverage", () => {
    const body = coverageMatrixBlock();
    for (const cls of ["SQLi", "XXE", "SSRF", "JWT", "越权 IDOR", "弱口令", "反序列化"]) {
      expect(VULN_CLASS_MATRIX.some((c) => c.includes(cls))).toBe(true);
      expect(body).toContain(cls);
    }
    expect(body).toContain("covered_vulnclasses");
  });

  it("plannerSystem appends matrix + digest tails after the body", () => {
    const sys = plannerSystem("测试 10.0.0.1", "/work", false);
    expect(sys).toContain("漏洞类别覆盖矩阵");
    expect(sys).toContain("record_digest");
    expect(sys).toContain("测试 10.0.0.1");
  });

  it("workerSystem appends the systematic-exploitation checklist", () => {
    const sys = workerSystem("/work/i1", false);
    expect(sys).toContain("系统化利用");
    expect(systematicExploitBlock()).toContain("逐类验证");
    expect(digestBlock()).toContain("digest");
  });
});

describe("digest + frontier cleanup store methods", () => {
  it("addDigest supersedes the active digest and inserts a new one", async () => {
    const { pool, calls } = makeTxPool();
    const store = exploration(pool, 7);
    const id = await store.addDigest({ summary: "已拿到管理员权限与 3 个库", classes: ["弱口令", "SQLi"], facts: 40 });
    expect(id).toBe(42);
    const joined = calls.join("\n");
    expect(joined).toContain("kind = 'digest' AND state = 'active'");
    expect(joined).toContain("'superseded'");
    expect(joined).toContain("VALUES ($1, 'digest'");
  });

  it("stopOpenIntents closes every open/running intent as 'stopped'", async () => {
    const { pool, calls } = makeTxPool();
    const store = exploration(pool, 7);
    const n = await store.stopOpenIntents();
    expect(n).toBe(3);
    const joined = calls.join("\n");
    expect(joined).toContain("state = 'stopped'");
    expect(joined).toContain("state IN ('open','running')");
  });
});
