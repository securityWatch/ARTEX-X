import { describe, expect, it } from "vitest";
import type { Pool } from "pg";
import { resolveEgressApproval } from "../src/db/egressApprovals.js";

describe("HITL egress approval", () => {
  it("creates a deduped pending approval and allows once approved", async () => {
    const allowed = new Set<string>();
    const pending = new Map<string, number>();
    const handle = async (text: string, params: unknown[]) => {
      const t = text.replace(/\s+/g, " ").trim();
      if (t.includes("SELECT id, root_task_id FROM tasks WHERE id=$1")) {
        return { rows: [{ id: "1", root_task_id: "1" }], rowCount: 1 };
      }
      if (t.includes("status='allowed'")) {
        return { rows: allowed.has(`${params[1]}:${params[2]}`) ? [{ id: "99" }] : [], rowCount: 0 };
      }
      if (t.includes("status='pending' LIMIT 1")) {
        const id = pending.get(`${params[1]}:${params[2]}`);
        return { rows: id === undefined ? [] : [{ id: String(id) }], rowCount: id === undefined ? 0 : 1 };
      }
      if (t.startsWith("INSERT INTO egress_approvals")) {
        const key = `${params[2]}:${params[3]}`;
        if (!pending.has(key)) pending.set(key, 10 + pending.size);
        return { rows: [{ id: String(pending.get(key)) }], rowCount: 1 };
      }
      return { rows: [], rowCount: 0 };
    };
    const pool = { query: (text: string, params: unknown[] = []) => handle(text, params) } as unknown as Pool;
    const u = [new URL("http://out.example:8080/path")];
    const first = await resolveEgressApproval(pool, 1, u);
    expect(first.allowed).toBe(false);
    expect(first.pendingIds).toHaveLength(1);
    const again = await resolveEgressApproval(pool, 1, u);
    expect(again.pendingIds).toEqual(first.pendingIds);
    allowed.add("out.example:8080");
    expect(await resolveEgressApproval(pool, 1, u)).toEqual({ allowed: true, pendingIds: [] });
  });
});
