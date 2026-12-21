import { describe, expect, it } from "vitest";
import type { Pool } from "pg";
import { clearHoneypotFlag, flagHoneypotRoot, getHoneypotFlag } from "../src/db/honeypotFlags.js";

describe("task tree honeypot flag", () => {
  it("dedupes the flag, reads it, and clears only after explicit action", async () => {
    const flags = new Map<number, string>();
    const handle = async (text: string, params: unknown[]) => {
      const t = text.replace(/\s+/g, " ").trim();
      if (t.startsWith("INSERT INTO task_honeypot_flags")) {
        const id = Number(params[0]);
        if (!flags.has(id)) flags.set(id, String(params[1]));
        return { rows: [], rowCount: 1 };
      }
      if (t.startsWith("SELECT root_task_id, reason, created_at FROM task_honeypot_flags")) {
        const id = Number(params[0]);
        const reason = flags.get(id);
        return { rows: reason === undefined ? [] : [{ root_task_id: String(id), reason, created_at: new Date(0) }], rowCount: 0 };
      }
      if (t.startsWith("DELETE FROM task_honeypot_flags")) {
        return { rows: [], rowCount: flags.delete(Number(params[0])) ? 1 : 0 };
      }
      return { rows: [], rowCount: 0 };
    };
    const pool = { query: (text: string, params: unknown[] = []) => handle(text, params) } as unknown as Pool;
    await flagHoneypotRoot(pool, 7, "hidden decoy link");
    await flagHoneypotRoot(pool, 7, "different reason");
    expect((await getHoneypotFlag(pool, 7))?.reason).toBe("hidden decoy link");
    expect(await clearHoneypotFlag(pool, 7)).toBe(true);
    expect(await getHoneypotFlag(pool, 7)).toBeNull();
  });
});
