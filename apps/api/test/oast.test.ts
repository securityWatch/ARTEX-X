import { describe, expect, it } from "vitest";
import type { Pool } from "pg";
import { OastService, parseOastCallbackPath } from "../src/subsystems/oast/service.js";

describe("OAST callback listener", () => {
  it("parses task id and token from the callback path", () => {
    expect(parseOastCallbackPath("/oast/42/abcdef123456?x=1")).toEqual({ taskId: 42, token: "abcdef123456" });
    expect(parseOastCallbackPath("/oast/0/abcdef123456")).toBeNull();
    expect(parseOastCallbackPath("/other")).toBeNull();
  });

  it("persists an inbound callback and returns 200", async () => {
    const inserts: unknown[][] = [];
    const pool = {
      query: async (text: string, params: unknown[] = []) => {
        if (text.includes("INSERT INTO oast_callbacks")) {
          inserts.push(params);
          return { rows: [], rowCount: 1 };
        }
        return { rows: [], rowCount: 0 };
      },
    } as unknown as Pool;
    const svc = new OastService(pool, {
      enabled: true,
      host: "127.0.0.1",
      port: 0,
      publicUrl: "http://127.0.0.1",
    });
    await svc.start();
    try {
      const token = "abcdef123456";
      const res = await fetch(`http://127.0.0.1:${svc.listeningPort}/oast/7/${token}?probe=1`, {
        method: "POST",
        body: "callback-body",
      });
      expect(res.status).toBe(200);
      expect(inserts).toHaveLength(1);
      expect(inserts[0]![0]).toBe(7);
      expect(inserts[0]![1]).toBe(token);
      expect(inserts[0]![2]).toBe("POST");
      expect(inserts[0]![6]).toBe("callback-body");
      expect(inserts[0]![4]).toBe("?probe=1");
    } finally {
      await svc.stop();
    }
  });
});
