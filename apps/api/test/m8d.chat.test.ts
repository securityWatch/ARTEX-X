import { describe, expect, it } from "vitest";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";

// M8d offline tests: conversations management + message list + mention search
// against a stub pg pool. Chat turns (which need a live LLM) are exercised only
// for their validation / unavailability paths.

interface ConvRow {
  id: string;
  agent_key: string;
  title: string;
  llm_profile_id: string | null;
  pinned_at: Date | null;
  created_at: Date;
  updated_at: Date;
}

function makeStubPool() {
  const settings = new Map<string, string>();
  const convs = new Map<number, ConvRow>();
  let nextId = 1;
  const now = new Date("2026-01-01T00:00:00Z");

  const handle = async (text: string, params: unknown[]) => {
    const t = text.replace(/\s+/g, " ").trim();
    const empty = { rows: [], rowCount: 0 };

    if (t.startsWith("SELECT value FROM settings WHERE key = $1")) {
      const v = settings.get(String(params[0]));
      return { rows: v === undefined ? [] : [{ value: v }], rowCount: v === undefined ? 0 : 1 };
    }
    if (t.startsWith("INSERT INTO settings(key, value)")) {
      const key = String(params[0]);
      const val = String(params[1]);
      if (t.includes("RETURNING key")) {
        if (settings.has(key)) return empty;
        settings.set(key, val);
        return { rows: [{ key }], rowCount: 1 };
      }
      settings.set(key, val);
      return { rows: [], rowCount: 1 };
    }
    // getAgentByKey: only "auto" exists.
    if (t.includes("FROM agents WHERE key=$1")) {
      if (params[0] === "auto") {
        return {
          rows: [{ id: "1", key: "auto", name: "Auto", description: "", role: "assistant", builtin: true, enabled: true }],
          rowCount: 1,
        };
      }
      return empty;
    }
    if (t.startsWith("INSERT INTO conversations")) {
      const id = nextId++;
      const row: ConvRow = {
        id: String(id),
        agent_key: String(params[0]),
        title: String(params[1]),
        llm_profile_id: params[2] === null || params[2] === undefined ? null : String(params[2]),
        pinned_at: null,
        created_at: now,
        updated_at: now,
      };
      convs.set(id, row);
      return { rows: [row], rowCount: 1 };
    }
    if (t.includes("FROM conversations ORDER BY")) {
      const rows = [...convs.values()];
      return { rows, rowCount: rows.length };
    }
    if (t.startsWith("SELECT") && t.includes("FROM conversations WHERE id=$1")) {
      const row = convs.get(Number(params[0]));
      return row ? { rows: [row], rowCount: 1 } : empty;
    }
    if (t.startsWith("UPDATE conversations SET llm_profile_id=$2")) {
      const row = convs.get(Number(params[0]));
      if (row) row.llm_profile_id = params[1] === null ? null : String(params[1]);
      return { rows: [], rowCount: row ? 1 : 0 };
    }
    if (t.startsWith("UPDATE conversations SET updated_at")) {
      return { rows: [], rowCount: 1 };
    }
    if (t.startsWith("UPDATE conversations SET title=$2")) {
      const row = convs.get(Number(params[0]));
      if (row) row.title = String(params[1]);
      return { rows: [], rowCount: row ? 1 : 0 };
    }
    if (t.startsWith("UPDATE conversations SET") && t.includes("RETURNING")) {
      const row = convs.get(Number(params[0]));
      if (!row) return empty;
      const hasTitle = params[1] === true;
      const hasPinned = params[3] !== null && params[3] !== undefined;
      if (hasTitle) row.title = String(params[2]);
      if (hasPinned) row.pinned_at = params[3] === true ? now : null;
      row.updated_at = now;
      return { rows: [row], rowCount: 1 };
    }
    if (t.startsWith("DELETE FROM conversations WHERE id=ANY")) {
      const ids = (params[0] as number[]) ?? [];
      const out: { id: string }[] = [];
      for (const id of ids) {
        if (convs.delete(Number(id))) out.push({ id: String(id) });
      }
      return { rows: out, rowCount: out.length };
    }
    if (t.startsWith("DELETE FROM conversations WHERE id=$1")) {
      const ok = convs.delete(Number(params[0]));
      return { rows: [], rowCount: ok ? 1 : 0 };
    }
    return empty;
  };
  const pool = {
    query: (text: string, params: unknown[] = []) => handle(text, params),
    connect: () => ({ query: (text: string, params: unknown[] = []) => handle(text, params), release: () => {} }),
  };
  return pool as unknown as Db;
}

function makeConfig(): AppConfig {
  return {
    httpAddr: ":0",
    httpPort: 0,
    dataDir: "/tmp/artex-x-m8d-data",
    skillDir: "/tmp/artex-x-m8d-skills",
    baseDir: "/tmp/artex-x-m8d-base",
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

describe("M8d conversations routes", () => {
  async function withApp(fn: (auth: Record<string, string>, inj: FastifyInstance["inject"]) => Promise<void>) {
    const app = await buildApp(makeConfig(), { pool: makeStubPool(), jwtKey });
    await app.ready();
    const init = await app.inject({ method: "POST", url: "/api/auth/init", payload: { password: "password123" } });
    const token = init.json().token as string;
    const auth = { authorization: `Bearer ${token}` };
    try {
      await fn(auth, app.inject.bind(app));
    } finally {
      await app.close();
    }
  }

  it("lists, creates, renames and pins conversations", async () => {
    await withApp(async (auth, inj) => {
      const empty = await inj({ method: "GET", url: "/api/conversations", headers: auth });
      expect(empty.statusCode).toBe(200);
      expect(empty.json().conversations).toEqual([]);

      const noKey = await inj({ method: "POST", url: "/api/conversations", headers: auth, payload: {} });
      expect(noKey.statusCode).toBe(400);

      const unknownAgent = await inj({
        method: "POST",
        url: "/api/conversations",
        headers: auth,
        payload: { agent_key: "ghost" },
      });
      expect(unknownAgent.statusCode).toBe(404);

      const created = await inj({
        method: "POST",
        url: "/api/conversations",
        headers: auth,
        payload: { agent_key: "auto" },
      });
      expect(created.statusCode).toBe(200);
      expect(created.json()).toMatchObject({ id: 1, agent_key: "auto", title: "新对话", pinned: false });

      const list = await inj({ method: "GET", url: "/api/conversations", headers: auth });
      expect(list.json().conversations).toHaveLength(1);
      expect(list.json().conversations[0]).toMatchObject({ id: 1, running: false });

      const emptyPatch = await inj({ method: "PATCH", url: "/api/conversations/1", headers: auth, payload: {} });
      expect(emptyPatch.statusCode).toBe(400);

      const emptyTitle = await inj({
        method: "PATCH",
        url: "/api/conversations/1",
        headers: auth,
        payload: { title: "  " },
      });
      expect(emptyTitle.statusCode).toBe(400);

      const renamed = await inj({
        method: "PATCH",
        url: "/api/conversations/1",
        headers: auth,
        payload: { title: "侦察记录", pinned: true },
      });
      expect(renamed.statusCode).toBe(200);
      expect(renamed.json()).toMatchObject({ id: 1, title: "侦察记录", pinned: true });

      const missing = await inj({ method: "PATCH", url: "/api/conversations/9", headers: auth, payload: { title: "x" } });
      expect(missing.statusCode).toBe(404);
    });
  });

  it("deletes conversations individually and in batch", async () => {
    await withApp(async (auth, inj) => {
      await inj({ method: "POST", url: "/api/conversations", headers: auth, payload: { agent_key: "auto", title: "a" } });
      await inj({ method: "POST", url: "/api/conversations", headers: auth, payload: { agent_key: "auto", title: "b" } });

      const badBatch = await inj({
        method: "POST",
        url: "/api/conversations/delete/batch",
        headers: auth,
        payload: { ids: [] },
      });
      expect(badBatch.statusCode).toBe(400);

      const batch = await inj({
        method: "POST",
        url: "/api/conversations/delete/batch",
        headers: auth,
        payload: { ids: [1, 99] },
      });
      expect(batch.statusCode).toBe(200);
      expect(batch.json().items).toEqual([
        { id: 1, ok: true },
        { id: 99, ok: false, error: "conversation not found" },
      ]);

      const del = await inj({ method: "DELETE", url: "/api/conversations/2", headers: auth });
      expect(del.statusCode).toBe(200);
      expect(del.json()).toEqual({ deleted: 2 });

      const delMissing = await inj({ method: "DELETE", url: "/api/conversations/2", headers: auth });
      expect(delMissing.statusCode).toBe(404);
    });
  });

  it("reads messages and rejects an empty send", async () => {
    await withApp(async (auth, inj) => {
      await inj({ method: "POST", url: "/api/conversations", headers: auth, payload: { agent_key: "auto" } });

      const msgs = await inj({ method: "GET", url: "/api/conversations/1/messages", headers: auth });
      expect(msgs.statusCode).toBe(200);
      expect(msgs.json()).toMatchObject({ items: [], cursor: 0, running: false, hasMore: false });

      const detail = await inj({ method: "GET", url: "/api/conversations/1/messages/5", headers: auth });
      expect(detail.statusCode).toBe(200);
      expect(detail.json()).toEqual({ detail: "" });

      const stop = await inj({ method: "POST", url: "/api/conversations/1/stop", headers: auth });
      expect(stop.statusCode).toBe(200);
      expect(stop.json()).toEqual({ status: "idle" });

      const emptyMsg = await inj({
        method: "POST",
        url: "/api/conversations/1/messages",
        headers: auth,
        payload: { message: "   " },
      });
      expect(emptyMsg.statusCode).toBe(400);

      // Non-empty message but no usable LLM profile → 503 unavailable.
      const noLlm = await inj({
        method: "POST",
        url: "/api/conversations/1/messages",
        headers: auth,
        payload: { message: "hello" },
      });
      expect(noLlm.statusCode).toBe(503);
    });
  });

  it("searches mentions and reports token summaries", async () => {
    await withApp(async (auth, inj) => {
      const badKind = await inj({ method: "GET", url: "/api/chat/mentions?kind=bogus", headers: auth });
      expect(badKind.statusCode).toBe(400);

      const ok = await inj({ method: "GET", url: "/api/chat/mentions?kind=asset&q=foo", headers: auth });
      expect(ok.statusCode).toBe(200);
      expect(ok.json().items).toEqual([]);

      const tokens = await inj({ method: "GET", url: "/api/tokens/conversations", headers: auth });
      expect(tokens.statusCode).toBe(200);
      expect(tokens.json()).toEqual([]);
    });
  });
});
