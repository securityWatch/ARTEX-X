import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import { getSetting } from "../db/settings.js";
import { writeJSON } from "../http.js";
import { deepSeekSearchProbe, webSearchProbe } from "../subsystems/websearch/probe.js";

// Web-search connectivity test (mirrors POST /api/settings/web-search/test →
// testWebSearch). Backend/proxy come from the request so unsaved form edits are
// tested; empty API keys fall back to the stored values. Always 200 with
// {ok, error?, count?, backend?}.

function str(v: unknown): string {
  return typeof v === "string" ? v : "";
}

export function webSearchRoutes(app: FastifyInstance, deps: { pool: Db }): void {
  const { pool } = deps;

  app.post("/api/settings/web-search/test", async (req: FastifyRequest, reply: FastifyReply) => {
    const raw = req.body;
    const in_ = raw && typeof raw === "object" && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {};

    const savedBackend = ((await getSetting(pool, "web_search_backend")) ?? "").trim() || "ddgs";
    const savedBrave = (await getSetting(pool, "brave_search_api_key")) ?? "";
    const savedTavily = (await getSetting(pool, "tavily_search_api_key")) ?? "";
    const savedDeepSeek = (await getSetting(pool, "deepseek_search_api_key")) ?? "";

    const backend = str(in_.web_search_backend).trim() || savedBackend;
    // Proxy is taken from the form as-is (empty = direct), reflecting exactly
    // what's shown — including an intentional "clear proxy to test direct".
    const proxy = str(in_.web_search_proxy).trim();
    const braveKey = str(in_.brave_search_api_key).trim() || savedBrave;
    const tavilyKey = str(in_.tavily_search_api_key).trim() || savedTavily;
    const deepSeekKey = str(in_.deepseek_search_api_key).trim() || savedDeepSeek;

    if (backend === "deepseek") {
      try {
        const count = await deepSeekSearchProbe(deepSeekKey, proxy, "DeepSeek company official website", 3);
        writeJSON(reply, 200, { ok: count > 0, count, backend });
      } catch (err) {
        writeJSON(reply, 200, { ok: false, error: (err as Error).message, backend });
      }
      return;
    }

    try {
      const results = await webSearchProbe({ backend, braveKey, tavilyKey, proxy }, "test", 3);
      if (results.length === 0) {
        writeJSON(reply, 200, { ok: false, error: "搜索返回 0 条结果（可能被限流或代理不通）", backend });
        return;
      }
      writeJSON(reply, 200, { ok: true, count: results.length, backend });
    } catch (err) {
      writeJSON(reply, 200, { ok: false, error: (err as Error).message, backend });
    }
  });
}
