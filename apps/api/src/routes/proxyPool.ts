import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import { queryOne } from "../db/query.js";
import { getBool, getSetting } from "../db/settings.js";
import { writeErr, writeJSON } from "../http.js";
import { probeEgress, validateProbeURL } from "../subsystems/proxy/egress.js";
import { buildEgressReport, type EgressCheck } from "../subsystems/proxy/egressReport.js";
import {
  DEFAULT_EGRESS_PROBES,
  egressProbes,
  getHealthConfig,
  getRotateConfig,
  loadPool,
  loadSwitchLog,
  mergeMaskedProxyURL,
  type ProxyPoolStoredEntry,
  parseProxyBatch,
  presentEntry,
  savePool,
  selectHealthy,
  setPoolSettings,
  SETTING_GLOBAL_PROXY,
  snapshotEntries,
} from "../subsystems/proxy/pool.js";
import { applyProbeResult } from "../subsystems/proxy/rotation.js";
import { maskSecrets, normalizeProxy, proxyURLKey, proxyURLKeyRaw, validateProxyURL } from "../subsystems/proxy/validate.js";

// Proxy-pool management (mirrors server/proxy_pool.go handlers). State lives in
// settings (proxy_pool_entries + proxy_pool_active_id + global_proxy). Rotation
// supervisors, health loops, and the traffic/MITM upstream wiring are deferred
// to the traffic subsystem; this surface covers the full management contract
// (list / import / edit / delete / activate / probe).

interface ProxyDeps {
  pool: Db;
}

const PROBE_TIMEOUT_MS = 10_000;
const PROBE_CONCURRENCY = 4;

function findEntry(entries: ProxyPoolStoredEntry[], id: string): ProxyPoolStoredEntry | undefined {
  return entries.find((e) => e.id === id);
}

/** Returns the active id only when it still names a live entry. */
function effectiveActive(entries: ProxyPoolStoredEntry[], active: string): string {
  return active && findEntry(entries, active) ? active : "";
}

async function probeWithLimit(tasks: Array<() => Promise<void>>): Promise<void> {
  let idx = 0;
  const workers = Array.from({ length: Math.min(PROBE_CONCURRENCY, tasks.length) }, async () => {
    while (idx < tasks.length) {
      const cur = idx++;
      await tasks[cur]!();
    }
  });
  await Promise.all(workers);
}

export function proxyPoolRoutes(app: FastifyInstance, deps: ProxyDeps): void {
  const { pool } = deps;

  app.get("/api/settings/proxy-pool", async (_req: FastifyRequest, reply: FastifyReply) => {
    const { entries, active } = await loadPool(pool);
    const rc = await getRotateConfig(pool);
    const hc = await getHealthConfig(pool);
    const globalProxy = (await getSetting(pool, SETTING_GLOBAL_PROXY)) ?? "";
    writeJSON(reply, 200, {
      entries: snapshotEntries(entries),
      active_id: effectiveActive(entries, active),
      active_proxy: maskSecrets(globalProxy),
      switch_log: await loadSwitchLog(pool),
      timed_enabled: rc.timed,
      interval_seconds: rc.intervalSeconds,
      on_failure: rc.onFailure,
      strategy: rc.strategy,
      health_fail_threshold: hc.threshold,
      health_cooldown_seconds: hc.cooldownSeconds,
      health_check_interval_seconds: hc.intervalSeconds,
    });
  });

  app.post(
    "/api/settings/proxy-pool/import",
    { bodyLimit: 1 << 20 },
    async (req: FastifyRequest, reply: FastifyReply) => {
      const body = req.body;
      if (body === null || typeof body !== "object" || Array.isArray(body)) {
        writeErr(reply, 400, "请求体无效");
        return;
      }
      const in_ = body as Record<string, unknown>;
      const text = typeof in_.text === "string" ? in_.text : "";
      const parsed = parseProxyBatch(text);
      const errors = parsed.errors;

      const { entries, active } = await loadPool(pool);
      const seen = new Set<string>(entries.map((e) => proxyURLKeyRaw(e.raw_url)));
      for (const p of parsed.entries) {
        const key = proxyURLKeyRaw(p.url);
        if (seen.has(key)) {
          let line = 0;
          const dash = p.id.lastIndexOf("-");
          if (dash >= 0) line = Number.parseInt(p.id.slice(dash + 1), 10) || 0;
          errors.push({ line, input: maskSecrets(p.url), error: "重复代理，已跳过" });
          continue;
        }
        let canonical: string;
        try {
          canonical = validateProxyURL(p.url).toString();
        } catch (err) {
          errors.push({ line: 0, input: maskSecrets(p.url), error: maskSecrets((err as Error).message) });
          continue;
        }
        entries.push({
          id: p.id,
          url: maskSecrets(canonical),
          raw_url: canonical,
          enabled: p.enabled,
          consecutive_failures: 0,
          health: "unknown",
          ...(p.name ? { name: p.name } : {}),
          ...(p.remark ? { remark: p.remark } : {}),
        });
        seen.add(proxyURLKey(validateProxyURL(canonical)));
      }

      let nextActive = effectiveActive(entries, active);
      if (nextActive === "") {
        const strategy = (await getRotateConfig(pool)).strategy;
        nextActive = selectHealthy(entries, "", strategy);
      }

      try {
        if (
          in_.interval_seconds !== undefined ||
          in_.timed_enabled !== undefined ||
          in_.on_failure !== undefined ||
          in_.strategy !== undefined ||
          in_.health_fail_threshold !== undefined ||
          in_.health_cooldown_seconds !== undefined ||
          in_.health_check_interval_seconds !== undefined
        ) {
          const rc = await getRotateConfig(pool);
          const hc = await getHealthConfig(pool);
          const timed = typeof in_.timed_enabled === "boolean" ? in_.timed_enabled : rc.timed;
          const interval = typeof in_.interval_seconds === "number" ? in_.interval_seconds : rc.intervalSeconds;
          const onFailure = typeof in_.on_failure === "boolean" ? in_.on_failure : rc.onFailure;
          const strategy = typeof in_.strategy === "string" ? in_.strategy : rc.strategy;
          const threshold = typeof in_.health_fail_threshold === "number" ? in_.health_fail_threshold : hc.threshold;
          const cooldown = typeof in_.health_cooldown_seconds === "number" ? in_.health_cooldown_seconds : hc.cooldownSeconds;
          const healthInterval =
            typeof in_.health_check_interval_seconds === "number" ? in_.health_check_interval_seconds : hc.intervalSeconds;
          await setPoolSettings(pool, { timed, interval, onFailure, strategy, threshold, cooldown, healthInterval });
        }
      } catch (err) {
        writeErr(reply, 400, (err as Error).message);
        return;
      }

      await savePool(pool, entries, nextActive);
      writeJSON(reply, 200, {
        entries: snapshotEntries(entries),
        active_id: nextActive,
        switch_log: [],
        errors,
      });
    },
  );

  app.put("/api/settings/proxy-pool/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = (req.params as { id: string }).id;
    const body = req.body;
    if (body === null || typeof body !== "object" || Array.isArray(body)) {
      writeErr(reply, 400, "请求体无效");
      return;
    }
    const in_ = body as Record<string, unknown>;
    const { entries, active } = await loadPool(pool);
    const idx = entries.findIndex((e) => e.id === id);
    if (idx < 0) {
      writeErr(reply, 404, "代理不存在");
      return;
    }
    const e = entries[idx]!;
    const wasActive = active === id;
    let activeChanged = false;
    try {
      if (typeof in_.url === "string") {
        const raw = mergeMaskedProxyURL(in_.url, e.raw_url);
        e.raw_url = raw;
        e.url = maskSecrets(raw);
        if (wasActive && e.enabled && raw !== "") {
          e.health = "healthy";
          e.consecutive_failures = 0;
          e.last_error = "";
        }
        activeChanged = true;
      }
    } catch (err) {
      writeErr(reply, 400, maskSecrets((err as Error).message));
      return;
    }
    if (typeof in_.name === "string") e.name = in_.name.trim();
    if (typeof in_.remark === "string") e.remark = in_.remark.trim();
    if (typeof in_.enabled === "boolean") {
      e.enabled = in_.enabled;
      if (!e.enabled) e.health = "disabled";
      else if (e.health === "disabled") e.health = "healthy";
      activeChanged = true;
    }

    let nextActive = active;
    if (wasActive) {
      if (e.enabled && e.raw_url !== "") {
        nextActive = id;
      } else {
        const strategy = (await getRotateConfig(pool)).strategy;
        nextActive = selectHealthy(entries, id, strategy);
      }
    }
    await savePool(pool, entries, nextActive);
    writeJSON(reply, 200, { entry: presentEntry(e) });
  });

  app.delete("/api/settings/proxy-pool/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = (req.params as { id: string }).id;
    const { entries, active } = await loadPool(pool);
    const idx = entries.findIndex((e) => e.id === id);
    if (idx < 0) {
      writeErr(reply, 404, "代理不存在");
      return;
    }
    entries.splice(idx, 1);
    let nextActive = active;
    if (active === id) {
      const strategy = (await getRotateConfig(pool)).strategy;
      nextActive = selectHealthy(entries, "", strategy);
    }
    await savePool(pool, entries, nextActive);
    writeJSON(reply, 200, { ok: true });
  });

  app.post("/api/settings/proxy-pool/:id/activate", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = (req.params as { id: string }).id;
    const { entries } = await loadPool(pool);
    const e = findEntry(entries, id);
    if (!e || !e.enabled || e.raw_url === "") {
      writeErr(reply, 400, "代理未启用或不健康");
      return;
    }
    await savePool(pool, entries, id);
    writeJSON(reply, 200, { ok: true, active_id: id, active_proxy: maskSecrets(e.raw_url) });
  });

  app.post("/api/settings/proxy-pool/:id/test", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = (req.params as { id: string }).id;
    const { entries, active } = await loadPool(pool);
    const e = findEntry(entries, id);
    if (!e || !e.enabled || e.raw_url === "") {
      writeErr(reply, 404, "代理不存在");
      return;
    }
    const probes = await egressProbes(pool);
    const res = await probeEgress(e.raw_url, probes, PROBE_TIMEOUT_MS);
    const { threshold } = await getHealthConfig(pool);
    applyProbeResult(e, res, threshold);
    await savePool(pool, entries, active);
    writeJSON(reply, 200, { ok: res.ok, result: res });
  });

  app.post("/api/settings/proxy-pool/test-all", async (_req: FastifyRequest, reply: FastifyReply) => {
    const { entries, active } = await loadPool(pool);
    const probes = await egressProbes(pool);
    const { threshold } = await getHealthConfig(pool);
    const targets = entries.filter((e) => e.enabled && e.raw_url !== "");
    await probeWithLimit(
      targets.map((e) => async () => {
        const res = await probeEgress(e.raw_url, probes, PROBE_TIMEOUT_MS);
        applyProbeResult(e, res, threshold);
      }),
    );
    await savePool(pool, entries, active);
    writeJSON(reply, 200, { entries: snapshotEntries(entries), active_id: effectiveActive(entries, active), switch_log: [] });
  });

  // Egress connectivity test: direct IP + (optional) via-proxy IP, with the same
  // warnings/judge semantics as the reference. Without a MITM subsystem the agent
  // proxy is the saved global proxy (capture only adds recording in the reference).
  app.post("/api/settings/proxy/test", { bodyLimit: 64 << 10 }, async (req: FastifyRequest, reply: FastifyReply) => {
    const raw = req.body;
    const in_ = raw && typeof raw === "object" && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {};
    const capture = await getBool(pool, "traffic_capture", false);
    const savedProxy = (await getSetting(pool, SETTING_GLOBAL_PROXY)) ?? "";

    let configuredProxy = typeof in_.global_proxy === "string" ? in_.global_proxy.trim() : "";
    if (configuredProxy.includes("***")) configuredProxy = savedProxy;

    let probes: string[];
    if (in_.probe_url !== undefined) {
      const u = typeof in_.probe_url === "string" ? in_.probe_url.trim() : "";
      if (u === "") {
        probes = DEFAULT_EGRESS_PROBES;
      } else {
        try {
          probes = [validateProbeURL(u)];
        } catch (err) {
          writeErr(reply, 400, (err as Error).message);
          return;
        }
      }
    } else {
      probes = await egressProbes(pool);
    }

    const pending = normalizeProxy(configuredProxy) !== normalizeProxy(savedProxy);
    const checks: EgressCheck[] = [];

    const directRes = await probeEgress("", probes, PROBE_TIMEOUT_MS);
    checks.push({ key: "direct", label: "① 直连 IP（不经过代理）", result: directRes });

    if (configuredProxy !== "") {
      const proxyRes = await probeEgress(configuredProxy, probes, PROBE_TIMEOUT_MS);
      checks.push({ key: "global", label: "② 经全局代理的出口 IP", path: maskSecrets(configuredProxy), result: proxyRes });
    } else {
      let skipReason = "输入框为空，未配置代理";
      let skipCode = "no_proxy";
      if (savedProxy !== "") {
        skipReason = "输入框为空；已保存的代理仍在生效";
        skipCode = "saved_proxy_active";
      }
      checks.push({
        key: "global",
        label: "② 经全局代理的出口 IP",
        skipped: true,
        skip_reason: skipReason,
        skip_code: skipCode,
        result: { ok: false, latency_ms: 0, probes: [] },
      });
    }

    const rep = buildEgressReport(
      checks,
      { capture, configured: configuredProxy, savedProxy, pending },
      configuredProxy,
      savedProxy,
    );
    writeJSON(reply, 200, rep);
  });

  // Per-task proxy health check (mirrors testTaskProxy): direct when no global
  // proxy is set, otherwise probe through the active global proxy.
  app.post("/api/tasks/:id/proxy/test", async (req: FastifyRequest, reply: FastifyReply) => {
    const idRaw = (req.params as { id: string }).id;
    const tid = Number.parseInt(idRaw, 10);
    const row = Number.isFinite(tid)
      ? await queryOne<{ id: string }>(pool, "SELECT id FROM tasks WHERE id=$1 AND deleted_at IS NULL", [tid])
      : null;
    if (!row) {
      writeErr(reply, 404, "task not found");
      return;
    }
    const proxy = ((await getSetting(pool, SETTING_GLOBAL_PROXY)) ?? "").trim();
    if (proxy === "") {
      writeJSON(reply, 200, { ok: true, direct: true });
      return;
    }
    const probes = await egressProbes(pool);
    const res = await probeEgress(proxy, probes, PROBE_TIMEOUT_MS);
    writeJSON(reply, 200, { ok: res.ok, error: res.error ?? "", task_id: Number(row.id) });
  });
}
