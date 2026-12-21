import Fastify, { type FastifyInstance } from "fastify";
import cors from "@fastify/cors";
import multipart from "@fastify/multipart";
import type { AppConfig } from "./config.js";
import type { Db } from "./db/pool.js";
import { BasicAuthGate } from "./auth/basicAuth.js";
import { registerBasicAuthHook, registerJwtHook } from "./auth/middleware.js";
import { extractToken } from "./auth/middleware.js";
import { Broadcaster } from "./streaming/broadcaster.js";
import { Manager } from "./engine/manager.js";
import { ScheduleRunner } from "./engine/scheduleRunner.js";
import { healthRoutes } from "./routes/health.js";
import { authRoutes } from "./routes/auth.js";
import { basicAuthRoutes } from "./routes/basicAuth.js";
import { logRoutes } from "./routes/logs.js";
import { auditRoutes } from "./routes/audit.js";
import { workerSessionRoutes } from "./routes/workerSessions.js";
import { activityRoutes } from "./routes/activity.js";
import { settingsRoutes } from "./routes/settings.js";
import { statsRoutes } from "./routes/stats.js";
import { taskRoutes } from "./routes/tasks.js";
import { explorationRoutes } from "./routes/exploration.js";
import { assetRoutes } from "./routes/assets.js";
import { companyRoutes } from "./routes/companies.js";
import { categoryRoutes } from "./routes/categories.js";
import { templateRoutes } from "./routes/templates.js";
import { taskMetaRoutes } from "./routes/taskMeta.js";
import { taskScopeGoalsRoutes } from "./routes/taskScopeGoals.js";
import { taskAssetsRoutes } from "./routes/taskAssets.js";
import { taskTargetsRoutes } from "./routes/taskTargets.js";
import { taskBlackboardRoutes } from "./routes/taskBlackboard.js";
import { taskDiscoveriesRoutes } from "./routes/taskDiscoveries.js";
import { taskFilesRoutes } from "./routes/taskFiles.js";
import { scheduleRoutes } from "./routes/schedules.js";
import { archiveRoutes } from "./routes/archives.js";
import { llmRoutes } from "./routes/llm.js";
import { agentRoutes } from "./routes/agents.js";
import { toolRoutes } from "./routes/tools.js";
import { commandRoutes } from "./routes/commands.js";
import { notifyRoutes } from "./routes/notify.js";
import { skillsRoutes } from "./routes/skills.js";
import { mcpRoutes } from "./routes/mcp.js";
import { mcpServerRoutes } from "./routes/mcpServer.js";
import { interceptRoutes } from "./routes/intercept.js";
import { egressApprovalRoutes } from "./routes/egressApprovals.js";
import { honeypotFlagRoutes } from "./routes/honeypotFlags.js";
import { intelligenceRoutes } from "./routes/intelligence.js";
import { systemRoutes } from "./routes/system.js";
import { syncRoutes } from "./routes/sync.js";
import { reportRoutes } from "./routes/report.js";
import { webSearchRoutes } from "./routes/webSearch.js";
import { repeaterRoutes } from "./routes/repeater.js";
import { proxyPoolRoutes } from "./routes/proxyPool.js";
import { updateRoutes } from "./routes/update.js";
import { chatRoutes } from "./routes/chat.js";
import { ChatRunner } from "./subsystems/chat/runner.js";
import { ensureLlmTables } from "./db/llmRecords.js";
import { getBool } from "./db/settings.js";
import { headerText, recordAudit, tokenFingerprint, usernameFromBody } from "./db/audit.js";
import { seedBuiltinAgents, seedCustomAgents, seedToolCatalog } from "./agentSeed.js";
import { seedInterceptDefaults } from "./interceptSeed.js";
import { trafficRoutes } from "./routes/traffic.js";
import { workspaceRoutes } from "./routes/workspace.js";
import { miscRoutes } from "./routes/misc.js";
import { findingTrafficRoutes } from "./routes/findingTraffic.js";
import { findingCaseRoutes } from "./routes/findingCases.js";
import { findingRetestRoutes } from "./routes/findingRetests.js";
import { findingActionRoutes } from "./routes/findingActions.js";
import { taskTopologyRoutes } from "./routes/taskTopology.js";
import { recoverFindingRetests } from "./db/findingRetests.js";
import { Traffic } from "./subsystems/traffic/store.js";
import { TrafficManager } from "./subsystems/traffic/manager.js";
import { EvidenceStore } from "./subsystems/evidence/store.js";
import { getOastService } from "./subsystems/oast/service.js";
import { ArchiveWorker } from "./subsystems/archive/worker.js";
import { ProxyPoolWorker } from "./subsystems/proxy/worker.js";
import { join } from "node:path";

export interface AppDeps {
  pool: Db;
  jwtKey: Uint8Array;
  // Optional pre-opened traffic store (tests inject a seeded instance). When
  // omitted an on-demand store is opened under <dataDir>/traffic on first use.
  traffic?: Traffic | null;
}

// buildApp wires the Fastify instance: logger, CORS, the Basic Auth + JWT gates,
// and route groups. Route modules land here as milestones complete. Application
// logs (logger.ts) are teed into the log sink separately from Fastify's logger.
export async function buildApp(config: AppConfig, deps: AppDeps): Promise<FastifyInstance> {
  const app = Fastify({
    logger: { level: process.env.ARTEX_X_LOG_LEVEL?.trim() || "info", base: { app: "artex-x" } },
  });

  // Expose the pool/config to handlers via decorations (typed in a later milestone).
  app.decorate("pg", deps.pool);
  app.decorate("config", config);

  await app.register(cors, { origin: true });

  // The optional Basic Auth gate is loaded once; a bad stored config disables it
  // rather than blocking startup, but is logged loudly.
  const gate = new BasicAuthGate();
  try {
    await gate.load(deps.pool, deps.jwtKey);
  } catch (err) {
    app.log.warn({ err }, "basic-auth 配置加载失败，已停用 Basic Auth 网关");
  }
  const broadcaster = new Broadcaster();
  // The chat runner is shared by the conversations surface and the finding-retest
  // start endpoint (which dispatches a retester conversation), so it is created
  // before either route group is registered.
  const chatRunner = new ChatRunner(deps.pool, config);
  // trafficManager is assigned once the lazily-opened store exists below; the
  // closure lets the engine read the live proxy env per worker execution.
  let trafficManager: TrafficManager | null = null;

  // Traffic store: injected for tests, otherwise opened lazily under
  // <dataDir>/traffic on the first traffic request so unrelated suites never
  // touch the filesystem. Only a store we own is closed on shutdown.
  const ownsTraffic = deps.traffic === undefined;
  let trafficStore: Traffic | null | undefined = deps.traffic;
  const getTraffic = (): Traffic | null => {
    if (trafficStore === undefined) {
      try {
        trafficStore = Traffic.open(join(config.dataDir, "traffic"));
      } catch (err) {
        app.log.warn({ err }, "traffic 存储初始化失败，流量接口已禁用");
        trafficStore = null;
      }
    }
    return trafficStore ?? null;
  };
  // Evidence store copies finding-cited traffic bodies into <dataDir>/evidence
  // (content-addressed blobs) so findings survive traffic deletion. It reads the
  // lazily-opened traffic store above only at bind time.
  const evidenceStore = new EvidenceStore(deps.pool, getTraffic, join(config.dataDir, "evidence"));
  const manager = new Manager({
    pool: deps.pool,
    config,
    broadcaster,
    proxyEnv: () => trafficManager?.workerEnv() ?? {},
    traffic: getTraffic,
    evidence: evidenceStore,
  });
  const oastService = getOastService(deps.pool);
  try {
    await oastService.start();
    if (oastService.enabled) app.log.info({ publicUrl: oastService.publicUrl }, "OAST callback listener started");
  } catch (err) {
    app.log.warn({ err }, "OAST callback listener 启动失败，已忽略");
  }

  // Live MITM recording proxy (mirrors server/manager.go traffic). Off unless the
  // traffic_capture setting is enabled; started at boot below when it is, and
  // toggled by PUT /api/settings (onTrafficToggle).
  trafficManager = new TrafficManager({
    dataDir: config.dataDir,
    port: config.trafficPort ?? 8788,
    getStore: getTraffic,
    log: (m) => app.log.info(m),
  });

  // Hourly evidence GC (mirrors evidence.RunGC): reaps snapshots/blobs no binding
  // references after a 24h grace period. unref() so it never holds the process
  // open; cleared on shutdown.
  const evidenceGc = setInterval(() => {
    evidenceStore.collect().catch((err) => app.log.warn({ err }, "evidence GC 失败"));
  }, 60 * 60 * 1000);
  evidenceGc.unref?.();

  // Background schedule runner (mirrors the reference time.NewTicker loop): opens
  // each enabled schedule's time window and resumes its bound tasks once per
  // window. Ticks every 20s; unref'd so it never holds the process open.
  const scheduleRunner = new ScheduleRunner(deps.pool, manager);
  scheduleRunner.start();

  // Background archive worker (mirrors the reference's deferred packaging /
  // restore / delete worker): drains the archive/restore/delete queues, snapshot-
  // ting a task to a versioned package under <dataDir>/archives and rebuilding a
  // new task on restore. Ticks every 10s; unref'd so it never holds the process open.
  const archiveWorker = new ArchiveWorker(deps.pool, config);
  archiveWorker.start();

  // Background proxy-pool supervisor (mirrors the reference's timed-rotation +
  // health-check loops): probes proxy egress on an interval and rotates the
  // active proxy on a timer or when the active one fails. Ticks every 10s.
  const proxyPoolWorker = new ProxyPoolWorker(deps.pool);
  proxyPoolWorker.start();

  // Abort every running engine on server shutdown; stop the capture proxy (so no
  // record() lands on a closed store) before releasing the traffic store.
  app.addHook("onClose", async () => {
    clearInterval(evidenceGc);
    scheduleRunner.stop();
    archiveWorker.stop();
    proxyPoolWorker.stop();
    await manager.shutdown();
    if (trafficManager) await trafficManager.stop();
    await oastService.stop();
    if (ownsTraffic && trafficStore) trafficStore.close();
  });

  // Outer gate first, then the admin JWT check.
  registerBasicAuthHook(app, gate);
  registerJwtHook(app, deps.jwtKey);

  // Durable audit for the two high-risk write entry points. This runs after the
  // response is produced, so it captures both successful and rejected attempts
  // without ever storing a password or a raw bearer token.
  app.addHook("onResponse", async (req, reply) => {
    const path = req.url.split("?")[0] ?? req.url;
    const isLogin = path === "/api/auth/login" || path === "/api/auth/change-password";
    const isTaskCreate = path === "/api/tasks" && req.method === "POST";
    if (!isLogin && !isTaskCreate) return;
    const extra = req as typeof req & { auditTaskId?: number; auditDetail?: Record<string, unknown> };
    await recordAudit(deps.pool, {
      kind: path === "/api/auth/login" ? "auth_login" : path === "/api/auth/change-password" ? "auth_change_password" : "task_create",
      method: req.method,
      path,
      statusCode: reply.statusCode,
      remoteAddr: req.ip,
      forwardedFor: headerText(req.headers["x-forwarded-for"]),
      userAgent: headerText(req.headers["user-agent"]),
      tokenFingerprint: tokenFingerprint(extractToken(req)),
      username: isLogin ? usernameFromBody(req) || "artex-x" : "artex-x",
      taskId: extra.auditTaskId ?? null,
      requestId: String(req.id),
      detail: extra.auditDetail ?? {},
    });
  });

  await app.register(healthRoutes);
  await app.register((i) => authRoutes(i, { pool: deps.pool, jwtKey: deps.jwtKey }));
  await app.register((i) => basicAuthRoutes(i, { pool: deps.pool, gate }));
  await app.register((i) => logRoutes(i, { pool: deps.pool }));
  await app.register((i) => auditRoutes(i, { pool: deps.pool }));
  await app.register((i) => workerSessionRoutes(i, { pool: deps.pool }));
  await app.register((i) => activityRoutes(i, { pool: deps.pool, broadcaster }));
  await app.register((i) =>
    settingsRoutes(i, { pool: deps.pool, onTrafficToggle: (on) => trafficManager?.setEnabled(on) ?? Promise.resolve() }),
  );
  await app.register((i) => statsRoutes(i, { pool: deps.pool, config }));
  await app.register((i) => taskRoutes(i, { pool: deps.pool, manager }));
  await app.register((i) => explorationRoutes(i, { pool: deps.pool }));
  // Finding evidence binding: list/bind/edit/reorder/preview/download traffic.
  await app.register((i) => findingTrafficRoutes(i, { pool: deps.pool, evidence: evidenceStore }));
  // Finding-case (漏洞组) read surface: detail/events, members, suggestions.
  await app.register((i) => findingCaseRoutes(i, { pool: deps.pool }));
  // Seal any retest interrupted by a previous process exit, then the finding-retest
  // surface: active status + per-finding history + start (dispatch a retester run).
  try {
    await recoverFindingRetests(deps.pool);
  } catch (err) {
    app.log.warn({ err }, "复测恢复（recoverFindingRetests）失败，已忽略");
  }
  await app.register((i) => findingRetestRoutes(i, { pool: deps.pool, config, runner: chatRunner }));
  // Finding actions: 深化(follow-up intent) / 生成报告(dispatch reporter) / 导出.
  await app.register((i) =>
    findingActionRoutes(i, { pool: deps.pool, config, runner: chatRunner, manager, broadcaster }),
  );
  // Task topology-mapping conversation (asset_mapper) + live status.
  await app.register((i) => taskTopologyRoutes(i, { pool: deps.pool, config, runner: chatRunner }));
  await app.register((i) => assetRoutes(i, { pool: deps.pool }));
  await app.register((i) => companyRoutes(i, { pool: deps.pool }));
  await app.register((i) => categoryRoutes(i, { pool: deps.pool }));
  await app.register((i) => templateRoutes(i, { pool: deps.pool }));
  await app.register((i) => taskMetaRoutes(i, { pool: deps.pool, manager, config }));
  await app.register((i) => taskScopeGoalsRoutes(i, { pool: deps.pool }));
  await app.register((i) => taskAssetsRoutes(i, { pool: deps.pool }));
  await app.register((i) => taskTargetsRoutes(i, { pool: deps.pool, traffic: getTraffic }));
  await app.register((i) => taskBlackboardRoutes(i, { pool: deps.pool }));
  await app.register((i) => taskDiscoveriesRoutes(i, { pool: deps.pool, manager }));
  await app.register((i) => taskFilesRoutes(i, { pool: deps.pool, config }));
  await app.register((i) => scheduleRoutes(i, { pool: deps.pool, manager }));
  await app.register((i) => archiveRoutes(i, { pool: deps.pool }));

  // Runtime-managed LLM tables (llm_records + llm_usage) then the LLM surface.
  await ensureLlmTables(deps.pool);
  await app.register((i) => llmRoutes(i, { pool: deps.pool }));

  // Built-in agents/prompt-vars seed (idempotent), the system tool catalog + the
  // reference's three custom feature agents, then the agents/tools/commands
  // management surface. These seeds make /system/tools and /system/agents match
  // the reference catalog exactly.
  await seedBuiltinAgents(deps.pool);
  await seedToolCatalog(deps.pool);
  await seedCustomAgents(deps.pool);
  // Built-in safety intercept rules + asset blocklist + shipped-skill visibility
  // (ported from db/db.go seedBuiltins). Must run after agents exist so the skill
  // visibility binding resolves agent keys.
  await seedInterceptDefaults(deps.pool);
  await app.register((i) => agentRoutes(i, { pool: deps.pool }));
  await app.register((i) => toolRoutes(i, { pool: deps.pool }));
  await app.register((i) => commandRoutes(i, { pool: deps.pool }));
  await app.register((i) => notifyRoutes(i, { pool: deps.pool }));
  await app.register((i) => skillsRoutes(i, { pool: deps.pool, config }));
  await app.register((i) => mcpRoutes(i, { pool: deps.pool, gate }));
  await app.register((i) => mcpServerRoutes(i, { pool: deps.pool, manager }));

  // Tool-call intercept rules, asset blocklists, and the ask-approval queue.
  await app.register((i) => interceptRoutes(i, { pool: deps.pool }));
  await app.register((i) => egressApprovalRoutes(i, { pool: deps.pool }));
  await app.register((i) => honeypotFlagRoutes(i, { pool: deps.pool }));

  // Small odds-and-ends: /api/gc, /api/audit, /api/active.
  await app.register((i) => miscRoutes(i, { pool: deps.pool, manager }));

  // Task/asset intelligence reads, credential retry + traffic detail, and live
  // system resource metrics.
  await app.register((i) => intelligenceRoutes(i, { pool: deps.pool, traffic: getTraffic }));
  await app.register((i) => systemRoutes(i, { dataDir: config.dataDir }));

  // ScopeSentry asset-sync status (unconfigured stub).
  await app.register((i) => syncRoutes(i, { pool: deps.pool }));

  // Deliverable Markdown report (GET /api/report).
  await app.register((i) => reportRoutes(i, { pool: deps.pool }));

  // Web-search connectivity test (POST /api/settings/web-search/test).
  await app.register((i) => webSearchRoutes(i, { pool: deps.pool }));

  // Request repeater (crafted HTTP send + raw response preview).
  await app.register((i) => repeaterRoutes(i));

  // Proxy-pool management (settings-backed; rotation/health loops deferred).
  await app.register((i) => proxyPoolRoutes(i, { pool: deps.pool }));

  // Self-update network settings.
  await app.register((i) => updateRoutes(i, { pool: deps.pool }));

  // Recorded traffic: list / hosts / exchange / blob / delete (MITM capture
  // deferred; the store is opened lazily on the first traffic request).
  await app.register((i) => trafficRoutes(i, { pool: deps.pool, traffic: getTraffic }));

  // Chat attachments use multipart; register the parser globally (per-file cap
  // matches the reference's 128 MiB) then mount the conversations surface.
  await app.register(multipart, { limits: { fileSize: 128 * 1024 * 1024 } });

  // Global workspace file manager (list/read/write/mkdir/delete/download/preview/
  // upload); upload needs the multipart parser above.
  await app.register((i) => workspaceRoutes(i, { config, pool: deps.pool }));

  await app.register((i) => chatRoutes(i, { pool: deps.pool, config, runner: chatRunner, broadcaster }));

  // Start the capture proxy at boot when traffic_capture was already on, so a
  // restart resumes recording without waiting for a settings PUT.
  try {
    if (trafficManager && (await getBool(deps.pool, "traffic_capture", false))) await trafficManager.start();
  } catch (err) {
    app.log.warn({ err }, "流量捕获状态读取失败，录制代理未启动");
  }

  // Reattach tasks that were running when the previous process exited. The
  // database is the checkpoint: open/running intents, facts, findings and assets
  // survive; Engine.run() resets only orphaned 'running' intents and reclaims them.
  // Tests disable this via NODE_ENV/VITEST; ARTEX_X_AUTO_RESUME=0 is an escape hatch.
  if (process.env.ARTEX_X_AUTO_RESUME !== "0" && process.env.NODE_ENV !== "test" && !process.env.VITEST) {
    void manager
      .resumeInterruptedTasks()
      .then((n) => {
        if (n > 0) app.log.info({ resumed: n }, "已恢复上次运行中的任务");
      })
      .catch((err) => app.log.warn({ err }, "恢复运行中任务失败"));
  }

  return app;
}
