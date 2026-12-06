import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import {
  agentBindingCounts,
  agentSkillNames,
  agentVisible,
  createAgent,
  currentPrompt,
  deleteAgent,
  getAgentByKey,
  listAgents,
  listPromptVersions,
  promptVars,
  removeAgentFromToolBindings,
  resourceAgents,
  resetPromptToDefault,
  savePrompt,
  seedPromptIfEmpty,
  setAgentInteractiveShell,
  setAgentLLMProfile,
  setAgentMaxTurns,
  setAgentRunSeconds,
  setAgentSkillVisibility,
  setAgentTaskTimeoutWrapup,
  setAgentTriggerBehavior,
  setAgentVisibilityKind,
  setAgentWrapupMaxTurns,
  setAgentWrapupPrompt,
  setAgentWebSearch,
  skillAgents,
  toggleSkillVisibility,
  toggleVisibility,
  updateAgentMeta,
  type Agent,
  type PromptVar,
} from "../db/agents.js";
import {
  createTrigger,
  deleteTrigger,
  deleteTriggersForAgent,
  listTriggersFor,
  updateTrigger,
  type AgentTrigger,
  type AgentTriggerInput,
} from "../db/triggers.js";
import { getLlmProfile, listLlmProfiles } from "../db/llm.js";
import { DEFAULT_ASSISTANT_PROMPT, builtinPromptSeeds, taskTimeoutWrapupDefault, wrapupDefault, wrapupTurnsDefault } from "../agent/defaults.js";
import { writeErr, writeJSON } from "../http.js";

// Agents subsystem REST (mirrors server/server_mgmt.go agent/prompt/wrapup/vars/
// visibility handlers + server/triggers.go). Preset built-in agents are seeded at
// startup; custom agents are role 'assistant'. Prompt edits are versioned; the
// wrap-up body and turn budget are admin-editable per agent.

export interface AgentRoutesDeps {
  pool: Db;
}

const AGENT_KEY_RE = /^[a-z][a-z0-9_]*$/;

function pathInt(v: string | undefined): number | null {
  const n = Number.parseInt(v ?? "", 10);
  return Number.isFinite(n) ? n : null;
}

function keyParam(req: FastifyRequest): string {
  return (req.params as { key?: string }).key ?? "";
}

// Universal runtime vars available to every agent, appended to each catalog.
const GLOBAL_VARS: PromptVar[] = [
  { name: "Now", description: "服务端当前时间（每次运行实时刷新；可与固定起始时间相减判断已用时长）", example: "2026-08-11 14:30:00 CST", source: "runtime" },
  { name: "DataDir", description: "服务端数据根目录（所有任务/会话产物的根；各 agent 实际写盘在其下的子目录，如 <DataDir>/<taskID>）", example: "/app/data", source: "runtime" },
];

function withGlobalVars(vars: PromptVar[]): PromptVar[] {
  const names = new Set(GLOBAL_VARS.map((g) => g.name));
  const out = vars.filter((v) => !names.has(v.name));
  return [...out, ...GLOBAL_VARS];
}

const TMPL_TOKEN = /\{\{\s*\.?([A-Za-z_][A-Za-z0-9_]*)\s*\}\}/g;

/** Distinct top-level variable names referenced by a {{.Name}} template. */
function templateFields(tmpl: string): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const m of tmpl.matchAll(TMPL_TOKEN)) {
    const name = m[1];
    if (name && !seen.has(name)) {
      seen.add(name);
      out.push(name);
    }
  }
  return out;
}

/** Returns "" when every referenced variable is in the catalog, else an error message. */
function validateTemplate(tmpl: string, catalog: PromptVar[]): string {
  const allowed = new Set(catalog.map((v) => v.name));
  for (const name of templateFields(tmpl)) {
    if (!allowed.has(name)) return "变量 {{." + name + "}} 不在该 agent 允许列表";
  }
  return "";
}

/** Renders {{.Name}} tokens with catalog example values (sample overrides). */
function renderPrompt(tmpl: string, catalog: PromptVar[], sample: Record<string, string>): string {
  const data: Record<string, string> = {};
  for (const v of catalog) data[v.name] = v.example;
  for (const [k, val] of Object.entries(sample ?? {})) data[k] = String(val);
  return tmpl.replace(TMPL_TOKEN, (m, key: string) => (key in data ? data[key]! : m));
}

function agentDTO(a: Agent, counts?: { mcp: number; skill: number; tools: number }): Record<string, unknown> {
  return {
    id: String(a.id),
    key: a.key,
    name: a.name,
    description: a.description,
    role: a.role,
    builtin: a.builtin,
    enabled: a.enabled,
    max_turns: a.maxTurns,
    run_seconds: a.runSeconds,
    web_search: a.webSearch,
    interactive_shell: a.interactiveShell,
    llm_profile_id: a.llmProfileId,
    trigger_run_mode: a.triggerRunMode,
    trigger_merge_mode: a.triggerMergeMode,
    trigger_max_parallel: a.triggerMaxParallel,
    mcp_count: counts?.mcp ?? 0,
    skill_count: counts?.skill ?? 0,
    tool_count: counts?.tools ?? 0,
  };
}

function triggerDTO(t: AgentTrigger): Record<string, unknown> {
  const dto: Record<string, unknown> = {
    id: t.id,
    agent_key: t.agentKey,
    enabled: t.enabled,
    interval_sec: t.intervalSec,
    on_finding: t.onFinding,
    on_goal_met: t.onGoalMet,
    on_task_timeout: t.onTaskTimeout,
    on_tool_call: t.onToolCall,
    on_task_create: t.onTaskCreate,
    interval_message: t.intervalMessage,
    finding_message: t.findingMessage,
    goal_message: t.goalMessage,
    task_timeout_message: t.taskTimeoutMessage,
    tool_call_message: t.toolCallMessage,
    task_create_message: t.taskCreateMessage,
    tool_names: t.toolNames,
  };
  if (t.lastFire) dto.last_fire = t.lastFire.toISOString();
  return dto;
}

interface TriggerReq {
  enabled: boolean;
  interval_sec: number;
  on_finding: boolean;
  on_goal_met: boolean;
  on_task_timeout: boolean;
  on_tool_call: boolean;
  on_task_create: boolean;
  interval_message: string;
  finding_message: string;
  goal_message: string;
  task_timeout_message: string;
  tool_call_message: string;
  task_create_message: string;
  tool_names: string[];
}

function parseTriggerReq(b: Record<string, unknown>): TriggerReq {
  const bool = (v: unknown): boolean => !!v;
  const str = (v: unknown): string => (v === undefined || v === null ? "" : String(v));
  const int = (v: unknown): number => {
    const n = typeof v === "number" ? v : Number(v);
    return Number.isFinite(n) ? Math.trunc(n) : 0;
  };
  const names = Array.isArray(b.tool_names) ? b.tool_names.map((x) => String(x)) : [];
  return {
    enabled: bool(b.enabled),
    interval_sec: int(b.interval_sec),
    on_finding: bool(b.on_finding),
    on_goal_met: bool(b.on_goal_met),
    on_task_timeout: bool(b.on_task_timeout),
    on_tool_call: bool(b.on_tool_call),
    on_task_create: bool(b.on_task_create),
    interval_message: str(b.interval_message),
    finding_message: str(b.finding_message),
    goal_message: str(b.goal_message),
    task_timeout_message: str(b.task_timeout_message),
    tool_call_message: str(b.tool_call_message),
    task_create_message: str(b.task_create_message),
    tool_names: names,
  };
}

function validateTriggerReq(r: TriggerReq): string {
  const any =
    r.interval_sec !== 0 || r.on_finding || r.on_goal_met || r.on_task_timeout || r.on_tool_call || r.on_task_create;
  if (!any) return "至少选择一种触发条件(定时/发现finding/目标达成/任务超时/工具调用/任务创建)";
  if (r.on_tool_call && r.tool_names.length === 0) return "工具调用触发至少选择一个工具";
  return "";
}

function triggerInput(agentKey: string, r: TriggerReq): AgentTriggerInput {
  return {
    agentKey,
    enabled: r.enabled,
    intervalSec: r.interval_sec < 0 ? 0 : r.interval_sec,
    onFinding: r.on_finding,
    onGoalMet: r.on_goal_met,
    onTaskTimeout: r.on_task_timeout,
    onToolCall: r.on_tool_call,
    onTaskCreate: r.on_task_create,
    intervalMessage: r.interval_message,
    findingMessage: r.finding_message,
    goalMessage: r.goal_message,
    taskTimeoutMessage: r.task_timeout_message,
    toolCallMessage: r.tool_call_message,
    taskCreateMessage: r.task_create_message,
    toolNames: r.tool_names,
  };
}

function parseAgentId(v: unknown): number {
  if (typeof v === "number") return Math.trunc(v);
  const n = Number.parseInt(String(v ?? ""), 10);
  return Number.isFinite(n) ? n : 0;
}

function idStrings(ids: number[]): string[] {
  return ids.map((n) => String(n));
}

export function agentRoutes(app: FastifyInstance, deps: AgentRoutesDeps): void {
  const { pool } = deps;

  async function agentByKey(req: FastifyRequest, reply: FastifyReply): Promise<Agent | null> {
    const a = await getAgentByKey(pool, keyParam(req));
    if (!a) {
      writeErr(reply, 404, "agent not found");
      return null;
    }
    return a;
  }

  // --- list / create / meta ---

  app.get("/api/agents", async (_req: FastifyRequest, reply: FastifyReply) => {
    const agents = await listAgents(pool);
    const counts = await agentBindingCounts(pool);
    return writeJSON(reply, 200, {
      agents: agents.map((a) =>
        agentDTO(a, {
          mcp: counts.mcp.get(a.id) ?? 0,
          skill: counts.skill.get(a.id) ?? 0,
          tools: counts.tools.get(a.key) ?? 0,
        }),
      ),
    });
  });

  app.post("/api/agents", async (req: FastifyRequest, reply: FastifyReply) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const key = String(b.key ?? "").trim();
    const name = String(b.name ?? "").trim();
    const description = String(b.description ?? "");
    if (!AGENT_KEY_RE.test(key)) return writeErr(reply, 400, "key 需小写字母开头，仅含小写字母/数字/下划线");
    if (name === "") return writeErr(reply, 400, "名称不能为空");
    if (await getAgentByKey(pool, key)) return writeErr(reply, 409, "该 key 已存在");
    let a: Agent;
    try {
      a = await createAgent(pool, key, name, description);
    } catch {
      return writeErr(reply, 500, "创建 agent 失败");
    }
    try {
      await seedPromptIfEmpty(pool, a.id, DEFAULT_ASSISTANT_PROMPT);
    } catch {
      // best-effort starter prompt
    }
    return writeJSON(reply, 200, agentDTO(a));
  });

  app.patch("/api/agents/:key", async (req: FastifyRequest, reply: FastifyReply) => {
    const a = await agentByKey(req, reply);
    if (!a) return;
    if (a.builtin) return writeErr(reply, 400, "内置 agent 不可修改名称/描述");
    const b = (req.body ?? {}) as Record<string, unknown>;
    const name = String(b.name ?? "").trim();
    if (name === "") return writeErr(reply, 400, "名称不能为空");
    await updateAgentMeta(pool, a.key, name, String(b.description ?? ""));
    return writeJSON(reply, 200, { ok: true });
  });

  app.delete("/api/agents/:key", async (req: FastifyRequest, reply: FastifyReply) => {
    const a = await agentByKey(req, reply);
    if (!a) return;
    if (a.builtin) return writeErr(reply, 400, "内置 agent 不可删除");
    await deleteAgent(pool, a.key);
    try {
      await removeAgentFromToolBindings(pool, a.key);
    } catch {
      // best-effort
    }
    try {
      await deleteTriggersForAgent(pool, a.key);
    } catch {
      // best-effort
    }
    return writeJSON(reply, 200, { deleted: a.key });
  });

  // --- config (partial patch) ---

  app.put("/api/agents/:key/config", async (req: FastifyRequest, reply: FastifyReply) => {
    const a = await agentByKey(req, reply);
    if (!a) return;
    const b = (req.body ?? {}) as Record<string, unknown>;

    if ("llm_profile_id" in b) {
      const raw = b.llm_profile_id;
      if (raw !== null && raw !== undefined) {
        const pid = parseAgentId(raw);
        const prof = pid > 0 ? await getLlmProfile(pool, pid) : null;
        if (!prof) return writeErr(reply, 400, "指定的 LLM 配置不存在或无效");
        if (prof.format === "jev") return writeErr(reply, 400, "jev 档案仅用于判定");
        await setAgentLLMProfile(pool, a.key, pid);
      } else {
        await setAgentLLMProfile(pool, a.key, null);
      }
    }
    if (b.max_turns !== undefined) {
      const mt = Number(b.max_turns);
      await setAgentMaxTurns(pool, a.key, Number.isFinite(mt) ? mt : 0);
    }
    if (b.run_seconds !== undefined) {
      const rs = Number(b.run_seconds);
      await setAgentRunSeconds(pool, a.key, Number.isFinite(rs) ? rs : 0);
    }
    if (b.web_search !== undefined) await setAgentWebSearch(pool, a.key, !!b.web_search);
    if (b.interactive_shell !== undefined) await setAgentInteractiveShell(pool, a.key, !!b.interactive_shell);

    if (b.trigger_run_mode !== undefined || b.trigger_merge_mode !== undefined || b.trigger_max_parallel !== undefined) {
      const runMode = b.trigger_run_mode !== undefined ? String(b.trigger_run_mode) : a.triggerRunMode;
      const mergeMode = b.trigger_merge_mode !== undefined ? String(b.trigger_merge_mode) : a.triggerMergeMode;
      const maxPar = b.trigger_max_parallel !== undefined ? Number(b.trigger_max_parallel) || 0 : a.triggerMaxParallel;
      await setAgentTriggerBehavior(pool, a.key, runMode, mergeMode, maxPar);
    }

    const resp: Record<string, unknown> = { ok: true };
    if (b.max_turns !== undefined) resp.max_turns = Number(b.max_turns);
    if (b.run_seconds !== undefined) resp.run_seconds = Number(b.run_seconds);
    return writeJSON(reply, 200, resp);
  });

  // --- composite get ---

  app.get("/api/agents/:key", async (req: FastifyRequest, reply: FastifyReply) => {
    const a = await agentByKey(req, reply);
    if (!a) return;
    const cur = await currentPrompt(pool, a.id);
    const vars = withGlobalVars(await promptVars(pool, a.id));
    const versions = (await listPromptVersions(pool, a.id)).map((v) => {
      const dto: Record<string, unknown> = { version: v.version, template_text: v.templateText, ts: v.ts.toISOString() };
      if (v.note) dto.note = v.note;
      return dto;
    });
    const mcp = await agentVisible(pool, a.id, "mcp");
    const sk = await agentSkillNames(pool, a.id);

    const profs = (await listLlmProfiles(pool)).filter((p) => p.format !== "jev");
    const llmProfiles = profs.map((p) => ({ id: p.id, name: p.name, model: p.model, is_default: p.isDefault }));

    return writeJSON(reply, 200, {
      agent: agentDTO(a),
      prompt: cur,
      variables: vars,
      versions,
      visibility: { mcp, skill: sk },
      llm_profiles: llmProfiles,
      wrapup_prompt: a.wrapupPrompt,
      wrapup_default: wrapupDefault(a.key),
      wrapup_max_turns: a.wrapupMaxTurns,
      wrapup_max_turns_default: wrapupTurnsDefault(a.key),
      task_timeout_wrapup_supported: taskTimeoutWrapupDefault(a.key) !== "",
      task_timeout_wrapup_prompt: a.taskTimeoutWrapupPrompt,
      task_timeout_wrapup_default: taskTimeoutWrapupDefault(a.key),
      task_timeout_wrapup_max_turns: a.taskTimeoutWrapupMaxTurns,
      task_timeout_wrapup_max_turns_default: wrapupTurnsDefault(a.key),
    });
  });

  // --- prompt versions ---

  app.put("/api/agents/:key/prompt", async (req: FastifyRequest, reply: FastifyReply) => {
    const a = await agentByKey(req, reply);
    if (!a) return;
    const b = (req.body ?? {}) as Record<string, unknown>;
    const template = String(b.template ?? "");
    const note = String(b.note ?? "");
    const bad = validateTemplate(template, withGlobalVars(await promptVars(pool, a.id)));
    if (bad) return writeErr(reply, 400, bad);
    const version = await savePrompt(pool, a.id, template, note, "ui");
    return writeJSON(reply, 200, { version });
  });

  app.post("/api/agents/:key/prompt/reset", async (req: FastifyRequest, reply: FastifyReply) => {
    const a = await agentByKey(req, reply);
    if (!a) return;
    const tmpl = builtinPromptSeeds()[a.key];
    if (!tmpl) return writeErr(reply, 400, "该 agent 无内置默认提示词，无法恢复");
    const version = await resetPromptToDefault(pool, a.id, tmpl);
    return writeJSON(reply, 200, { version });
  });

  app.get("/api/agents/:key/prompts", async (req: FastifyRequest, reply: FastifyReply) => {
    const a = await agentByKey(req, reply);
    if (!a) return;
    const versions = (await listPromptVersions(pool, a.id)).map((v) => {
      const dto: Record<string, unknown> = { version: v.version, template_text: v.templateText, ts: v.ts.toISOString() };
      if (v.note) dto.note = v.note;
      return dto;
    });
    return writeJSON(reply, 200, { versions });
  });

  app.get("/api/agents/:key/variables", async (req: FastifyRequest, reply: FastifyReply) => {
    const a = await agentByKey(req, reply);
    if (!a) return;
    return writeJSON(reply, 200, { variables: withGlobalVars(await promptVars(pool, a.id)) });
  });

  app.post("/api/agents/:key/prompt/preview", async (req: FastifyRequest, reply: FastifyReply) => {
    const a = await agentByKey(req, reply);
    if (!a) return;
    const b = (req.body ?? {}) as Record<string, unknown>;
    let template = String(b.template ?? "");
    if (template === "") template = await currentPrompt(pool, a.id);
    const sample = (b.sample && typeof b.sample === "object" ? b.sample : {}) as Record<string, string>;
    try {
      const rendered = renderPrompt(template, withGlobalVars(await promptVars(pool, a.id)), sample);
      return writeJSON(reply, 200, { rendered });
    } catch (err) {
      return writeJSON(reply, 200, { rendered: "", error: err instanceof Error ? err.message : String(err) });
    }
  });

  // --- wrap-up prompts ---

  app.put("/api/agents/:key/wrapup", async (req: FastifyRequest, reply: FastifyReply) => {
    const a = await agentByKey(req, reply);
    if (!a) return;
    const b = (req.body ?? {}) as Record<string, unknown>;
    await setAgentWrapupPrompt(pool, a.key, String(b.prompt ?? ""));
    if (b.max_turns !== undefined) {
      const n = Number(b.max_turns);
      await setAgentWrapupMaxTurns(pool, a.key, Number.isFinite(n) && n > 0 ? Math.trunc(n) : 0);
    }
    return writeJSON(reply, 200, { ok: true });
  });

  app.post("/api/agents/:key/wrapup/reset", async (req: FastifyRequest, reply: FastifyReply) => {
    const a = await agentByKey(req, reply);
    if (!a) return;
    await setAgentWrapupPrompt(pool, a.key, "");
    await setAgentWrapupMaxTurns(pool, a.key, 0);
    return writeJSON(reply, 200, { ok: true, wrapup_default: wrapupDefault(a.key), wrapup_max_turns_default: wrapupTurnsDefault(a.key) });
  });

  app.put("/api/agents/:key/wrapup/task-timeout", async (req: FastifyRequest, reply: FastifyReply) => {
    const a = await agentByKey(req, reply);
    if (!a) return;
    const b = (req.body ?? {}) as Record<string, unknown>;
    let turns = a.taskTimeoutWrapupMaxTurns;
    if (b.max_turns !== undefined) {
      const n = Number(b.max_turns);
      turns = Number.isFinite(n) && n > 0 ? Math.trunc(n) : 0;
    }
    await setAgentTaskTimeoutWrapup(pool, a.key, String(b.prompt ?? ""), turns);
    return writeJSON(reply, 200, { ok: true });
  });

  app.post("/api/agents/:key/wrapup/task-timeout/reset", async (req: FastifyRequest, reply: FastifyReply) => {
    const a = await agentByKey(req, reply);
    if (!a) return;
    await setAgentTaskTimeoutWrapup(pool, a.key, "", 0);
    return writeJSON(reply, 200, {
      ok: true,
      task_timeout_wrapup_default: taskTimeoutWrapupDefault(a.key),
      task_timeout_wrapup_max_turns_default: wrapupTurnsDefault(a.key),
    });
  });

  // --- visibility (agent side) ---

  app.get("/api/agents/:key/visibility", async (req: FastifyRequest, reply: FastifyReply) => {
    const a = await agentByKey(req, reply);
    if (!a) return;
    const mcp = await agentVisible(pool, a.id, "mcp");
    const skill = await agentSkillNames(pool, a.id);
    return writeJSON(reply, 200, { mcp, skill });
  });

  app.put("/api/agents/:key/visibility", async (req: FastifyRequest, reply: FastifyReply) => {
    const a = await agentByKey(req, reply);
    if (!a) return;
    const b = (req.body ?? {}) as Record<string, unknown>;
    const mcp = Array.isArray(b.mcp) ? b.mcp.map((x) => parseAgentId(x)).filter((n) => n > 0) : [];
    const skill = Array.isArray(b.skill) ? b.skill.map((x) => String(x)) : [];
    await setAgentVisibilityKind(pool, a.id, "mcp", mcp);
    await setAgentSkillVisibility(pool, a.id, skill);
    return writeJSON(reply, 200, { ok: true });
  });

  // --- triggers ---

  app.get("/api/agents/:key/triggers", async (req: FastifyRequest, reply: FastifyReply) => {
    const a = await agentByKey(req, reply);
    if (!a) return;
    const triggers = (await listTriggersFor(pool, a.key)).map(triggerDTO);
    return writeJSON(reply, 200, { triggers });
  });

  app.post("/api/agents/:key/triggers", async (req: FastifyRequest, reply: FastifyReply) => {
    const a = await agentByKey(req, reply);
    if (!a) return;
    if (a.builtin) return writeErr(reply, 400, "触发器仅支持自定义 agent");
    const r = parseTriggerReq((req.body ?? {}) as Record<string, unknown>);
    const msg = validateTriggerReq(r);
    if (msg) return writeErr(reply, 400, msg);
    const t = await createTrigger(pool, triggerInput(a.key, r));
    return writeJSON(reply, 200, triggerDTO(t));
  });

  app.patch("/api/triggers/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = pathInt((req.params as { id?: string }).id);
    if (id === null || id <= 0) return writeErr(reply, 400, "bad trigger id");
    const r = parseTriggerReq((req.body ?? {}) as Record<string, unknown>);
    const msg = validateTriggerReq(r);
    if (msg) return writeErr(reply, 400, msg);
    await updateTrigger(pool, id, triggerInput("", r));
    return writeJSON(reply, 200, { ok: true });
  });

  app.delete("/api/triggers/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const id = pathInt((req.params as { id?: string }).id);
    if (id === null || id <= 0) return writeErr(reply, 400, "bad trigger id");
    await deleteTrigger(pool, id);
    return writeJSON(reply, 200, { deleted: id });
  });

  // --- resource-side visibility (mcp/skill) ---

  app.get("/api/visibility/:kind/:id", async (req: FastifyRequest, reply: FastifyReply) => {
    const p = req.params as { kind?: string; id?: string };
    const id = pathInt(p.id);
    if (id === null || id <= 0) return writeErr(reply, 400, "bad id");
    const agents = await resourceAgents(pool, p.kind ?? "", id);
    return writeJSON(reply, 200, { agents: idStrings(agents) });
  });

  app.post("/api/visibility/toggle", async (req: FastifyRequest, reply: FastifyReply) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const agentId = parseAgentId(b.agent_id);
    const kind = String(b.kind ?? "");
    const resourceId = parseAgentId(b.resource_id);
    await toggleVisibility(pool, agentId, kind, resourceId, !!b.visible);
    return writeJSON(reply, 200, { ok: true });
  });

  app.get("/api/visibility/skill/:name", async (req: FastifyRequest, reply: FastifyReply) => {
    const name = (req.params as { name?: string }).name ?? "";
    const agents = await skillAgents(pool, name);
    return writeJSON(reply, 200, { agents: idStrings(agents) });
  });

  app.post("/api/visibility/skill/toggle", async (req: FastifyRequest, reply: FastifyReply) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const agentId = parseAgentId(b.agent_id);
    const skillName = String(b.skill_name ?? "");
    await toggleSkillVisibility(pool, agentId, skillName, !!b.visible);
    return writeJSON(reply, 200, { ok: true });
  });
}
