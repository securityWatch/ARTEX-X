import type { Pool } from "pg";
import { exec, query, queryOne, toNum, withTx } from "./query.js";

// Agents subsystem repository (mirrors db/config.go agents/prompts/vars/visibility
// sections). A row carries runtime budgets, per-agent LLM binding, wrap-up text,
// trigger behavior, and points at its current prompt version. Preset built-in
// agents are seeded elsewhere (agentSeed.ts); this module is pure data access.

export interface Agent {
  id: number;
  key: string;
  name: string;
  description: string;
  role: string; // goals | main | planner | worker | assistant
  builtin: boolean;
  enabled: boolean;
  llmProfileId: number | null;
  maxTurns: number;
  runSeconds: number;
  webSearch: boolean;
  interactiveShell: boolean;
  wrapupPrompt: string;
  wrapupMaxTurns: number;
  taskTimeoutWrapupPrompt: string;
  taskTimeoutWrapupMaxTurns: number;
  triggerRunMode: string; // serial | parallel
  triggerMergeMode: string; // by_task | all | none
  triggerMaxParallel: number;
}

interface AgentRow {
  id: string;
  key: string;
  name: string;
  description: string | null;
  role: string;
  builtin: boolean;
  enabled: boolean;
  llm_profile_id: string | null;
  max_turns: number | null;
  run_seconds: number | null;
  web_search: boolean | null;
  interactive_shell: boolean | null;
  wrapup_prompt: string | null;
  wrapup_max_turns: number | null;
  task_timeout_wrapup_prompt: string | null;
  task_timeout_wrapup_max_turns: number | null;
  trigger_run_mode: string | null;
  trigger_merge_mode: string | null;
  trigger_max_parallel: number | null;
}

const AGENT_COLS = `id,key,name,COALESCE(description,'') AS description,role,builtin,enabled,
  COALESCE(max_turns,0) AS max_turns,COALESCE(run_seconds,600) AS run_seconds,
  COALESCE(web_search,false) AS web_search,COALESCE(interactive_shell,false) AS interactive_shell,
  COALESCE(wrapup_prompt,'') AS wrapup_prompt,COALESCE(wrapup_max_turns,0) AS wrapup_max_turns,
  COALESCE(task_timeout_wrapup_prompt,'') AS task_timeout_wrapup_prompt,
  COALESCE(task_timeout_wrapup_max_turns,0) AS task_timeout_wrapup_max_turns,
  COALESCE(trigger_run_mode,'serial') AS trigger_run_mode,
  COALESCE(trigger_merge_mode,'all') AS trigger_merge_mode,
  COALESCE(trigger_max_parallel,5) AS trigger_max_parallel,
  llm_profile_id`;

function mapAgent(r: AgentRow): Agent {
  return {
    id: toNum(r.id),
    key: r.key,
    name: r.name,
    description: r.description ?? "",
    role: r.role,
    builtin: r.builtin,
    enabled: r.enabled,
    llmProfileId: r.llm_profile_id === null ? null : toNum(r.llm_profile_id),
    maxTurns: r.max_turns ?? 0,
    runSeconds: r.run_seconds ?? 600,
    webSearch: r.web_search ?? false,
    interactiveShell: r.interactive_shell ?? false,
    wrapupPrompt: r.wrapup_prompt ?? "",
    wrapupMaxTurns: r.wrapup_max_turns ?? 0,
    taskTimeoutWrapupPrompt: r.task_timeout_wrapup_prompt ?? "",
    taskTimeoutWrapupMaxTurns: r.task_timeout_wrapup_max_turns ?? 0,
    triggerRunMode: r.trigger_run_mode ?? "serial",
    triggerMergeMode: r.trigger_merge_mode ?? "all",
    triggerMaxParallel: r.trigger_max_parallel ?? 5,
  };
}

export async function listAgents(pool: Pool): Promise<Agent[]> {
  const rows = await query<AgentRow>(pool, `SELECT ${AGENT_COLS} FROM agents ORDER BY id`);
  return rows.map(mapAgent);
}

export async function getAgentByKey(pool: Pool, key: string): Promise<Agent | null> {
  const row = await queryOne<AgentRow>(pool, `SELECT ${AGENT_COLS} FROM agents WHERE key=$1`, [key]);
  return row ? mapAgent(row) : null;
}

export async function getAgentById(pool: Pool, id: number): Promise<Agent | null> {
  const row = await queryOne<AgentRow>(pool, `SELECT ${AGENT_COLS} FROM agents WHERE id=$1`, [id]);
  return row ? mapAgent(row) : null;
}

/** Inserts a custom (builtin=false, role='assistant') agent and returns the row. */
export async function createAgent(pool: Pool, key: string, name: string, description: string): Promise<Agent> {
  const row = await queryOne<AgentRow>(
    pool,
    `INSERT INTO agents(key, name, description, role, builtin, enabled)
     VALUES ($1, $2, NULLIF($3,''), 'assistant', false, true)
     RETURNING ${AGENT_COLS}`,
    [key, name, description],
  );
  if (!row) throw new Error("createAgent: insert returned no row");
  return mapAgent(row);
}

/** Updates a custom agent's display name + description (builtin rows are left untouched). */
export async function updateAgentMeta(pool: Pool, key: string, name: string, description: string): Promise<void> {
  await exec(pool, `UPDATE agents SET name=$2, description=NULLIF($3,'') WHERE key=$1 AND builtin=false`, [key, name, description]);
}

/** Removes a custom agent (builtin protected). Prompts/vars/visibility cascade via FK. */
export async function deleteAgent(pool: Pool, key: string): Promise<void> {
  await exec(pool, `DELETE FROM agents WHERE key=$1 AND builtin=false`, [key]);
}

export async function setAgentMaxTurns(pool: Pool, key: string, maxTurns: number): Promise<void> {
  const v = maxTurns < 0 ? 0 : maxTurns;
  await exec(pool, `UPDATE agents SET max_turns=$1 WHERE key=$2`, [v, key]);
}

export async function setAgentRunSeconds(pool: Pool, key: string, runSecs: number): Promise<void> {
  const v = runSecs < 0 ? 0 : runSecs;
  await exec(pool, `UPDATE agents SET run_seconds=$1 WHERE key=$2`, [v, key]);
}

export async function setAgentWebSearch(pool: Pool, key: string, on: boolean): Promise<void> {
  await exec(pool, `UPDATE agents SET web_search=$1 WHERE key=$2`, [on, key]);
}

export async function setAgentInteractiveShell(pool: Pool, key: string, on: boolean): Promise<void> {
  await exec(pool, `UPDATE agents SET interactive_shell=$1 WHERE key=$2`, [on, key]);
}

export async function setAgentWrapupPrompt(pool: Pool, key: string, prompt: string): Promise<void> {
  await exec(pool, `UPDATE agents SET wrapup_prompt=$1 WHERE key=$2`, [prompt, key]);
}

export async function setAgentWrapupMaxTurns(pool: Pool, key: string, n: number): Promise<void> {
  await exec(pool, `UPDATE agents SET wrapup_max_turns=$1 WHERE key=$2`, [n, key]);
}

export async function setAgentTaskTimeoutWrapup(pool: Pool, key: string, prompt: string, maxTurns: number): Promise<void> {
  await exec(
    pool,
    `UPDATE agents SET task_timeout_wrapup_prompt=$1, task_timeout_wrapup_max_turns=$2 WHERE key=$3`,
    [prompt, maxTurns, key],
  );
}

/** Sets an agent's trigger post-processing strategy (enums whitelisted; bad values fall back). */
export async function setAgentTriggerBehavior(
  pool: Pool,
  key: string,
  runMode: string,
  mergeMode: string,
  maxParallel: number,
): Promise<void> {
  const rm = runMode === "parallel" ? "parallel" : "serial";
  const mm = mergeMode === "by_task" || mergeMode === "all" || mergeMode === "none" ? mergeMode : "by_task";
  const mp = maxParallel < 0 ? 0 : maxParallel;
  await exec(
    pool,
    `UPDATE agents SET trigger_run_mode=$1, trigger_merge_mode=$2, trigger_max_parallel=$3 WHERE key=$4`,
    [rm, mm, mp, key],
  );
}

/** Binds an agent to a specific LLM profile (id != null) or clears it (id == null). */
export async function setAgentLLMProfile(pool: Pool, key: string, id: number | null): Promise<void> {
  await exec(pool, `UPDATE agents SET llm_profile_id=$1 WHERE key=$2`, [id, key]);
}

// --- prompt versions -------------------------------------------------------

export interface PromptVar {
  name: string;
  description: string;
  example: string;
  source: string;
}

export async function promptVars(pool: Pool, agentId: number): Promise<PromptVar[]> {
  const rows = await query<{ var_name: string; description: string | null; example: string | null; source: string }>(
    pool,
    `SELECT var_name,COALESCE(description,'') AS description,COALESCE(example,'') AS example,source
     FROM agent_prompt_vars WHERE agent_id=$1 ORDER BY var_name`,
    [agentId],
  );
  return rows.map((r) => ({ name: r.var_name, description: r.description ?? "", example: r.example ?? "", source: r.source }));
}

/** The agent's active template text ("" if none set yet). */
export async function currentPrompt(pool: Pool, agentId: number): Promise<string> {
  const row = await queryOne<{ template_text: string | null }>(
    pool,
    `SELECT p.template_text FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.id=$1`,
    [agentId],
  );
  return row?.template_text ?? "";
}

/** Writes the code-default template as version 1 ONLY when the agent has none yet. Idempotent. */
export async function seedPromptIfEmpty(pool: Pool, agentId: number, tmpl: string): Promise<void> {
  const row = await queryOne<{ current_prompt_id: string | null }>(
    pool,
    `SELECT current_prompt_id FROM agents WHERE id=$1`,
    [agentId],
  );
  if (!row) return;
  if (row.current_prompt_id !== null) return; // already seeded or user-edited
  await savePrompt(pool, agentId, tmpl, "内置默认", "system");
}

/** Appends the code-default template as a new version (explicit "restore default"). */
export async function resetPromptToDefault(pool: Pool, agentId: number, tmpl: string): Promise<number> {
  return savePrompt(pool, agentId, tmpl, "恢复为内置默认", "system");
}

/** Appends a new prompt version and points current_prompt_id at it. Returns the version number. */
export async function savePrompt(pool: Pool, agentId: number, template: string, note: string, by: string): Promise<number> {
  return withTx(pool, async (tx) => {
    const vrow = await queryOne<{ v: number }>(
      tx,
      `SELECT COALESCE(max(version),0)+1 AS v FROM agent_prompts WHERE agent_id=$1`,
      [agentId],
    );
    const ver = vrow?.v ?? 1;
    const prow = await queryOne<{ id: string }>(
      tx,
      `INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by)
       VALUES ($1,$2,$3,NULLIF($4,''),NULLIF($5,'')) RETURNING id`,
      [agentId, ver, template, note, by],
    );
    if (!prow) throw new Error("savePrompt: insert returned no row");
    await exec(tx, `UPDATE agents SET current_prompt_id=$1 WHERE id=$2`, [prow.id, agentId]);
    return ver;
  });
}

export interface PromptVersion {
  version: number;
  templateText: string;
  note: string;
  ts: Date;
}

export async function listPromptVersions(pool: Pool, agentId: number): Promise<PromptVersion[]> {
  const rows = await query<{ version: number; template_text: string; note: string | null; created_at: Date }>(
    pool,
    `SELECT version,template_text,COALESCE(note,'') AS note,created_at
     FROM agent_prompts WHERE agent_id=$1 ORDER BY version DESC`,
    [agentId],
  );
  return rows.map((r) => ({ version: r.version, templateText: r.template_text, note: r.note ?? "", ts: r.created_at }));
}

// --- visibility (agent × mcp / skill) --------------------------------------

/** Resource ids of a kind visible to an agent. */
export async function agentVisible(pool: Pool, agentId: number, kind: string): Promise<number[]> {
  const rows = await query<{ resource_id: string }>(
    pool,
    `SELECT resource_id FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2 AND enabled`,
    [agentId, kind],
  );
  return rows.map((r) => toNum(r.resource_id));
}

/** Agent ids that can see a resource. */
export async function resourceAgents(pool: Pool, kind: string, resourceId: number): Promise<number[]> {
  const rows = await query<{ agent_id: string }>(
    pool,
    `SELECT agent_id FROM agent_visibility WHERE resource_kind=$1 AND resource_id=$2 AND enabled`,
    [kind, resourceId],
  );
  return rows.map((r) => toNum(r.agent_id));
}

/** Replaces the full set of visible resources of a kind for an agent. */
export async function setAgentVisibilityKind(pool: Pool, agentId: number, kind: string, resourceIds: number[]): Promise<void> {
  await withTx(pool, async (tx) => {
    await exec(tx, `DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2`, [agentId, kind]);
    for (const rid of resourceIds) {
      await exec(
        tx,
        `INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,enabled) VALUES ($1,$2,$3,true)
         ON CONFLICT (agent_id,resource_kind,resource_id,mcp_tool_name) DO UPDATE SET enabled=true`,
        [agentId, kind, rid],
      );
    }
  });
}

/** Sets one (agent, kind, resource) visibility on/off (idempotent). */
export async function toggleVisibility(pool: Pool, agentId: number, kind: string, resourceId: number, on: boolean): Promise<void> {
  if (on) {
    await exec(
      pool,
      `INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,enabled) VALUES ($1,$2,$3,true)
       ON CONFLICT (agent_id,resource_kind,resource_id,mcp_tool_name) DO UPDATE SET enabled=true`,
      [agentId, kind, resourceId],
    );
    return;
  }
  await exec(pool, `DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2 AND resource_id=$3`, [agentId, kind, resourceId]);
}

export async function agentSkillNames(pool: Pool, agentId: number): Promise<string[]> {
  const rows = await query<{ skill_name: string }>(
    pool,
    `SELECT skill_name FROM agent_skill_visibility WHERE agent_id=$1 AND enabled ORDER BY skill_name`,
    [agentId],
  );
  return rows.map((r) => r.skill_name);
}

/** Agent ids that can see a skill. */
export async function skillAgents(pool: Pool, skillName: string): Promise<number[]> {
  const rows = await query<{ agent_id: string }>(
    pool,
    `SELECT agent_id FROM agent_skill_visibility WHERE skill_name=$1 AND enabled`,
    [skillName],
  );
  return rows.map((r) => toNum(r.agent_id));
}

/** Replaces all skill visibility for an agent. */
export async function setAgentSkillVisibility(pool: Pool, agentId: number, names: string[]): Promise<void> {
  await withTx(pool, async (tx) => {
    await exec(tx, `DELETE FROM agent_skill_visibility WHERE agent_id=$1`, [agentId]);
    for (const name of names) {
      await exec(
        tx,
        `INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES ($1,$2,true)
         ON CONFLICT (agent_id,skill_name) DO UPDATE SET enabled=true`,
        [agentId, name],
      );
    }
  });
}

/** Sets one (agent, skill_name) visibility on/off. */
export async function toggleSkillVisibility(pool: Pool, agentId: number, skillName: string, on: boolean): Promise<void> {
  if (on) {
    await exec(
      pool,
      `INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES ($1,$2,true)
       ON CONFLICT (agent_id,skill_name) DO UPDATE SET enabled=true`,
      [agentId, skillName],
    );
    return;
  }
  await exec(pool, `DELETE FROM agent_skill_visibility WHERE agent_id=$1 AND skill_name=$2`, [agentId, skillName]);
}

/** Removes all visibility rows for a skill (skill delete). */
export async function deleteSkillVisibility(pool: Pool, skillName: string): Promise<void> {
  await exec(pool, `DELETE FROM agent_skill_visibility WHERE skill_name=$1`, [skillName]);
}

// --- binding counts (mcp/skill by agent id, tools by agent key) -------------

export interface AgentBindingCounts {
  mcp: Map<number, number>;
  skill: Map<number, number>;
  tools: Map<string, number>;
}

/** Per-agent binding counts in a few grouped queries (no N+1). Missing keys mean zero. */
export async function agentBindingCounts(pool: Pool): Promise<AgentBindingCounts> {
  const mcp = new Map<number, number>();
  const skill = new Map<number, number>();
  const tools = new Map<string, number>();
  const byId = async (sql: string, into: Map<number, number>) => {
    const rows = await query<{ id: string; n: string }>(pool, sql);
    for (const r of rows) into.set(toNum(r.id), toNum(r.n));
  };
  await byId(
    `SELECT agent_id AS id, count(DISTINCT resource_id) AS n FROM agent_visibility WHERE resource_kind='mcp' AND enabled GROUP BY agent_id`,
    mcp,
  );
  await byId(`SELECT agent_id AS id, count(*) AS n FROM agent_skill_visibility WHERE enabled GROUP BY agent_id`, skill);
  const trows = await query<{ elem: string; n: string }>(
    pool,
    `SELECT elem, count(*) AS n FROM tools, jsonb_array_elements_text(agents) AS elem GROUP BY elem`,
  );
  for (const r of trows) tools.set(r.elem, toNum(r.n));
  return { mcp, skill, tools };
}

/** Strips an agent key from every tool's `agents` array (custom agent delete). */
export async function removeAgentFromToolBindings(pool: Pool, agentKey: string): Promise<void> {
  await exec(pool, `UPDATE tools SET agents = agents - $1 WHERE agents ? $1`, [agentKey]);
}
