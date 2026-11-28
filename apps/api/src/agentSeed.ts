import type { Pool } from "pg";
import { exec, queryOne } from "./db/query.js";
import { getSetting, setSetting } from "./db/settings.js";
import { seedPromptIfEmpty } from "./db/agents.js";
import { seedTool } from "./db/tools.js";
import { BUILTIN_AGENTS, builtinPromptSeeds } from "./agent/defaults.js";
import { CUSTOM_AGENT_SEEDS } from "./agent/customAgents.js";
import { SYSTEM_TOOL_CATALOG } from "./agent/toolCatalog.js";

// Startup seed for the fixed built-in agents + their prompt-variable catalogs
// (mirrors db/db.go seedBuiltins agents section). Idempotent: agents upsert their
// name/description, vars upsert their metadata, the prompt body is seeded ONLY
// when the agent has none yet (so a user's edits survive restarts), and the
// interactive_shell default fires once behind a settings flag.

export async function seedBuiltinAgents(pool: Pool): Promise<void> {
  const seeds = builtinPromptSeeds();
  for (const a of BUILTIN_AGENTS) {
    const row = await queryOne<{ id: string }>(
      pool,
      `INSERT INTO agents(key, name, description, role, builtin, enabled, interactive_shell, run_seconds)
       VALUES ($1, $2, NULLIF($3,''), $4, true, true, $5, COALESCE($6, 1200))
       ON CONFLICT (key) DO UPDATE SET name = EXCLUDED.name, description = EXCLUDED.description
       RETURNING id`,
      [a.key, a.name, a.desc, a.role, a.interactiveShell ?? false, a.runSeconds ?? null],
    );
    if (!row) continue;
    for (const v of a.vars) {
      await exec(
        pool,
        `INSERT INTO agent_prompt_vars(agent_id, var_name, description, example, source)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (agent_id, var_name) DO UPDATE
           SET description = EXCLUDED.description, example = EXCLUDED.example, source = EXCLUDED.source`,
        [row.id, v.name, v.desc, v.example, v.source],
      );
    }
    const seed = seeds[a.key];
    if (seed) {
      try {
        await seedPromptIfEmpty(pool, Number.parseInt(row.id, 10), seed);
      } catch {
        // best-effort: a seeding hiccup must not block startup
      }
    }
  }

  // Drop catalog entries for variables renamed upstream so the whitelist no longer
  // advertises names templates can't resolve (Now is now a global runtime var).
  await exec(pool, `DELETE FROM agent_prompt_vars WHERE var_name IN ('EngagementTitle', 'CoverageGaps', 'Now')`);

  // Default-on interactive_shell for the runtime agents ONCE (respects a later
  // user toggle-off, guarded by a settings flag). goals (one-shot) stays off.
  const flag = await getSetting(pool, "interactive_shell_default_v1");
  if (flag !== "true") {
    await exec(pool, `UPDATE agents SET interactive_shell=true WHERE key IN ('planner','worker','mainagent','auto')`);
    await setSetting(pool, "interactive_shell_default_v1", "true");
  }
}

// Seed the system tool catalog (agent/toolCatalog.ts) into the `tools` table ONCE
// per key (ON CONFLICT DO NOTHING — never clobbers a user's edits). This mirrors
// the reference engine's SeedTool registration so the /system/tools management page
// lists the same catalog. Best-effort: a seeding hiccup must not block startup.
export async function seedToolCatalog(pool: Pool): Promise<void> {
  for (const t of SYSTEM_TOOL_CATALOG) {
    try {
      await seedTool(pool, t.key, t.description, t.schema, t.agents);
    } catch {
      // best-effort
    }
  }
}

// Seed the three "custom" (builtin=false) feature agents the reference ships:
// reporter / retester / credential_processor. Runs ONCE (guarded by a settings
// flag) so a later user deletion is not resurrected on every restart.
export async function seedCustomAgents(pool: Pool): Promise<void> {
  const flag = await getSetting(pool, "custom_agents_seeded_v1");
  if (flag === "true") return;
  for (const a of CUSTOM_AGENT_SEEDS) {
    try {
      let row = await queryOne<{ id: string }>(
        pool,
        `INSERT INTO agents(key, name, description, role, builtin, enabled, interactive_shell, run_seconds)
         VALUES ($1, $2, NULLIF($3,''), $4, false, true, false, 1200)
         ON CONFLICT (key) DO NOTHING
         RETURNING id`,
        [a.key, a.name, a.desc, a.role],
      );
      if (!row) row = await queryOne<{ id: string }>(pool, `SELECT id FROM agents WHERE key=$1`, [a.key]);
      if (row && a.prompt) {
        await seedPromptIfEmpty(pool, Number.parseInt(row.id, 10), a.prompt);
      }
    } catch {
      // best-effort
    }
  }
  await setSetting(pool, "custom_agents_seeded_v1", "true");
}
