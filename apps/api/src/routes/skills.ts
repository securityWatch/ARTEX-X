import { promises as fsp } from "node:fs";
import * as nodePath from "node:path";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import type { AppConfig } from "../config.js";
import { queryInt, writeErr, writeJSON } from "../http.js";
import { deleteSkillVisibility } from "../db/agents.js";
import { missingSkillStats, recentSkillCalls, skillStats } from "../db/skillUsage.js";
import {
  buildSkillMD,
  joinSkillPath,
  parseFrontmatter,
  rewriteSkillFrontmatter,
  skillRelPath,
  validSkillName,
  walkSkillFiles,
} from "../subsystems/skills/fs.js";

// Filesystem-backed skill management (mirrors the skill handlers in
// server/server_mgmt.go). Skills live under <skillDir>/<name>/ as a SKILL.md plus
// any supporting files. Usage is decorated from the skill_usage ledger.
//
// NOTE: zip upload (POST /api/skills/upload) is deferred — it needs multipart +
// archive extraction dependencies that are not installed yet; it returns a clear
// 501 until those land.

export interface SkillsDeps {
  pool: Db;
  config: AppConfig;
}

interface SkillFileNode {
  name: string;
  description?: string;
  license?: string;
  compatibility?: string;
  mcps?: string[];
  files: string[];
  calls: number;
  tasks: number;
  usage_agents: string[];
  last_used?: string;
}

function nameParam(req: FastifyRequest): string {
  return (req.params as { name?: string }).name ?? "";
}

async function skillRootOrNull(config: AppConfig, name: string): Promise<string | null> {
  if (!validSkillName(name)) return null;
  try {
    const st = await fsp.stat(nodePath.join(config.skillDir, name));
    return st.isDirectory() ? nodePath.join(config.skillDir, name) : null;
  } catch {
    return null;
  }
}

export function skillsRoutes(app: FastifyInstance, deps: SkillsDeps): void {
  const { pool, config } = deps;

  // GET /api/skills — list on-disk skills decorated with ledger usage.
  app.get("/api/skills", async (_req: FastifyRequest, reply: FastifyReply) => {
    try {
      await fsp.mkdir(config.skillDir, { recursive: true });
    } catch {
      /* fall through: readdir surfaces the real error */
    }
    let dirs: import("node:fs").Dirent[];
    try {
      dirs = await fsp.readdir(config.skillDir, { withFileTypes: true });
    } catch (e) {
      writeErr(reply, 500, (e as Error).message);
      return;
    }

    // Usage decoration is best-effort: a ledger read failure leaves counts at zero.
    const statBySkill = new Map<string, Awaited<ReturnType<typeof skillStats>>[number]>();
    try {
      for (const st of await skillStats(pool)) statBySkill.set(st.skill, st);
    } catch (e) {
      app.log.warn({ err: e }, "[skills] 读取调用统计失败");
    }

    const nodes: SkillFileNode[] = [];
    for (const d of dirs) {
      if (!d.isDirectory()) continue;
      const dirName = d.name;
      const node: SkillFileNode = { name: dirName, files: [], calls: 0, tasks: 0, usage_agents: [] };
      const st = statBySkill.get(dirName);
      if (st) {
        node.calls = st.calls;
        node.tasks = st.tasks;
        node.usage_agents = st.agents;
        if (st.last_used) node.last_used = st.last_used;
      }
      const skillRoot = nodePath.join(config.skillDir, dirName);
      let meta = null as ReturnType<typeof parseFrontmatter> | null;
      try {
        const md = await fsp.readFile(nodePath.join(skillRoot, "SKILL.md"), "utf8");
        meta = parseFrontmatter(md);
      } catch {
        /* no SKILL.md: leave meta fields empty */
      }
      if (meta) {
        if (meta.description) node.description = meta.description;
        if (meta.license) node.license = meta.license;
        if (meta.compatibility) node.compatibility = meta.compatibility;
        if (meta.mcps.length > 0) node.mcps = meta.mcps;
      }
      node.files = await walkSkillFiles(skillRoot);
      nodes.push(node);
    }
    writeJSON(reply, 200, { skills: nodes });
  });

  // POST /api/skills — create a new skill (name + description required).
  app.post("/api/skills", async (req: FastifyRequest, reply: FastifyReply) => {
    const body = (req.body ?? {}) as {
      name?: string;
      description?: string;
      license?: string;
      compatibility?: string;
      mcps?: string[];
      instructions?: string;
    };
    const name = typeof body.name === "string" ? body.name : "";
    if (!validSkillName(name)) {
      writeErr(reply, 400, "skill name must be 1-64 lowercase alphanumeric/hyphen characters, not starting/ending/doubling hyphens");
      return;
    }
    const description = typeof body.description === "string" ? body.description : "";
    if (description.trim() === "") {
      writeErr(reply, 400, "description is required");
      return;
    }
    const skillPath = nodePath.join(config.skillDir, name);
    try {
      await fsp.stat(skillPath);
      writeErr(reply, 409, "skill already exists");
      return;
    } catch {
      /* not present: proceed */
    }
    try {
      await fsp.mkdir(skillPath, { recursive: true });
    } catch (e) {
      writeErr(reply, 500, (e as Error).message);
      return;
    }
    const md = buildSkillMD({
      name,
      description,
      license: typeof body.license === "string" ? body.license : "",
      compatibility: typeof body.compatibility === "string" ? body.compatibility : "",
      mcps: Array.isArray(body.mcps) ? body.mcps.filter((s): s is string => typeof s === "string") : [],
      instructions: typeof body.instructions === "string" ? body.instructions : "",
    });
    try {
      await fsp.writeFile(nodePath.join(skillPath, "SKILL.md"), md, "utf8");
    } catch (e) {
      await fsp.rm(skillPath, { recursive: true, force: true }).catch(() => {});
      writeErr(reply, 500, (e as Error).message);
      return;
    }
    writeJSON(reply, 201, { name });
  });

  // POST /api/skills/upload — deferred (needs multipart + zip extraction deps).
  app.post("/api/skills/upload", async (_req: FastifyRequest, reply: FastifyReply) => {
    writeErr(reply, 501, "zip 上传将在后续里程碑实现（需 multipart/zip 依赖）；当前请使用 POST /api/skills 创建");
  });

  // GET /api/skills/missing — names agents asked for that do not exist.
  app.get("/api/skills/missing", async (req: FastifyRequest, reply: FastifyReply) => {
    const limit = queryInt(req, "limit", 0);
    try {
      const missing = await missingSkillStats(pool, limit);
      writeJSON(reply, 200, { missing });
    } catch (e) {
      writeErr(reply, 500, (e as Error).message);
    }
  });

  // GET /api/skills/{name}/usage — one skill's recent invocations.
  app.get("/api/skills/:name/usage", async (req: FastifyRequest, reply: FastifyReply) => {
    const name = nameParam(req);
    if (!validSkillName(name)) {
      writeErr(reply, 400, "非法 skill 名");
      return;
    }
    const limit = queryInt(req, "limit", 0);
    try {
      const calls = await recentSkillCalls(pool, name, limit);
      writeJSON(reply, 200, { calls });
    } catch (e) {
      writeErr(reply, 500, (e as Error).message);
    }
  });

  // PUT /api/skills/{name}/meta — rewrite safe frontmatter fields (404 if no SKILL.md).
  app.put("/api/skills/:name/meta", async (req: FastifyRequest, reply: FastifyReply) => {
    const name = nameParam(req);
    if (!validSkillName(name)) {
      writeErr(reply, 400, "invalid skill name");
      return;
    }
    const body = (req.body ?? {}) as {
      mcps?: unknown;
      description?: unknown;
      license?: unknown;
      compatibility?: unknown;
    };
    const skillMD = nodePath.join(config.skillDir, name, "SKILL.md");
    let raw: string;
    try {
      raw = await fsp.readFile(skillMD, "utf8");
    } catch {
      writeErr(reply, 404, "skill not found");
      return;
    }
    const res = rewriteSkillFrontmatter(raw, {
      mcps: Array.isArray(body.mcps) ? body.mcps.filter((s): s is string => typeof s === "string") : undefined,
      description: typeof body.description === "string" ? body.description : undefined,
      license: typeof body.license === "string" ? body.license : undefined,
      compatibility: typeof body.compatibility === "string" ? body.compatibility : undefined,
    });
    if (res.error !== undefined) {
      writeErr(reply, 400, res.error);
      return;
    }
    try {
      await fsp.writeFile(skillMD, res.content, "utf8");
    } catch (e) {
      writeErr(reply, 500, (e as Error).message);
      return;
    }
    writeJSON(reply, 200, { ok: true });
  });

  // DELETE /api/skills/{name} — drop visibility rows then remove the directory.
  app.delete("/api/skills/:name", async (req: FastifyRequest, reply: FastifyReply) => {
    const name = nameParam(req);
    if (!validSkillName(name)) {
      writeErr(reply, 400, "invalid skill name");
      return;
    }
    try {
      await deleteSkillVisibility(pool, name);
    } catch (e) {
      writeErr(reply, 500, (e as Error).message);
      return;
    }
    try {
      await fsp.rm(nodePath.join(config.skillDir, name), { recursive: true, force: true });
    } catch (e) {
      writeErr(reply, 500, (e as Error).message);
      return;
    }
    writeJSON(reply, 200, { deleted: name });
  });

  // POST /api/skills/{name}/dirs — create a nested directory.
  app.post("/api/skills/:name/dirs", async (req: FastifyRequest, reply: FastifyReply) => {
    const name = nameParam(req);
    if (!validSkillName(name)) {
      writeErr(reply, 400, "invalid skill name");
      return;
    }
    const body = (req.body ?? {}) as { path?: unknown };
    const rawPath = typeof body.path === "string" ? body.path : "";
    const rel = skillRelPath(rawPath);
    if (rel.error !== undefined) {
      writeErr(reply, 400, rel.error);
      return;
    }
    const skillRoot = await skillRootOrNull(config, name);
    if (!skillRoot) {
      writeErr(reply, 404, "skill not found");
      return;
    }
    try {
      await fsp.mkdir(joinSkillPath(skillRoot, rel.path), { recursive: true });
    } catch (e) {
      writeErr(reply, 500, (e as Error).message);
      return;
    }
    writeJSON(reply, 201, { dir: rel.path });
  });

  // GET /api/skills/{name}/files — full file tree (dirs trailing '/').
  app.get("/api/skills/:name/files", async (req: FastifyRequest, reply: FastifyReply) => {
    const name = nameParam(req);
    if (!validSkillName(name)) {
      writeErr(reply, 400, "invalid skill name");
      return;
    }
    const skillRoot = await skillRootOrNull(config, name);
    if (!skillRoot) {
      writeErr(reply, 404, "skill not found");
      return;
    }
    const files = await walkSkillFiles(skillRoot);
    writeJSON(reply, 200, { files });
  });

  // GET /api/skills/{name}/files/{file...} — read one file.
  app.get("/api/skills/:name/files/*", async (req: FastifyRequest, reply: FastifyReply) => {
    const name = nameParam(req);
    if (!validSkillName(name)) {
      writeErr(reply, 400, "invalid skill name");
      return;
    }
    const wildcard = (req.params as Record<string, string>)["*"] ?? "";
    const rel = skillRelPath(wildcard);
    if (rel.error !== undefined) {
      writeErr(reply, 400, rel.error);
      return;
    }
    const full = joinSkillPath(nodePath.join(config.skillDir, name), rel.path);
    let data: string;
    try {
      data = await fsp.readFile(full, "utf8");
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") {
        writeErr(reply, 404, "file not found");
        return;
      }
      writeErr(reply, 500, (e as Error).message);
      return;
    }
    writeJSON(reply, 200, { content: data, file: rel.path });
  });

  // PUT /api/skills/{name}/files/{file...} — write (creates parent dirs).
  app.put("/api/skills/:name/files/*", async (req: FastifyRequest, reply: FastifyReply) => {
    const name = nameParam(req);
    if (!validSkillName(name)) {
      writeErr(reply, 400, "invalid skill name");
      return;
    }
    const wildcard = (req.params as Record<string, string>)["*"] ?? "";
    const rel = skillRelPath(wildcard);
    if (rel.error !== undefined) {
      writeErr(reply, 400, rel.error);
      return;
    }
    const body = (req.body ?? {}) as { content?: unknown };
    const content = typeof body.content === "string" ? body.content : "";
    const skillRoot = await skillRootOrNull(config, name);
    if (!skillRoot) {
      writeErr(reply, 404, "skill not found");
      return;
    }
    const full = joinSkillPath(skillRoot, rel.path);
    try {
      await fsp.mkdir(nodePath.dirname(full), { recursive: true });
      await fsp.writeFile(full, content, "utf8");
    } catch (e) {
      writeErr(reply, 500, (e as Error).message);
      return;
    }
    writeJSON(reply, 200, { ok: true });
  });

  // DELETE /api/skills/{name}/files/{file...} — remove a file or directory.
  app.delete("/api/skills/:name/files/*", async (req: FastifyRequest, reply: FastifyReply) => {
    const name = nameParam(req);
    if (!validSkillName(name)) {
      writeErr(reply, 400, "invalid skill name");
      return;
    }
    const wildcard = (req.params as Record<string, string>)["*"] ?? "";
    const rel = skillRelPath(wildcard);
    if (rel.error !== undefined) {
      writeErr(reply, 400, rel.error);
      return;
    }
    const full = joinSkillPath(nodePath.join(config.skillDir, name), rel.path);
    try {
      await fsp.stat(full);
    } catch {
      writeErr(reply, 404, "not found");
      return;
    }
    try {
      await fsp.rm(full, { recursive: true, force: true });
    } catch (e) {
      writeErr(reply, 500, (e as Error).message);
      return;
    }
    writeJSON(reply, 200, { deleted: rel.path });
  });
}
