import { describe, expect, it } from "vitest";
import { promises as fsp } from "node:fs";
import * as os from "node:os";
import * as nodePath from "node:path";
import type { FastifyInstance } from "fastify";
import type { AppConfig } from "../src/config.js";
import { buildApp } from "../src/app.js";
import type { Db } from "../src/db/pool.js";
import {
  buildSkillMD,
  parseFrontmatter,
  rewriteSkillFrontmatter,
  skillRelPath,
  validSkillName,
} from "../src/subsystems/skills/fs.js";

// M8b offline tests: filesystem-backed skill management (list/create/meta/delete/
// dirs/files/usage/missing) against a stub pg pool and a real temp skill directory.

function makeStubPool() {
  const settings = new Map<string, string>();
  const now = new Date("2026-01-01T00:00:00Z");
  const handle = async (text: string, params: unknown[]) => {
    const t = text.replace(/\s+/g, " ").trim();
    if (t.startsWith("SELECT value FROM settings WHERE key = $1")) {
      const v = settings.get(String(params[0]));
      return { rows: v === undefined ? [] : [{ value: v }], rowCount: v === undefined ? 0 : 1 };
    }
    if (t.startsWith("INSERT INTO settings(key, value)")) {
      const key = String(params[0]);
      const val = String(params[1]);
      if (t.includes("RETURNING key")) {
        if (settings.has(key)) return { rows: [], rowCount: 0 };
        settings.set(key, val);
        return { rows: [{ key }], rowCount: 1 };
      }
      settings.set(key, val);
      return { rows: [], rowCount: 1 };
    }
    // Skill ledger aggregates.
    if (t.startsWith("SELECT skill, COUNT(*) AS calls")) {
      if (t.includes("WHERE NOT found")) {
        return { rows: [{ skill: "wishlist", calls: "3", agents: "worker", last_used: now }], rowCount: 1 };
      }
      if (t.includes("COUNT(DISTINCT task_id) AS tasks")) {
        return { rows: [{ skill: "recon", calls: "5", tasks: "2", agents: "worker,planner", last_used: now }], rowCount: 1 };
      }
    }
    if (t.startsWith("SELECT ts, COALESCE(agent_key")) {
      return { rows: [{ ts: now, agent_key: "worker", task_id: "7", session_id: "", args_len: "12" }], rowCount: 1 };
    }
    if (t.startsWith("DELETE FROM agent_skill_visibility")) {
      return { rows: [], rowCount: 0 };
    }
    return { rows: [], rowCount: 0 };
  };
  const pool = {
    query: (text: string, params: unknown[] = []) => handle(text, params),
    connect: () => ({ query: (text: string, params: unknown[] = []) => handle(text, params), release: () => {} }),
  };
  return pool as unknown as Db;
}

function makeConfig(skillDir: string): AppConfig {
  return {
    httpAddr: ":0",
    httpPort: 0,
    dataDir: nodePath.join(skillDir, "..", "data"),
    skillDir,
    baseDir: skillDir,
    pgDsn: "postgres://stub",
    llm: { provider: "", model: "", baseUrl: "", apiKey: "", proxy: "" },
    httpUserAgent: "",
  };
}

const jwtKey = new TextEncoder().encode("0123456789abcdef0123456789abcdef");

async function seedReconSkill(skillDir: string): Promise<void> {
  const dir = nodePath.join(skillDir, "recon");
  await fsp.mkdir(dir, { recursive: true });
  await fsp.writeFile(
    nodePath.join(dir, "SKILL.md"),
    ["---", "name: recon", "description: Recon procedure", "mcps: nmap, httpx", "---", "", "# Recon", "", "Steps here."].join("\n"),
    "utf8",
  );
}

describe("skills filesystem helpers", () => {
  it("validates skill names", () => {
    expect(validSkillName("recon")).toBe(true);
    expect(validSkillName("网络侦察")).toBe(true);
    expect(validSkillName("")).toBe(false);
    expect(validSkillName("Recon")).toBe(false); // uppercase first
    expect(validSkillName("-recon")).toBe(false);
    expect(validSkillName("recon-")).toBe(false);
    expect(validSkillName("re--con")).toBe(false);
    expect(validSkillName("a".repeat(65))).toBe(false);
  });

  it("validates relative paths", () => {
    expect(skillRelPath("SKILL.md")).toEqual({ path: "SKILL.md" });
    expect(skillRelPath("scripts/run.sh")).toEqual({ path: "scripts/run.sh" });
    expect("error" in skillRelPath("")).toBe(true);
    expect("error" in skillRelPath("../etc/passwd")).toBe(true);
    expect("error" in skillRelPath("/abs")).toBe(true);
    expect("error" in skillRelPath("a//b")).toBe(true);
    expect("error" in skillRelPath("a\\b")).toBe(true);
    expect("error" in skillRelPath("a%b")).toBe(true);
  });

  it("parses and rewrites frontmatter", () => {
    const md = ["---", "name: recon", "description: Recon procedure", "mcps: nmap, httpx", "custom: keep", "---", "Body text"].join("\n");
    const meta = parseFrontmatter(md);
    expect(meta.name).toBe("recon");
    expect(meta.description).toBe("Recon procedure");
    expect(meta.mcps).toEqual(["nmap", "httpx"]);
    expect(meta.instructions).toBe("Body text");

    const res = rewriteSkillFrontmatter(md, { description: "Updated", mcps: ["ffuf"] });
    expect(res.error).toBeUndefined();
    const next = parseFrontmatter(res.content!);
    expect(next.description).toBe("Updated");
    expect(next.mcps).toEqual(["ffuf"]);
    expect(next.name).toBe("recon");
    expect(res.content).toContain("custom: keep"); // unknown key preserved
    expect(res.content).toContain("Body text"); // body preserved
  });

  it("builds a scaffolded SKILL.md", () => {
    const md = buildSkillMD({ name: "recon", description: "R" });
    expect(md.startsWith("---\n")).toBe(true);
    expect(md).toContain("name: recon");
    expect(md).toContain("## recon");
  });
});

describe("M8b skills management routes", () => {
  async function withApp(fn: (auth: Record<string, string>, inj: FastifyInstance["inject"], skillDir: string) => Promise<void>) {
    const skillDir = await fsp.mkdtemp(nodePath.join(os.tmpdir(), "artex-x-m8b-"));
    const app = await buildApp(makeConfig(skillDir), { pool: makeStubPool(), jwtKey });
    await app.ready();
    await seedReconSkill(skillDir);
    const init = await app.inject({ method: "POST", url: "/api/auth/init", payload: { password: "password123" } });
    const token = init.json().token as string;
    const auth = { authorization: `Bearer ${token}` };
    try {
      await fn(auth, app.inject.bind(app), skillDir);
    } finally {
      await app.close();
      await fsp.rm(skillDir, { recursive: true, force: true });
    }
  }

  it("lists skills with usage decoration", async () => {
    await withApp(async (auth, inj) => {
      const res = await inj({ method: "GET", url: "/api/skills", headers: auth });
      expect(res.statusCode).toBe(200);
      const skills = res.json().skills as Array<Record<string, unknown>>;
      const recon = skills.find((s) => s.name === "recon")!;
      expect(recon.description).toBe("Recon procedure");
      expect(recon.mcps).toEqual(["nmap", "httpx"]);
      expect(recon.calls).toBe(5);
      expect(recon.tasks).toBe(2);
      expect(recon.usage_agents).toEqual(["worker", "planner"]);
      expect(recon.files).toContain("SKILL.md");
    });
  });

  it("creates skills and rejects duplicates / bad input", async () => {
    await withApp(async (auth, inj, skillDir) => {
      const ok = await inj({ method: "POST", url: "/api/skills", headers: auth, payload: { name: "newskill", description: "does things" } });
      expect(ok.statusCode).toBe(201);
      expect(ok.json()).toEqual({ name: "newskill" });
      await expect(fsp.readFile(nodePath.join(skillDir, "newskill", "SKILL.md"), "utf8")).resolves.toContain("description: does things");

      const dup = await inj({ method: "POST", url: "/api/skills", headers: auth, payload: { name: "newskill", description: "x" } });
      expect(dup.statusCode).toBe(409);

      const badName = await inj({ method: "POST", url: "/api/skills", headers: auth, payload: { name: "-bad", description: "x" } });
      expect(badName.statusCode).toBe(400);

      const noDesc = await inj({ method: "POST", url: "/api/skills", headers: auth, payload: { name: "nodesc" } });
      expect(noDesc.statusCode).toBe(400);

      const upload = await inj({ method: "POST", url: "/api/skills/upload", headers: auth });
      expect(upload.statusCode).toBe(501);
    });
  });

  it("reports missing skills and per-skill usage", async () => {
    await withApp(async (auth, inj) => {
      const missing = await inj({ method: "GET", url: "/api/skills/missing", headers: auth });
      expect(missing.statusCode).toBe(200);
      expect(missing.json().missing[0]).toMatchObject({ skill: "wishlist", calls: 3, agents: ["worker"] });

      const usage = await inj({ method: "GET", url: "/api/skills/recon/usage", headers: auth });
      expect(usage.statusCode).toBe(200);
      expect(usage.json().calls[0]).toMatchObject({ agent_key: "worker", task_id: 7, args_len: 12 });

      const bad = await inj({ method: "GET", url: "/api/skills/Bad%20Name/usage", headers: auth });
      expect(bad.statusCode).toBe(400);
    });
  });

  it("updates safe frontmatter fields", async () => {
    await withApp(async (auth, inj, skillDir) => {
      const res = await inj({ method: "PUT", url: "/api/skills/recon/meta", headers: auth, payload: { description: "Updated desc", mcps: ["ffuf"] } });
      expect(res.statusCode).toBe(200);
      expect(res.json()).toEqual({ ok: true });
      const md = await fsp.readFile(nodePath.join(skillDir, "recon", "SKILL.md"), "utf8");
      expect(md).toContain("description: Updated desc");
      expect(md).toContain("mcps: ffuf");
      expect(md).toContain("Steps here.");

      const missing = await inj({ method: "PUT", url: "/api/skills/ghost/meta", headers: auth, payload: { description: "x" } });
      expect(missing.statusCode).toBe(404);
    });
  });

  it("manages nested files and directories", async () => {
    await withApp(async (auth, inj) => {
      const dir = await inj({ method: "POST", url: "/api/skills/recon/dirs", headers: auth, payload: { path: "scripts" } });
      expect(dir.statusCode).toBe(201);
      expect(dir.json()).toEqual({ dir: "scripts" });

      const write = await inj({ method: "PUT", url: "/api/skills/recon/files/scripts/run.sh", headers: auth, payload: { content: "echo hi" } });
      expect(write.statusCode).toBe(200);

      const list = await inj({ method: "GET", url: "/api/skills/recon/files", headers: auth });
      expect(list.statusCode).toBe(200);
      const files = list.json().files as string[];
      expect(files).toContain("scripts/");
      expect(files).toContain("scripts/run.sh");

      const read = await inj({ method: "GET", url: "/api/skills/recon/files/scripts/run.sh", headers: auth });
      expect(read.statusCode).toBe(200);
      expect(read.json()).toEqual({ content: "echo hi", file: "scripts/run.sh" });

      const readMissing = await inj({ method: "GET", url: "/api/skills/recon/files/nope.txt", headers: auth });
      expect(readMissing.statusCode).toBe(404);

      // Backslash in the path is rejected before touching the filesystem.
      const traversal = await inj({ method: "GET", url: "/api/skills/recon/files/a%5Cb", headers: auth });
      expect(traversal.statusCode).toBe(400);

      const del = await inj({ method: "DELETE", url: "/api/skills/recon/files/scripts/run.sh", headers: auth });
      expect(del.statusCode).toBe(200);
      expect(del.json()).toEqual({ deleted: "scripts/run.sh" });
    });
  });

  it("deletes a skill directory", async () => {
    await withApp(async (auth, inj, skillDir) => {
      const del = await inj({ method: "DELETE", url: "/api/skills/recon", headers: auth });
      expect(del.statusCode).toBe(200);
      expect(del.json()).toEqual({ deleted: "recon" });
      await expect(fsp.stat(nodePath.join(skillDir, "recon"))).rejects.toBeTruthy();

      const bad = await inj({ method: "DELETE", url: "/api/skills/Bad%20Name", headers: auth });
      expect(bad.statusCode).toBe(400);
    });
  });
});
