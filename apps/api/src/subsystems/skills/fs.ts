import { promises as fsp } from "node:fs";
import * as nodePath from "node:path";

// Filesystem-backed skill package helpers (mirror the skill handlers in
// server/server_mgmt.go + the parse logic in norma/skill/skill.go). A skill is a
// directory under skillDir containing a SKILL.md with YAML frontmatter
// (agentskills.io format: name + description required, license/compatibility
// optional, mcps as a convenience). Everything here is synchronous-or-await and
// path-safe: validSkillName gates the top dir, skillRelPath gates every nested
// client-supplied path.

// --- name validation --------------------------------------------------------

/**
 * 1-64 runes, must start with a letter, letters/digits/hyphen inside, no
 * leading/trailing/consecutive hyphens. The name doubles as a directory name.
 * Mirrors validSkillName (server_mgmt.go:39).
 */
export function validSkillName(name: string): boolean {
  if (name === "") return false;
  const rs = [...name];
  if (rs.length === 0 || rs.length > 64) return false;
  const isLetter = (r: string): boolean => /[a-z]/.test(r) || (r.codePointAt(0)! > 0x7f && /^\p{L}$/u.test(r));
  const isDigit = (r: string): boolean => /[0-9]/.test(r) || (r.codePointAt(0)! > 0x7f && /^\p{Nd}$/u.test(r));
  const first = rs[0]!;
  if (!isLetter(first) || rs[rs.length - 1] === "-") return false;
  for (const r of rs) {
    if (!(isLetter(r) || isDigit(r) || r === "-")) return false;
  }
  return !name.includes("--");
}

// --- frontmatter parse (display meta) ---------------------------------------

export interface SkillMeta {
  name: string;
  description: string;
  license: string;
  compatibility: string;
  whenToUse: string;
  mcps: string[];
  instructions: string;
}

function stripQuotes(v: string): string {
  const t = v.trim();
  if (t.length >= 2 && ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'")))) {
    return t.slice(1, -1);
  }
  return t;
}

function parseScalarList(v: string): string[] {
  let s = v.trim();
  s = s.replace(/^\[/, "").replace(/\]$/, "");
  const out: string[] = [];
  for (const part of s.split(",")) {
    const p = stripQuotes(part.trim());
    if (p !== "") out.push(p);
  }
  return out;
}

/**
 * Extracts YAML frontmatter and body from a SKILL.md. Malformed frontmatter
 * degrades gracefully (fields empty, body still loads) so a bad header never
 * drops the whole skill. This is a tolerant line parser sufficient for the
 * display fields; it does not implement full YAML.
 */
export function parseFrontmatter(content: string): SkillMeta {
  const meta: SkillMeta = {
    name: "",
    description: "",
    license: "",
    compatibility: "",
    whenToUse: "",
    mcps: [],
    instructions: content.trim(),
  };
  if (!content.startsWith("---")) return meta;
  const rest = content.slice(3).replace(/^[\r\n]+/, "");
  const close = rest.indexOf("\n---");
  if (close < 0) return meta;
  const head = rest.slice(0, close);
  meta.instructions = rest.slice(close + 4).replace(/^[-\r\n]+/, "").trim();

  for (const rawLine of head.split("\n")) {
    const idx = rawLine.indexOf(":");
    if (idx < 0) continue;
    const key = rawLine.slice(0, idx).trim();
    const val = rawLine.slice(idx + 1).trim();
    switch (key) {
      case "name":
        meta.name = stripQuotes(val);
        break;
      case "description":
        meta.description = stripQuotes(val);
        break;
      case "license":
        meta.license = stripQuotes(val);
        break;
      case "compatibility":
        meta.compatibility = stripQuotes(val);
        break;
      case "whenToUse":
      case "when_to_use":
        if (meta.whenToUse === "") meta.whenToUse = stripQuotes(val);
        break;
      case "mcps":
      case "mcp":
        if (meta.mcps.length === 0) meta.mcps = parseScalarList(val);
        break;
      default:
        break;
    }
  }
  return meta;
}

/** Extracts the `name:` value from a SKILL.md frontmatter ("" if absent). */
export function skillNameFromFrontmatter(md: string): string {
  const lines = md.split("\n");
  let inFM = false;
  for (const ln of lines) {
    const t = ln.trim();
    if (t === "---") {
      if (!inFM) {
        inFM = true;
        continue;
      }
      break;
    }
    if (inFM && t.startsWith("name:")) {
      return stripQuotes(t.slice("name:".length));
    }
  }
  return "";
}

// --- frontmatter rewrite (meta update) --------------------------------------

export interface FrontmatterUpdate {
  mcps?: string[];
  description?: string;
  license?: string;
  compatibility?: string;
}

/**
 * Rewrites the safe-to-change frontmatter fields, preserving unknown keys and the
 * instruction body verbatim (mirrors rewriteSkillFrontmatter). Returns the new
 * content or an error message when the file has no closed frontmatter.
 */
export function rewriteSkillFrontmatter(content: string, update: FrontmatterUpdate): { content: string; error?: undefined } | { error: string; content?: undefined } {
  const lines = content.split("\n");
  if (lines.length < 2 || lines[0]!.trim() !== "---") {
    return { error: "SKILL.md has no YAML frontmatter" };
  }
  let fmEnd = -1;
  for (let i = 1; i < lines.length; i++) {
    if (lines[i]!.trim() === "---") {
      fmEnd = i;
      break;
    }
  }
  if (fmEnd < 0) return { error: "SKILL.md frontmatter is not closed" };

  interface Kv {
    k: string;
    v: string;
  }
  const pairs: Kv[] = [];
  for (const l of lines.slice(1, fmEnd)) {
    const idx = l.indexOf(":");
    if (idx >= 0) pairs.push({ k: l.slice(0, idx).trim(), v: l.slice(idx + 1).trim() });
    else if (l.trim() !== "") pairs.push({ k: "", v: l });
  }

  const applyStr = (key: string, val: string | undefined): void => {
    if (val === undefined) return;
    const v = val.trim();
    const found = pairs.find((p) => p.k === key);
    if (found) {
      found.v = v;
      return;
    }
    pairs.push({ k: key, v });
  };
  applyStr("description", update.description);
  applyStr("license", update.license);
  applyStr("compatibility", update.compatibility);

  if (update.mcps !== undefined) {
    const cleaned = update.mcps.map((s) => s.trim()).filter((s) => s !== "");
    for (let i = pairs.length - 1; i >= 0; i--) {
      if (pairs[i]!.k === "mcps") pairs.splice(i, 1);
    }
    if (cleaned.length > 0) pairs.push({ k: "mcps", v: cleaned.join(", ") });
  }

  let out = "---\n";
  for (const p of pairs) {
    out += p.k === "" ? p.v : `${p.k}: ${p.v}`;
    out += "\n";
  }
  out += "---\n";
  if (fmEnd + 1 < lines.length) out += lines.slice(fmEnd + 1).join("\n");
  return { content: out };
}

// --- path safety ------------------------------------------------------------

const SKILL_PATH_BLOCKED = '\\%#?*:"<>|';

/**
 * True when a rune may appear in a client-supplied skill-relative path. Blacklist
 * over Unicode so CJK names work while path-hostile characters (separators,
 * control/format/private-use runes, look-alike whitespace) are refused.
 */
function skillPathAllowed(cp: number): boolean {
  if (cp < 0x20 || cp === 0x7f) return false;
  const ch = String.fromCodePoint(cp);
  if (SKILL_PATH_BLOCKED.includes(ch)) return false;
  if (/[\p{Cf}\p{Co}\p{Cs}]/u.test(ch)) return false;
  if (ch !== " " && /\s/u.test(ch)) return false;
  return true;
}

const MAX_SKILL_PATH_LEN = 512;

/**
 * Validates a client-supplied relative path. Returns the cleaned (posix) path or
 * an error string. Validation order matters: character check first, then explicit
 * ".."/leading-slash/double-slash rejection, then path.posix.clean.
 */
export function skillRelPath(file: string): { path: string; error?: undefined } | { error: string; path?: undefined } {
  if (file === "" || file.length > MAX_SKILL_PATH_LEN) return { error: "invalid path: empty or too long" };
  // Reject invalid UTF-8 / lone surrogates via a round-trip.
  if (Buffer.from(file, "utf8").toString("utf8") !== file) return { error: "invalid path: not valid UTF-8" };
  for (const ch of file) {
    if (!skillPathAllowed(ch.codePointAt(0)!)) {
      return { error: `invalid path: illegal character ${JSON.stringify(ch)}` };
    }
  }
  if (file.includes("..")) return { error: "invalid path: '..' not allowed" };
  if (file.startsWith("/") || file.includes("//")) return { error: "invalid path: must be relative with no empty segments" };
  const clean = nodePath.posix.normalize(file);
  if (clean === "." || nodePath.posix.isAbsolute(clean) || clean.startsWith("..")) {
    return { error: "invalid path" };
  }
  return { path: clean };
}

/** Joins a validated relative path onto a skill directory (posix rel → OS path). */
export function joinSkillPath(skillRoot: string, rel: string): string {
  return nodePath.join(skillRoot, ...rel.split("/"));
}

// --- directory walking ------------------------------------------------------

/**
 * Returns all entries under root (relative, sorted, '/' separated); directories
 * carry a trailing '/' so the frontend can render empty folders. Unreadable
 * entries are skipped. Mirrors walkSkillFiles.
 */
export async function walkSkillFiles(root: string): Promise<string[]> {
  const entries: string[] = [];
  async function walk(dir: string, prefix: string): Promise<void> {
    let list: import("node:fs").Dirent[];
    try {
      list = await fsp.readdir(dir, { withFileTypes: true });
    } catch {
      return; // skip unreadable dirs
    }
    list.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    for (const d of list) {
      const rel = prefix === "" ? d.name : `${prefix}/${d.name}`;
      if (d.isDirectory()) {
        entries.push(rel + "/");
        await walk(nodePath.join(dir, d.name), rel);
      } else {
        entries.push(rel);
      }
    }
  }
  await walk(root, "");
  return entries;
}

// --- creation scaffold ------------------------------------------------------

export interface CreateSkillInput {
  name: string;
  description: string;
  license?: string;
  compatibility?: string;
  mcps?: string[];
  instructions?: string;
}

/** Builds a spec-compliant SKILL.md (frontmatter + body; scaffolded if no body). */
export function buildSkillMD(c: CreateSkillInput): string {
  let sb = "---\n";
  sb += `name: ${c.name}\n`;
  sb += `description: ${c.description}\n`;
  if (c.license) sb += `license: ${c.license}\n`;
  if (c.compatibility) sb += `compatibility: ${c.compatibility}\n`;
  const mcps = (c.mcps ?? []).map((s) => s.trim()).filter((s) => s !== "");
  if (mcps.length > 0) sb += `mcps: ${mcps.join(", ")}\n`;
  sb += "---\n";
  if (c.instructions && c.instructions.trim() !== "") {
    sb += c.instructions;
  } else {
    sb += `## ${c.name}\n\n`;
    sb += "<!-- Describe step-by-step instructions in Markdown. -->\n\n";
    sb += "1. \n2. \n3. \n";
  }
  return sb;
}
