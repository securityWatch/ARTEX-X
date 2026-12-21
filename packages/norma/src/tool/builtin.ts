import { spawn } from "node:child_process";
import { promises as fs } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import type { CoreTool, ToolContext, ToolResult } from "./types.js";

// Built-in filesystem + shell tools, ported from norma/tool (files.go, ls.go,
// search.go, bash.go, multiedit.go). Names match the reference (Read/Write/Edit/
// MultiEdit/LS/Glob/Grep/Bash) so model prompts and compaction's compactable-tool
// set line up. Paths resolve against ToolContext.workingDir (default process.cwd).

const MAX_LINE_LEN = 2000;
const DEFAULT_READ_LIMIT = 2000;
const DEFAULT_TIMEOUT_MS = 120_000;
const MAX_TIMEOUT_MS = 600_000;

/**
 * Worker egress/command guard for the multi-tenant deployment. By default the
 * shell must not be able to reach the orchestrator host, sibling Docker networks,
 * the control-plane database, or open a public reverse tunnel. Set
 * ARTEX_X_WORKER_ALLOW_PRIVATE=1 for an explicitly authorized internal test.
 */
function isBlockedWorkerCommand(command: string): string | null {
  if (process.env.ARTEX_X_WORKER_ALLOW_PRIVATE === "1") return null;
  const privateTarget =
    /\b(?:10\.\d{1,3}|127\.\d{1,3}|192\.168\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3})\.\d{1,3}\b/;
  if (privateTarget.test(command)) return "private-network target blocked by worker guard";
  if (/\b(?:pinggy\.io|ngrok|cloudflared|localtunnel|socat|chisel|frpc?)\b/i.test(command))
    return "reverse tunnel / tunneling client blocked by worker guard";
  if (/\bssh\b[^\n]*\s-R\b/i.test(command)) return "reverse SSH tunnel blocked by worker guard";
  if (/\b(?:deploy-postgres|postgres|ARTEX_X_PG_DSN|ARTEX_PG_DSN|POSTGRES_PASSWORD|PGPASSWORD)\b/i.test(command))
    return "control-plane database reference blocked by worker guard";
  if (/\/app\/(?:keys|data\/traffic|data\/evidence|data\/archives)\b/i.test(command))
    return "control-plane filesystem path blocked by worker guard";
  if (/\/proc\/1\/environ\b/i.test(command)) return "API process environment blocked by worker guard";
  return null;
}

function resolvePath(ctx: ToolContext, p: string): string {
  const resolved = resolve(isAbsolute(p) ? p : join(ctx.workingDir ?? process.cwd(), p));
  if (ctx.allowedRoots && ctx.allowedRoots.length > 0) {
    const allowed = ctx.allowedRoots.some((root) => {
      const r = resolve(root);
      return resolved === r || resolved.startsWith(r + sep);
    });
    if (!allowed) throw new Error(`path outside worker workspace: ${p}`);
  }
  return resolved;
}

/** Do not leak control-plane credentials or the API process environment to a
 *  shell command. Proxy/TLS settings supplied by the traffic manager are kept. */
function safeShellEnv(ctx: ToolContext): Record<string, string | undefined> {
  const secretKey =
    /(^|_)(API_?KEY|TOKEN|SECRET|PASSWORD|PASSWD|DSN|DATABASE_URL|PRIVATE_KEY|ACCESS_KEY|SECRET_KEY|CREDENTIAL)(_|$)/i;
  const deniedPrefix = /^(ARTEX_X_LLM_|ARTEX_LLM_|OPENAI_|POSTGRES_|PGPASSWORD|PGUSER|PGHOST|PGDATABASE|AWS_|AZURE_|GOOGLE_|GCP_)/i;
  const out: Record<string, string | undefined> = {};
  for (const [key, value] of Object.entries(process.env)) {
    if (value === undefined) continue;
    if (secretKey.test(key) || deniedPrefix.test(key)) continue;
    out[key] = value;
  }
  out.HOME = "/tmp";
  out.PWD = ctx.workingDir ?? process.cwd();
  for (const [key, value] of Object.entries(ctx.env ?? {})) {
    if (secretKey.test(key)) continue;
    out[key] = value;
  }
  return out;
}

function err(content: string): ToolResult {
  return { content, isError: true };
}

function ok(content: string): ToolResult {
  return { content };
}

function asObject(input: unknown): Record<string, unknown> {
  return input && typeof input === "object" ? (input as Record<string, unknown>) : {};
}

function str(o: Record<string, unknown>, k: string): string {
  const v = o[k];
  return typeof v === "string" ? v : "";
}

function num(o: Record<string, unknown>, k: string): number {
  const v = o[k];
  return typeof v === "number" && Number.isFinite(v) ? v : 0;
}

function bool(o: Record<string, unknown>, k: string): boolean {
  return o[k] === true;
}

function isBinary(buf: Buffer): boolean {
  const n = Math.min(buf.length, 8000);
  for (let i = 0; i < n; i++) if (buf[i] === 0) return true;
  return false;
}

// --- Read -------------------------------------------------------------------

export function ReadTool(): CoreTool {
  return {
    name: "Read",
    description:
      "Reads a file from the local filesystem and returns its contents with line numbers. Use offset/limit for large files. Always read a file before editing it.",
    isReadOnly: true,
    isConcurrencySafe: true,
    inputSchema: {
      type: "object",
      properties: {
        file_path: { type: "string", description: "Path to the file to read." },
        offset: { type: "integer", description: "1-based line to start from." },
        limit: { type: "integer", description: "Max lines to read (default 2000)." },
      },
      required: ["file_path"],
    },
    async call(input, ctx) {
      const o = asObject(input);
      const filePath = str(o, "file_path");
      if (!filePath) return err("Error: file_path is required");
      const path = resolvePath(ctx, filePath);
      let stat;
      try {
        stat = await fs.stat(path);
      } catch (e) {
        return err(`Error reading ${filePath}: ${(e as Error).message}`);
      }
      if (stat.isDirectory()) {
        return err(`Error: ${filePath} is a directory, not a file. Use LS or Glob to list its contents.`);
      }
      const data = await fs.readFile(path);
      if (isBinary(data)) return ok(`[binary file ${filePath} not shown — ${data.length} bytes]`);
      const lines = data.toString("utf8").split("\n");
      let start = num(o, "offset") > 0 ? num(o, "offset") - 1 : 0;
      if (start > lines.length) start = lines.length;
      let limit = num(o, "limit");
      if (limit <= 0) limit = DEFAULT_READ_LIMIT;
      const end = Math.min(start + limit, lines.length);
      const out: string[] = [];
      for (let i = start; i < end; i++) {
        let line = lines[i] ?? "";
        if (line.length > MAX_LINE_LEN) line = line.slice(0, MAX_LINE_LEN) + "… [line truncated]";
        out.push(`${String(i + 1).padStart(6, "\t")}${line}`);
      }
      if (out.length === 0) {
        return ok(data.length === 0 ? "(file is empty)" : "(no lines in the requested range)");
      }
      return ok(out.join("\n"));
    },
  };
}

// --- Write ------------------------------------------------------------------

export function WriteTool(): CoreTool {
  return {
    name: "Write",
    description:
      "Writes a file to the local filesystem, creating parent directories and overwriting any existing file. Prefer Edit for modifying existing files.",
    inputSchema: {
      type: "object",
      properties: {
        file_path: { type: "string", description: "Path of the file to write." },
        content: { type: "string", description: "Full contents to write." },
      },
      required: ["file_path", "content"],
    },
    async call(input, ctx) {
      const o = asObject(input);
      const filePath = str(o, "file_path");
      if (!filePath) return err("Error: file_path is required");
      const content = str(o, "content");
      const path = resolvePath(ctx, filePath);
      let existed = false;
      try {
        const info = await fs.stat(path);
        if (info.isDirectory()) return err(`Error: ${filePath} is an existing directory, not a file.`);
        existed = true;
      } catch {
        // new file
      }
      try {
        await fs.mkdir(dirname(path), { recursive: true });
        await fs.writeFile(path, content, "utf8");
      } catch (e) {
        return err(`Error writing ${filePath}: ${(e as Error).message}`);
      }
      return ok(`${existed ? "Overwrote" : "Created"} ${filePath} (${Buffer.byteLength(content)} bytes)`);
    },
  };
}

// --- Edit -------------------------------------------------------------------

export function EditTool(): CoreTool {
  return {
    name: "Edit",
    description:
      "Performs an exact string replacement in a file. old_string must match exactly once unless replace_all is set. Read the file first so old_string matches precisely.",
    inputSchema: {
      type: "object",
      properties: {
        file_path: { type: "string", description: "Path of the file to edit." },
        old_string: { type: "string", description: "Exact text to replace." },
        new_string: { type: "string", description: "Replacement text." },
        replace_all: { type: "boolean", description: "Replace all occurrences." },
      },
      required: ["file_path", "old_string", "new_string"],
    },
    async call(input, ctx) {
      const o = asObject(input);
      const filePath = str(o, "file_path");
      const oldString = str(o, "old_string");
      const newString = str(o, "new_string");
      if (oldString === newString) return err("Error: old_string and new_string are identical");
      const path = resolvePath(ctx, filePath);
      let content: string;
      try {
        content = await fs.readFile(path, "utf8");
      } catch (e) {
        return err(`Error reading ${filePath}: ${(e as Error).message}`);
      }
      const parts = content.split(oldString);
      const count = parts.length - 1;
      if (count === 0) return err(`Error: old_string not found in ${filePath}`);
      if (count > 1 && !bool(o, "replace_all")) {
        return err(`Error: old_string is not unique in ${filePath} (${count} matches); add context or set replace_all`);
      }
      const updated = bool(o, "replace_all") ? parts.join(newString) : content.replace(oldString, newString);
      try {
        await fs.writeFile(path, updated, "utf8");
      } catch (e) {
        return err(`Error writing ${filePath}: ${(e as Error).message}`);
      }
      return ok(`Edited ${filePath} (${bool(o, "replace_all") ? count : 1} replacement(s))`);
    },
  };
}

// --- MultiEdit --------------------------------------------------------------

export function MultiEditTool(): CoreTool {
  return {
    name: "MultiEdit",
    description:
      "Applies a sequence of exact string replacements to a single file atomically. Each edit's old_string must be found; edits are applied in order.",
    inputSchema: {
      type: "object",
      properties: {
        file_path: { type: "string", description: "Path of the file to edit." },
        edits: {
          type: "array",
          description: "Ordered list of edits.",
          items: {
            type: "object",
            properties: {
              old_string: { type: "string" },
              new_string: { type: "string" },
              replace_all: { type: "boolean" },
            },
            required: ["old_string", "new_string"],
          },
        },
      },
      required: ["file_path", "edits"],
    },
    async call(input, ctx) {
      const o = asObject(input);
      const filePath = str(o, "file_path");
      const edits = Array.isArray(o.edits) ? o.edits : [];
      if (edits.length === 0) return err("Error: edits is required and must be non-empty");
      const path = resolvePath(ctx, filePath);
      let content: string;
      try {
        content = await fs.readFile(path, "utf8");
      } catch (e) {
        return err(`Error reading ${filePath}: ${(e as Error).message}`);
      }
      let total = 0;
      for (let i = 0; i < edits.length; i++) {
        const e = asObject(edits[i]);
        const oldS = str(e, "old_string");
        const newS = str(e, "new_string");
        if (oldS === newS) return err(`Error: edit #${i + 1} old_string and new_string are identical`);
        const count = content.split(oldS).length - 1;
        if (count === 0) return err(`Error: edit #${i + 1} old_string not found in ${filePath}`);
        if (count > 1 && !bool(e, "replace_all")) {
          return err(`Error: edit #${i + 1} old_string is not unique in ${filePath} (${count} matches)`);
        }
        content = bool(e, "replace_all") ? content.split(oldS).join(newS) : content.replace(oldS, newS);
        total += count;
      }
      try {
        await fs.writeFile(path, content, "utf8");
      } catch (e) {
        return err(`Error writing ${filePath}: ${(e as Error).message}`);
      }
      return ok(`Multi-edited ${filePath} (${edits.length} edit(s), ${total} replacement(s))`);
    },
  };
}

// --- LS ---------------------------------------------------------------------

export function LSTool(): CoreTool {
  return {
    name: "LS",
    description: "Lists the entries of a directory (files and subdirectories). Directories are suffixed with '/'.",
    isReadOnly: true,
    isConcurrencySafe: true,
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Directory to list (default: working directory)." },
      },
    },
    async call(input, ctx) {
      const o = asObject(input);
      const target = str(o, "path") || ".";
      const dir = resolvePath(ctx, target);
      let entries;
      try {
        entries = await fs.readdir(dir, { withFileTypes: true });
      } catch (e) {
        return err(`Error listing ${target}: ${(e as Error).message}`);
      }
      if (entries.length === 0) return ok("(empty directory)");
      const lines = entries
        .map((d) => (d.isDirectory() ? `${d.name}/` : d.name))
        .sort((a, b) => a.localeCompare(b));
      return ok(lines.join("\n"));
    },
  };
}

// --- Glob -------------------------------------------------------------------

// Minimal glob→RegExp: supports ** (any depth), * (no slash), ? (single char).
function globToRegExp(pattern: string): RegExp {
  let re = "";
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i];
    if (c === "*") {
      if (pattern[i + 1] === "*") {
        re += ".*";
        i++;
        if (pattern[i + 1] === "/") i++;
      } else {
        re += "[^/]*";
      }
    } else if (c === "?") {
      re += "[^/]";
    } else if ("\\^$.|+()[]{}".includes(c as string)) {
      re += "\\" + c;
    } else {
      re += c;
    }
  }
  return new RegExp(`^${re}$`);
}

async function* walk(root: string): AsyncGenerator<string> {
  let entries;
  try {
    entries = await fs.readdir(root, { withFileTypes: true });
  } catch {
    return;
  }
  for (const d of entries) {
    const full = join(root, d.name);
    if (d.isDirectory()) yield* walk(full);
    else if (d.isFile()) yield full;
  }
}

export function GlobTool(): CoreTool {
  return {
    name: "Glob",
    description: "Finds files whose path matches a glob pattern (supports *, **, ?). Results are returned relative to the search root.",
    isReadOnly: true,
    isConcurrencySafe: true,
    inputSchema: {
      type: "object",
      properties: {
        pattern: { type: "string", description: "Glob pattern, e.g. 'src/**/*.ts'." },
        path: { type: "string", description: "Directory to search from (default: working directory)." },
      },
      required: ["pattern"],
    },
    async call(input, ctx) {
      const o = asObject(input);
      const pattern = str(o, "pattern");
      if (!pattern) return err("Error: pattern is required");
      const root = resolvePath(ctx, str(o, "path") || ".");
      const re = globToRegExp(pattern.includes("/") ? pattern : `**/${pattern}`);
      const matches: string[] = [];
      for await (const full of walk(root)) {
        const rel = relative(root, full).split("\\").join("/");
        if (re.test(rel) || re.test(full.split("\\").join("/"))) matches.push(rel);
        if (matches.length >= 5000) break;
      }
      if (matches.length === 0) return ok("(no matches)");
      matches.sort((a, b) => a.localeCompare(b));
      return ok(matches.join("\n"));
    },
  };
}

// --- Grep -------------------------------------------------------------------

export function GrepTool(): CoreTool {
  return {
    name: "Grep",
    description:
      "Searches file contents for a regular expression. Returns matching lines as 'path:line: text'. Use glob to restrict which files are scanned.",
    isReadOnly: true,
    isConcurrencySafe: true,
    inputSchema: {
      type: "object",
      properties: {
        pattern: { type: "string", description: "Regular expression to search for." },
        path: { type: "string", description: "Directory to search from (default: working directory)." },
        glob: { type: "string", description: "Optional file glob filter, e.g. '*.ts'." },
      },
      required: ["pattern"],
    },
    async call(input, ctx) {
      const o = asObject(input);
      const pattern = str(o, "pattern");
      if (!pattern) return err("Error: pattern is required");
      let re: RegExp;
      try {
        re = new RegExp(pattern);
      } catch (e) {
        return err(`Error: invalid regex: ${(e as Error).message}`);
      }
      const root = resolvePath(ctx, str(o, "path") || ".");
      const fileGlob = str(o, "glob");
      const fileRe = fileGlob ? globToRegExp(fileGlob.includes("/") ? fileGlob : `**/${fileGlob}`) : undefined;
      const out: string[] = [];
      for await (const full of walk(root)) {
        const rel = relative(root, full).split("\\").join("/");
        if (fileRe && !fileRe.test(rel)) continue;
        let buf: Buffer;
        try {
          buf = await fs.readFile(full);
        } catch {
          continue;
        }
        if (isBinary(buf)) continue;
        const lines = buf.toString("utf8").split("\n");
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i] ?? "";
          if (re.test(line)) {
            out.push(`${rel}:${i + 1}: ${line.length > 500 ? line.slice(0, 500) + "…" : line}`);
            if (out.length >= 2000) break;
          }
        }
        if (out.length >= 2000) break;
      }
      if (out.length === 0) return ok("(no matches)");
      return ok(out.join("\n"));
    },
  };
}

// --- Bash -------------------------------------------------------------------

export function BashTool(): CoreTool {
  return {
    name: "Bash",
    description:
      "Executes a shell command in the working directory and returns combined stdout and stderr. Use for running tests, builds, package managers, and git. Prefer the dedicated file tools for file work.",
    inputSchema: {
      type: "object",
      properties: {
        command: { type: "string", description: "The shell command to execute." },
        timeout_ms: { type: "integer", description: "Timeout in ms (default 120000, max 600000)." },
      },
      required: ["command"],
    },
    async call(input, ctx) {
      const o = asObject(input);
      const command = str(o, "command");
      if (!command.trim()) return err("Error: command is required");
      let timeout = num(o, "timeout_ms");
      if (timeout <= 0) timeout = DEFAULT_TIMEOUT_MS;
      if (timeout > MAX_TIMEOUT_MS) timeout = MAX_TIMEOUT_MS;
      return await runBash(command, timeout, ctx);
    },
  };
}

function runBash(command: string, timeout: number, ctx: ToolContext): Promise<ToolResult> {
  return new Promise((resolve) => {
    const blocked = isBlockedWorkerCommand(command);
    if (blocked) {
      resolve(err(`blocked: ${blocked}`));
      return;
    }
    const runAsRoot = typeof process.getuid === "function" && process.getuid() === 0;
    const uid = runAsRoot && Number.isInteger(ctx.workerUid) && (ctx.workerUid ?? 0) > 0 ? ctx.workerUid : undefined;
    const gid = runAsRoot && Number.isInteger(ctx.workerGid) && (ctx.workerGid ?? 0) > 0 ? ctx.workerGid : undefined;
    const child = spawn(command, {
      shell: true,
      cwd: ctx.workingDir ?? process.cwd(),
      env: safeShellEnv(ctx),
      ...(uid !== undefined ? { uid, gid } : {}),
    });
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    const cap = 200_000; // per-stream cap to avoid memory blowups
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, timeout);

    child.stdout.on("data", (d: Buffer) => {
      if (stdout.length < cap) stdout += d.toString("utf8");
    });
    child.stderr.on("data", (d: Buffer) => {
      if (stderr.length < cap) stderr += d.toString("utf8");
    });
    const onAbort = (): void => {
      child.kill("SIGKILL");
    };
    ctx.signal?.addEventListener("abort", onAbort, { once: true });

    child.on("error", (e) => {
      clearTimeout(timer);
      ctx.signal?.removeEventListener("abort", onAbort);
      resolve(err(`Error: failed to run: ${e.message}`));
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      ctx.signal?.removeEventListener("abort", onAbort);
      const combined = (stdout + stderr).trimEnd();
      if (timedOut) {
        resolve(err(`${combined}\n\n[command timed out after ${timeout}ms]`));
        return;
      }
      if (code && code !== 0) {
        resolve(err(`${combined || "(no output)"}\n\n[exit code ${code}]`));
        return;
      }
      resolve(ok(combined.trim().length === 0 ? "(command produced no output)" : combined));
    });
  });
}

// --- factory ----------------------------------------------------------------

export function builtinTools(): CoreTool[] {
  return [ReadTool(), WriteTool(), EditTool(), MultiEditTool(), LSTool(), GlobTool(), GrepTool(), BashTool()];
}
