import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { spawn, spawnSync } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Db } from "../db/pool.js";
import {
  createCustomTool,
  deleteCustomTool,
  getTool,
  listTools,
  toolUsageCounts,
  updateCustomTool,
  updateTool,
  upsertToolForce,
  type Tool,
} from "../db/tools.js";
import { getSetting, setSetting } from "../db/settings.js";
import { writeErr, writeJSON } from "../http.js";
import { SYSTEM_TOOL_CATALOG } from "../agent/toolCatalog.js";

// Tool catalog + custom tools REST (mirrors server/server_mgmt.go pgListTools/
// pgUpdateTool/pgResetTool, server/customtool.go, and server.go pgDetectPython).
// The built-in tool catalog is NOT seeded this milestone — a fresh DB lists [].
// Custom tools (system=false) carry an exec spec dispatched per kind: command
// (rendered bash), script (python), http (native request), shell (declaration
// only). The /custom/test endpoint runs an unsaved exec spec once (dry-run).

export interface ToolRoutesDeps {
  pool: Db;
}

// Same rule as agent keys: lower-case letter start, then lower/digit/underscore.
const TOOL_KEY_RE = /^[a-z][a-z0-9_]*$/;
const PYTHON_SETTING = "python_interpreter";

// The built-in/orchestration platform catalog mirrors the reference system tool
// set (agent/toolCatalog.ts). These seeds back /reset (404 for a non-catalog key)
// and are inserted once at startup by seedToolCatalog().
interface BuiltinToolSeed {
  key: string;
  desc: string;
  schema: unknown;
  agents: string[];
}
const BUILTIN_TOOL_SEEDS: BuiltinToolSeed[] = SYSTEM_TOOL_CATALOG.map((t) => ({
  key: t.key,
  desc: t.description,
  schema: t.schema,
  agents: t.agents,
}));

function keyParam(req: FastifyRequest): string {
  return (req.params as { key?: string }).key ?? "";
}

function str(v: unknown): string {
  return typeof v === "string" ? v : v === undefined || v === null ? "" : String(v);
}
function bool(v: unknown): boolean {
  return !!v;
}
function strArr(v: unknown): string[] {
  return Array.isArray(v) ? v.map((x) => String(x)) : [];
}

function toolDTO(t: Tool, calls: number): Record<string, unknown> {
  return {
    key: t.key,
    system: t.system,
    description: t.description,
    schema: t.schema,
    agents: t.agents,
    enabled: t.enabled,
    kind: t.kind,
    exec: t.exec,
    deferred: t.deferred,
    calls,
  };
}

interface CustomToolReq {
  key: string;
  description: string;
  schema: unknown;
  agents: string[];
  enabled: boolean;
  kind: string;
  exec: unknown;
  deferred: boolean;
}

function parseCustomTool(b: Record<string, unknown>): CustomToolReq {
  return {
    key: str(b.key).trim(),
    description: str(b.description),
    schema: b.schema ?? {},
    agents: strArr(b.agents),
    enabled: bool(b.enabled),
    kind: str(b.kind),
    exec: b.exec ?? {},
    deferred: bool(b.deferred),
  };
}

const VALID_KINDS = new Set(["command", "script", "http", "shell"]);

/** True when raw is a JSON-Schema object with ≥1 property (http tools require it). */
function hasSchemaProps(raw: unknown): boolean {
  if (!raw || typeof raw !== "object") return false;
  const props = (raw as Record<string, unknown>).properties;
  return !!props && typeof props === "object" && Object.keys(props as object).length > 0;
}

// --- exec rendering --------------------------------------------------------

function identity(s: string): string {
  return s;
}
/** Single-quotes a value for safe shell interpolation (POSIX). */
function shellQuote(s: string): string {
  return "'" + s.replace(/'/g, `'\\''`) + "'";
}

function valToStr(v: unknown): string {
  const sv = scalarStr(v);
  if (sv !== null) return sv;
  return JSON.stringify(v);
}
/** Returns the string form for scalars, or null for arrays/objects. */
function scalarStr(v: unknown): string | null {
  if (typeof v === "string") return v;
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") return Number.isInteger(v) ? String(v) : String(v);
  if (v === null || v === undefined) return "";
  return null;
}
/** Replaces {name} placeholders with each param's rendered (quoted) value. */
function renderTemplate(tmpl: string, params: Record<string, unknown>, quote: (s: string) => string): string {
  let out = tmpl;
  for (const [k, v] of Object.entries(params)) {
    out = out.split("{" + k + "}").join(quote(valToStr(v)));
  }
  return out;
}

interface ExecResult {
  output: string;
  is_error: boolean;
}

interface RunResult {
  output: string;
  timedOut: boolean;
  exitError: string;
}

/** Runs a child process, merging stdout+stderr, with a hard timeout kill. */
function runProcess(
  cmd: string,
  args: string[],
  opts: { cwd?: string; env?: Record<string, string>; input?: string; timeoutMs: number },
): Promise<RunResult> {
  return new Promise((resolve) => {
    let child;
    try {
      child = spawn(cmd, args, { cwd: opts.cwd, env: { ...process.env, ...(opts.env ?? {}) } });
    } catch (e) {
      resolve({ output: (e as Error).message, timedOut: false, exitError: (e as Error).message });
      return;
    }
    let out = "";
    let timedOut = false;
    let settled = false;
    const finish = (exitError: string): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ output: out, timedOut, exitError });
    };
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, opts.timeoutMs);
    child.stdout?.on("data", (d: Buffer) => {
      out += d.toString();
    });
    child.stderr?.on("data", (d: Buffer) => {
      out += d.toString();
    });
    child.stdin?.on("error", () => {
      /* client may close early; ignore EPIPE */
    });
    if (opts.input !== undefined) {
      try {
        child.stdin?.write(opts.input);
      } catch {
        /* ignore */
      }
    }
    child.stdin?.end();
    child.on("error", (e: Error) => finish(e.message));
    child.on("close", (code: number | null, signal: NodeJS.Signals | null) => {
      finish(timedOut || code === 0 ? "" : `exit code ${code ?? signal}`);
    });
  });
}

function detectPython(): string {
  for (const cand of ["python3", "python"]) {
    const r = spawnSync(cand, ["--version"], { timeout: 3000 });
    if (r.status === 0) {
      const w = spawnSync("which", [cand], { encoding: "utf8", timeout: 3000 });
      const p = (w.stdout ?? "").trim();
      return p || cand;
    }
  }
  return "";
}

async function pythonInterpreter(pool: Db): Promise<string> {
  const v = await getSetting(pool, PYTHON_SETTING);
  if (v && v.trim() !== "") return v.trim();
  return detectPython();
}

async function runCommandTool(execRaw: unknown, params: Record<string, unknown>): Promise<ExecResult> {
  const spec = (execRaw ?? {}) as { command?: unknown; timeout_ms?: unknown };
  const tmpl = str(spec.command);
  if (tmpl.trim() === "") return { output: "command 为空", is_error: true };
  const cmd = renderTemplate(tmpl, params, shellQuote);
  const ms = Number(spec.timeout_ms);
  const timeoutMs = Number.isFinite(ms) && ms > 0 ? ms : 120000;
  const r = await runProcess("bash", ["-c", cmd], { timeoutMs });
  let out = r.output;
  if (r.timedOut) out += "\n... [超时终止] ...";
  else if (r.exitError) out += "\n[exit: " + r.exitError + "]";
  return { output: out, is_error: r.timedOut || !!r.exitError };
}

async function runScriptTool(
  pool: Db,
  key: string,
  execRaw: unknown,
  params: Record<string, unknown>,
): Promise<ExecResult> {
  const spec = (execRaw ?? {}) as { code?: unknown; timeout_ms?: unknown };
  const code = str(spec.code);
  if (code.trim() === "") return { output: "script code 为空", is_error: true };
  const interp = await pythonInterpreter(pool);
  if (interp === "") return { output: "未配置且未检测到 python 解释器(在系统配置里设置)", is_error: true };
  const dir = await mkdtemp(join(tmpdir(), `artex-x-tool-${key}-`));
  try {
    const file = join(dir, "tool.py");
    await writeFile(file, code, "utf8");
    const env: Record<string, string> = {};
    for (const [k, v] of Object.entries(params)) {
      const sv = scalarStr(v);
      if (sv !== null) env["TOOL_" + k.toUpperCase()] = sv;
    }
    const ms = Number(spec.timeout_ms);
    const timeoutMs = Number.isFinite(ms) && ms > 0 ? ms : 120000;
    const r = await runProcess(interp, [file], { input: JSON.stringify(params), env, timeoutMs });
    let out = r.output;
    if (r.timedOut) out += "\n... [超时终止] ...";
    else if (r.exitError) out += "\n[exit: " + r.exitError + "]";
    return { output: out, is_error: r.timedOut || !!r.exitError };
  } finally {
    await rm(dir, { recursive: true, force: true }).catch(() => {});
  }
}

async function runHTTPTool(execRaw: unknown, params: Record<string, unknown>): Promise<ExecResult> {
  const spec = (execRaw ?? {}) as {
    method?: unknown;
    url?: unknown;
    headers?: unknown;
    body?: unknown;
    timeout_ms?: unknown;
  };
  const method = str(spec.method).trim().toUpperCase() || "GET";
  const rawURL = renderTemplate(str(spec.url), params, identity).trim();
  if (rawURL === "") return { output: "http url 为空", is_error: true };
  const ms = Number(spec.timeout_ms);
  const timeoutMs = Number.isFinite(ms) && ms > 0 ? ms : 30000;
  const headers: Record<string, string> = {};
  if (spec.headers && typeof spec.headers === "object") {
    for (const [k, v] of Object.entries(spec.headers as Record<string, unknown>)) {
      headers[k] = renderTemplate(str(v), params, identity);
    }
  }
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const init: RequestInit = { method, headers, signal: controller.signal };
    const bodyTmpl = str(spec.body);
    if (bodyTmpl !== "") init.body = renderTemplate(bodyTmpl, params, identity);
    const resp = await fetch(rawURL, init);
    const text = await resp.text();
    const out = JSON.stringify({ status: resp.status, body: text.slice(0, 1 << 20) });
    return { output: out, is_error: false };
  } catch (e) {
    return { output: "请求失败: " + (e as Error).message, is_error: true };
  } finally {
    clearTimeout(timer);
  }
}

export function toolRoutes(app: FastifyInstance, deps: ToolRoutesDeps): void {
  const { pool } = deps;

  // --- tool catalog -------------------------------------------------------
  app.get("/api/tools", async (_req, reply: FastifyReply) => {
    const tools = await listTools(pool);
    let counts = new Map<string, number>();
    try {
      counts = await toolUsageCounts(pool);
    } catch {
      /* decoration is best-effort */
    }
    writeJSON(reply, 200, { tools: tools.map((t) => toolDTO(t, counts.get(t.key) ?? 0)) });
  });

  app.put("/api/tools/:key", async (req: FastifyRequest, reply: FastifyReply) => {
    const key = keyParam(req);
    const cur = await getTool(pool, key);
    if (!cur) {
      writeErr(reply, 404, "工具不存在: " + key);
      return;
    }
    const b = (req.body ?? {}) as Record<string, unknown>;
    await updateTool(pool, key, str(b.description), b.schema ?? {}, strArr(b.agents), bool(b.enabled));
    writeJSON(reply, 200, { ok: true });
  });

  app.post("/api/tools/:key/reset", async (req: FastifyRequest, reply: FastifyReply) => {
    const key = keyParam(req);
    const seed = BUILTIN_TOOL_SEEDS.find((s) => s.key === key);
    if (!seed) {
      writeErr(reply, 404, "非内置工具或不存在: " + key);
      return;
    }
    await upsertToolForce(pool, seed.key, seed.desc, seed.schema, seed.agents);
    writeJSON(reply, 200, { ok: true });
  });

  // --- custom tools -------------------------------------------------------
  app.post("/api/tools/custom", async (req: FastifyRequest, reply: FastifyReply) => {
    const t = parseCustomTool((req.body ?? {}) as Record<string, unknown>);
    if (!TOOL_KEY_RE.test(t.key)) {
      writeErr(reply, 400, "key 需小写字母开头，仅含小写字母/数字/下划线");
      return;
    }
    if (!VALID_KINDS.has(t.kind)) {
      writeErr(reply, 400, "kind 需为 command / script / http / shell");
      return;
    }
    if (t.kind === "http" && !hasSchemaProps(t.schema)) {
      writeErr(reply, 400, "http 工具必须提供参数 JSON Schema(不能留空)");
      return;
    }
    if ((await getTool(pool, t.key)) !== null) {
      writeErr(reply, 409, "该 key 已存在(内置或自定义工具)");
      return;
    }
    await createCustomTool(pool, t);
    writeJSON(reply, 200, { key: t.key });
  });

  app.put("/api/tools/custom/:key", async (req: FastifyRequest, reply: FastifyReply) => {
    const key = keyParam(req);
    const existing = await getTool(pool, key);
    if (!existing || existing.system) {
      writeErr(reply, 400, "只能编辑自定义工具");
      return;
    }
    const t = parseCustomTool((req.body ?? {}) as Record<string, unknown>);
    if (!VALID_KINDS.has(t.kind)) {
      writeErr(reply, 400, "kind 需为 command / script / http / shell");
      return;
    }
    if (t.kind === "http" && !hasSchemaProps(t.schema)) {
      writeErr(reply, 400, "http 工具必须提供参数 JSON Schema(不能留空)");
      return;
    }
    await updateCustomTool(pool, { ...t, key });
    writeJSON(reply, 200, { ok: true });
  });

  app.delete("/api/tools/custom/:key", async (req: FastifyRequest, reply: FastifyReply) => {
    const key = keyParam(req);
    await deleteCustomTool(pool, key);
    writeJSON(reply, 200, { deleted: key });
  });

  // Dry-run: execute an unsaved exec spec with sample params, no persistence.
  app.post("/api/tools/custom/test", async (req: FastifyRequest, reply: FastifyReply) => {
    const b = (req.body ?? {}) as Record<string, unknown>;
    const kind = str(b.kind);
    const execRaw = b.exec ?? {};
    const params: Record<string, unknown> =
      b.params && typeof b.params === "object" ? (b.params as Record<string, unknown>) : {};
    let res: ExecResult;
    switch (kind) {
      case "command":
        res = await runCommandTool(execRaw, params);
        break;
      case "script":
        res = await runScriptTool(pool, "test", execRaw, params);
        break;
      case "http":
        res = await runHTTPTool(execRaw, params);
        break;
      case "shell":
        writeErr(reply, 400, "shell 类型工具是 bash 环境声明，无可执行内容");
        return;
      default:
        writeErr(reply, 400, "未知工具类型: " + kind);
        return;
    }
    writeJSON(reply, 200, { output: res.output, is_error: res.is_error });
  });

  // --- python interpreter detection --------------------------------------
  app.post("/api/settings/python/detect", async (_req: FastifyRequest, reply: FastifyReply) => {
    const p = detectPython();
    if (p === "") {
      writeErr(reply, 404, "未检测到 python(python3/python 均不在 PATH)");
      return;
    }
    await setSetting(pool, PYTHON_SETTING, p);
    writeJSON(reply, 200, { python_interpreter: p });
  });
}
