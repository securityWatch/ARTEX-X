import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { promisify } from "node:util";
import type { CoreTool, ToolContext, ToolResult } from "@artex-x/norma";

// Guarded nuclei executor (route: "keep nuclei as the executor, never its
// full-auto mode"). The engine — via rules or the LLM — decides WHICH templates
// to run; this tool only ever executes a bounded selection against a controlled
// template directory. It refuses to run without an explicit -id/-tags selector,
// so it can never degenerate into "fire all ~14k templates at every target".

const pexec = promisify(execFile);

/** Controlled template directory. NEVER accept a user-supplied -t path. */
const TEMPLATES_DIR_ENV = process.env.ARTEX_X_NUCLEI_TEMPLATES_DIR ?? "";
const TEMPLATE_DIR_CANDIDATES = ["/opt/artex-x/nuclei-templates", "/root/nuclei-templates", "/app/nuclei-templates"];
const NUCLEI_BIN = process.env.ARTEX_X_NUCLEI_BIN ?? "nuclei";

/** Resolve the fixed, operator-controlled template dir (env wins; else probe defaults). */
function resolveTemplatesDir(): string {
  if (TEMPLATES_DIR_ENV !== "") return TEMPLATES_DIR_ENV;
  for (const d of TEMPLATE_DIR_CANDIDATES) if (existsSync(d)) return d;
  return TEMPLATE_DIR_CANDIDATES[0]!;
}

// The community template tree is often mounted READ-ONLY, so custom templates
// (e.g. the CVE-2026-105519 one) must live in a separate WRITABLE controlled dir.
const CUSTOM_DIR_ENV = process.env.ARTEX_X_NUCLEI_CUSTOM_DIR ?? "";
const CUSTOM_DIR_CANDIDATES = ["/app/data/nuclei-templates", "/opt/artex-x/nuclei-templates-custom"];

/** Writable custom-template dirs (env wins; else probe). Only existing ones are used. */
function resolveCustomDirs(exclude: string): string[] {
  const picks = CUSTOM_DIR_ENV !== "" ? [CUSTOM_DIR_ENV] : CUSTOM_DIR_CANDIDATES;
  return picks.filter((d) => d !== exclude && existsSync(d));
}

// Tags that are always excluded: intrusive/DoS templates must never be part of
// an autonomous sweep. Fuzzing (dast) templates are likewise never auto-enabled.
const ALWAYS_EXCLUDE_TAGS = "dos,intrusive";
const MAX_SELECTORS = 50;
const MAX_HITS = 200;
const DEFAULT_SEVERITY = ["high", "critical"];
const ALLOWED_SEVERITY = new Set(["critical", "high", "medium", "low", "info"]);
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;
const TAG_RE = /^[A-Za-z0-9][A-Za-z0-9._-]*$/;

/**
 * Tech fingerprint → curated nuclei selection. This is the deterministic
 * baseline the planner/gate can use to guarantee "known tech ⇒ known checks run"
 * even if the LLM never thinks to. The AI path may additionally search templates.
 */
export const TECH_TEMPLATE_MAP: Record<string, { ids?: string[]; tags?: string[] }> = {
  iis: { ids: ["CVE-2026-105519", "CVE-2026-145705"] },
  "asp.net": { tags: ["aspnet", "dotnet", "iis"] },
  wordpress: { tags: ["wordpress"] },
  nginx: { tags: ["nginx"] },
  tomcat: { tags: ["tomcat"] },
  jenkins: { tags: ["jenkins"] },
  spring: { tags: ["spring"] },
};

function asStringArray(v: unknown): string[] {
  if (Array.isArray(v)) return v.map((x) => String(x).trim()).filter((s) => s !== "");
  if (typeof v === "string") return v.split(",").map((s) => s.trim()).filter((s) => s !== "");
  return [];
}

function isHttpTarget(u: string): boolean {
  try {
    const p = new URL(u);
    return (p.protocol === "http:" || p.protocol === "https:") && !p.username && !p.password;
  } catch {
    return false;
  }
}

/** Minimal, secret-free env: never spread process.env (that leaks JWT/DB/LLM keys). */
function sanitizedEnv(ctx: ToolContext): Record<string, string> {
  const env: Record<string, string> = {
    PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
    HOME: "/tmp",
    LANG: "C",
  };
  const proxyKeys = ["HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR"];
  for (const k of proxyKeys) {
    const v = ctx.env?.[k];
    if (v) env[k] = v;
  }
  return env;
}

interface NucleiHit {
  template: string;
  matched: string;
  severity: string;
  name: string;
  extracted?: string[];
}

function compactHit(rec: Record<string, unknown>): NucleiHit {
  const info = (rec.info ?? {}) as Record<string, unknown>;
  const hit: NucleiHit = {
    template: String(rec["template-id"] ?? rec.templateID ?? ""),
    matched: String(rec["matched-at"] ?? rec["matched"] ?? ""),
    severity: String(info.severity ?? ""),
    name: String(info.name ?? ""),
  };
  const ex = rec["extracted-results"];
  if (Array.isArray(ex) && ex.length > 0) hit.extracted = ex.map(String).slice(0, 20);
  return hit;
}

export function nucleiScan(): CoreTool {
  return {
    name: "nuclei_scan",
    description:
      "用受控 nuclei 执行器跑【指定】模板做定向广度扫描（仅受控模板目录，不接受任意 -t 路径）。" +
      "必须显式给出 templateIds 或 tags 之一——不给选择器会被拒绝，以避免把全部模板狂打一遍。" +
      "默认只跑 high/critical、自动排除 dos/intrusive、关闭 interactsh 反连；发现命中后仍需确证再 report_finding。" +
      "适用：已知技术栈/指纹后的定向 CVE 覆盖（如 IIS→CVE-2026-105519）。协议怪例(如 http.sys 多段Range)用专用工具。",
    inputSchema: {
      type: "object",
      properties: {
        target: { type: "string", description: "目标 URL（http/https）" },
        templateIds: { type: "array", items: { type: "string" }, description: "模板 id 列表，如 [\"CVE-2026-105519\"]（与 tags 二选一或并用）" },
        tags: { type: "array", items: { type: "string" }, description: "模板标签，如 [\"cve\",\"iis\"]" },
        severity: { type: "string", description: "严重度下限，逗号分隔，默认 high,critical；可选 critical/high/medium/low/info" },
        timeoutMs: { type: "integer", description: "整体超时(默认 180000，最大 600000)" },
      },
      required: ["target"],
    },
    isReadOnly: false,
    isConcurrencySafe: false,
    call: async (input: unknown, ctx: ToolContext): Promise<ToolResult> => {
      const o = (input ?? {}) as Record<string, unknown>;
      const target = String(o.target ?? "").trim();
      if (!isHttpTarget(target)) {
        return { content: "target 必须是合法 http(s) URL（且不含凭据）", isError: true };
      }

      const ids = Array.from(new Set(asStringArray(o.templateIds)));
      const tags = Array.from(new Set(asStringArray(o.tags)));
      if (ids.length === 0 && tags.length === 0) {
        return {
          content: JSON.stringify({
            skipped: true,
            reason: "未提供 templateIds 或 tags：拒绝全量模板扫描。请按目标技术栈给出定向选择器。",
          }),
        };
      }
      if (ids.length + tags.length > MAX_SELECTORS) {
        return { content: `选择器过多（>${MAX_SELECTORS}），请缩小范围`, isError: true };
      }
      for (const id of ids) if (!ID_RE.test(id)) return { content: `非法 templateId: ${id}`, isError: true };
      for (const t of tags) if (!TAG_RE.test(t)) return { content: `非法 tag: ${t}`, isError: true };

      let severity = asStringArray(o.severity);
      if (severity.length === 0) severity = DEFAULT_SEVERITY.slice();
      severity = severity.map((s) => s.toLowerCase()).filter((s) => ALLOWED_SEVERITY.has(s));
      if (severity.length === 0) severity = DEFAULT_SEVERITY.slice();

      const templatesDir = resolveTemplatesDir();
      if (!existsSync(templatesDir)) {
        return {
          content: JSON.stringify({ error: `受控模板目录不存在: ${templatesDir}`, hint: "设置 ARTEX_X_NUCLEI_TEMPLATES_DIR 指向已部署的模板目录" }),
          isError: true,
        };
      }

      let timeoutMs = Number(o.timeoutMs);
      if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) timeoutMs = 180000;
      if (timeoutMs > 600000) timeoutMs = 600000;

      const customDirs = resolveCustomDirs(templatesDir);
      const args: string[] = [
        "-u", target,
        "-jsonl", "-silent", "-no-color",
        "-t", templatesDir, // controlled community dir (often read-only)
        "-severity", severity.join(","),
        "-etags", ALWAYS_EXCLUDE_TAGS, // hard-exclude intrusive/dos
        "-rl", "50", "-timeout", "8", "-retries", "1",
        "-no-interactsh", // no OOB callbacks by default
        // execFile leaves stdin as an open pipe that never reaches EOF, so
        // without this nuclei blocks forever "reading targets from stdin".
        "-no-stdin",
      ];
      for (const d of customDirs) args.push("-t", d); // writable custom dir(s)
      for (const id of ids) args.push("-id", id);
      if (tags.length > 0) args.push("-tags", tags.join(","));

      try {
        const { stdout, stderr } = await pexec(NUCLEI_BIN, args, {
          timeout: timeoutMs,
          maxBuffer: 4 << 20,
          cwd: ctx.workingDir ?? "/tmp",
          env: sanitizedEnv(ctx),
          signal: ctx.signal,
        });
        const hits: NucleiHit[] = [];
        for (const line of stdout.split("\n")) {
          const s = line.trim();
          if (!s) continue;
          try {
            hits.push(compactHit(JSON.parse(s) as Record<string, unknown>));
          } catch {
            /* skip non-JSON line */
          }
          if (hits.length >= MAX_HITS) break;
        }
        return {
          content: JSON.stringify({
            count: hits.length,
            selection: { templateIds: ids, tags, severity },
            hits,
            ...(hits.length === 0 && stderr.trim() !== "" ? { stderr: stderr.trim().slice(0, 400) } : {}),
          }),
        };
      } catch (e) {
        const err = e as NodeJS.ErrnoException & { killed?: boolean; stderr?: string; stdout?: string };
        if (err.code === "ENOENT") {
          return { content: `nuclei 未安装或不在 PATH（${NUCLEI_BIN}）`, isError: true };
        }
        const stderr = String(err.stderr ?? "");
        // nuclei exits 1 with "no templates provided for scan" when the selection
        // matches nothing in the controlled dirs — that is a clean no-match, not a
        // failure: report it as skipped so the planner can move on.
        if (/no templates provided for scan/i.test(stderr) || /no templates provided/i.test(err.message)) {
          return {
            content: JSON.stringify({
              count: 0,
              skipped: true,
              reason: "指定的 templateIds/tags 在受控模板目录中不存在或全部被排除",
              selection: { templateIds: ids, tags, severity },
            }),
          };
        }
        const tail = stderr.trim() !== "" ? `\n${stderr.trim().slice(0, 400)}` : "";
        return { content: `nuclei 执行失败: ${err.message}${tail}`, isError: true };
      }
    },
  };
}
