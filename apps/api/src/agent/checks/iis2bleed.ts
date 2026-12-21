import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { promisify } from "node:util";
import type { CoreTool, ToolContext, ToolResult } from "@artex-x/norma";

// CVE-2026-145705 (IIS2Bleed, http.sys HTTP/2 multi-Range over-read).
//
// This is an INTEGRATION WRAPPER ONLY. It does not embed the exploit: it invokes
// an operator-supplied, already-validated helper (point ARTEX_X_IIS2BLEED_HELPER
// at the reviewed script) with a sanitized environment and a fixed argument set,
// and relays its structured output. The RCE/ViewState-MAC verification path is
// deliberately never invoked (no --verify-page), so this stays a disclosure probe.
//
// If no helper is configured the tool reports "skipped" rather than doing anything.

const pexec = promisify(execFile);
const HELPER = process.env.ARTEX_X_IIS2BLEED_HELPER ?? "";

function sanitizedEnv(ctx: ToolContext): Record<string, string> {
  const env: Record<string, string> = {
    PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
    HOME: "/tmp",
    LANG: "C",
  };
  for (const k of ["SSL_CERT_FILE", "SSL_CERT_DIR"]) {
    const v = ctx.env?.[k];
    if (v) env[k] = v;
  }
  return env;
}

export function iis2bleedProbe(): CoreTool {
  return {
    name: "iis2bleed_probe",
    description:
      "探测 CVE-2026-145705(http.sys HTTP/2 多段 Range 越界读)导致的受保护文件泄露。" +
      "这是【集成包装】：调用运维提供并已评审的 helper(ARTEX_X_IIS2BLEED_HELPER)，只做泄露探测、不执行 RCE/ViewState 校验；" +
      "未配置 helper 时返回 skipped。仅在确认 http.sys/HTTP2 的目标上使用，并用返回的 sha/证据做确证后再 report_finding。",
    inputSchema: {
      type: "object",
      properties: {
        base: { type: "string", description: "目标根 URL" },
        file: { type: "string", description: "受保护文件，默认 web.config" },
        expectedSha256: { type: "string", description: "期望文件 SHA-256(可选，供 helper 确证)" },
        timeoutMs: { type: "integer", description: "整体超时(默认 120000，最大 300000)" },
      },
      required: ["base"],
    },
    isReadOnly: false,
    isConcurrencySafe: false,
    call: async (input: unknown, ctx: ToolContext): Promise<ToolResult> => {
      const o = (input ?? {}) as Record<string, unknown>;
      const baseRaw = String(o.base ?? "").trim();
      const base = baseRaw.endsWith("/") ? baseRaw : baseRaw + "/";
      const file = String(o.file ?? "web.config").trim() || "web.config";
      let timeoutMs = Number(o.timeoutMs);
      if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) timeoutMs = 120000;
      if (timeoutMs > 300000) timeoutMs = 300000;

      if (!/^https?:\/\/[^/\s]+\/?$/i.test(base)) {
        return { content: "base 必须是 http(s) 根 URL", isError: true };
      }
      if (HELPER === "" || !existsSync(HELPER)) {
        return {
          content: JSON.stringify({
            skipped: true,
            reason: "未配置 ARTEX_X_IIS2BLEED_HELPER：需由运维提供已评审的 CVE-2026-145705 helper 后启用。",
          }),
        };
      }

      const dir = await mkdtemp(join(tmpdir(), "artex-iis2bleed-"));
      const jsonPath = join(dir, "result.json");
      // Fixed arg set — positional target + --file + --json. Never --verify-page.
      const args: string[] = [HELPER, base, "--file", file, "--json", jsonPath];
      if (typeof o.expectedSha256 === "string" && o.expectedSha256.trim() !== "") {
        args.push("--sha256", o.expectedSha256.trim());
      }
      try {
        const { stdout, stderr } = await pexec("python3", args, {
          timeout: timeoutMs,
          maxBuffer: 2 << 20,
          cwd: ctx.workingDir ?? "/tmp",
          env: sanitizedEnv(ctx),
          signal: ctx.signal,
        });
        let result: unknown = null;
        try {
          result = JSON.parse(await readFile(jsonPath, "utf8"));
        } catch {
          result = null; // helper didn't emit JSON; fall back to relayed output
        }
        const relay = `${stdout}\n${stderr}`.trim().slice(0, 4000);
        return {
          content: JSON.stringify({
            ran: true,
            helper: basename(HELPER),
            result,
            ...(result === null ? { output: relay } : {}),
          }),
        };
      } catch (e) {
        const err = e as NodeJS.ErrnoException;
        if (err.code === "ENOENT") {
          return { content: "python3 或 helper 不可执行", isError: true };
        }
        return { content: "iis2bleed helper 执行失败: " + err.message, isError: true };
      } finally {
        await rm(dir, { recursive: true, force: true }).catch(() => {});
      }
    },
  };
}
