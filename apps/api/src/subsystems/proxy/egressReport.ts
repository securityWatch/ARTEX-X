import type { EgressProbeResult } from "./egress.js";
import { maskSecrets } from "./validate.js";

// Egress report helpers (mirrors server/egress_probe.go judgeEgress +
// egressWarnings). Pure functions so the report semantics are unit-testable
// separately from the network probe.

export interface EgressCheck {
  key: string;
  label: string;
  path?: string;
  skipped?: boolean;
  skip_reason?: string;
  skip_code?: string;
  result: EgressProbeResult;
}

export interface EgressReport {
  ok: boolean;
  capture: boolean;
  configured: string;
  agent_proxy: string;
  checks: EgressCheck[];
  warnings?: string[];
}

/** True when a URL's host is loopback (127.0.0.1 / ::1 / localhost). */
export function isLoopbackProxy(raw: string): boolean {
  let u: URL;
  try {
    u = new URL(raw.trim());
  } catch {
    return false;
  }
  const h = u.hostname.toLowerCase();
  if (h === "localhost") return true;
  return h === "127.0.0.1" || h === "::1";
}

/** The global check wins when present and not skipped; otherwise the direct check. */
export function judgeEgress(checks: EgressCheck[]): boolean {
  for (const c of checks) {
    if (c.key === "global" && !c.skipped) return c.result.ok;
  }
  for (const c of checks) {
    if (c.key === "direct") return c.result.ok;
  }
  return false;
}

export interface EgressWarningContext {
  capture: boolean;
  configured: string;
  savedProxy: string;
  pending: boolean;
}

/** Produces the "easy to miss" warnings shown under the egress test results. */
export function egressWarnings(checks: EgressCheck[], ctx: EgressWarningContext): string[] {
  const out: string[] = [];
  const safeSavedProxy = maskSecrets(ctx.savedProxy);

  if (ctx.pending) {
    if (ctx.configured === "") {
      out.push(`此地址尚未保存，Agent 当前仍使用 ${safeSavedProxy}。保存后即改为直连。`);
    } else if (ctx.savedProxy === "") {
      out.push("此地址尚未保存，Agent 当前仍为直连。上方结果对应输入框中的值，保存后生效。");
    } else {
      out.push(`此地址尚未保存，Agent 当前仍使用 ${safeSavedProxy}。上方结果对应输入框中的值，保存后生效。`);
    }
  }

  let directIP = "";
  let proxyIP = "";
  let proxyOK = false;
  for (const c of checks) {
    if (c.key === "direct") directIP = c.result.exit_ip ?? "";
    else if (c.key === "global" && !c.skipped) {
      proxyIP = c.result.exit_ip ?? "";
      proxyOK = c.result.ok;
    }
  }

  if (!ctx.capture && proxyOK && ctx.savedProxy.toLowerCase().startsWith("socks5")) {
    out.push(
      "当前是「关闭捕获 + socks5」：本测试用的是内置客户端（一定遵守代理），但 agent 的工具不一定——curl 能走，python urllib 会直接报错。要稳定生效请开启流量捕获（由 MITM 亲自拨号）。",
    );
  }
  if (directIP !== "" && proxyIP !== "" && directIP === proxyIP) {
    out.push(
      `直连与代理的出口 IP 相同（${directIP}）：可能代理未生效、只是透明转发，也可能跳板机与本机在同一 NAT 后面（出口本来就相同）。要区分：在「自定义 IP 探测服务」里填一台内网回显服务，看它看到的源 IP 是否变成了跳板机。`,
    );
  }
  if (ctx.capture && ctx.savedProxy === "") {
    out.push("已开启流量捕获，但全局代理为空：捕获只负责记录，出口仍是直连。");
  }
  if (isLoopbackProxy(ctx.configured)) {
    out.push(
      "代理地址是回环地址（127.0.0.1 / localhost）。如果 artex-x 跑在容器里，这里的 127.0.0.1 指容器自身，连不到宿主机上的代理；请改用宿主机的可达 IP（如 http://192.168.x.x:端口）。",
    );
  }
  return out;
}

/** Validates and assembles an egress report from already-computed checks. */
export function buildEgressReport(
  checks: EgressCheck[],
  ctx: EgressWarningContext,
  configured: string,
  agentProxy: string,
): EgressReport {
  const warnings = egressWarnings(checks, ctx);
  const rep: EgressReport = {
    ok: judgeEgress(checks),
    capture: ctx.capture,
    configured: maskSecrets(configured),
    agent_proxy: maskSecrets(agentProxy),
    checks,
  };
  if (warnings.length > 0) rep.warnings = warnings;
  return rep;
}
