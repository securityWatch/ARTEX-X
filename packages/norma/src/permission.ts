// Tool permission decisions. Mirrors norma/permission: a rule yields allow/deny/
// ask; a bypass context auto-approves anything that isn't an explicit deny.
export type Decision = "allow" | "deny" | "ask";

export const ModeDefault = "default";
export const ModeBypass = "bypass";
export type Mode = typeof ModeDefault | typeof ModeBypass;

export interface Context {
  mode: Mode;
}

export function allowed(decision: Decision, ctx: Context): boolean {
  if (decision === "allow") return true;
  if (decision === "deny") return false;
  // "ask" — only auto-approved in bypass mode.
  return ctx.mode === ModeBypass;
}
