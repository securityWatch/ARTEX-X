import { describe, expect, it } from "vitest";
import { isLeanFromEnv, LEAN_PLANNER_TOOL_NAMES, LEAN_WORKER_TOOL_NAMES } from "../src/agent/lean.js";

describe("lean mode", () => {
  it("is opt-in through ARTEX_X_LEAN", () => {
    expect(isLeanFromEnv({} as NodeJS.ProcessEnv)).toBe(false);
    expect(isLeanFromEnv({ ARTEX_X_LEAN: "1" } as NodeJS.ProcessEnv)).toBe(true);
  });

  it("keeps the core graph and write-back tools", () => {
    for (const name of ["graph_overview", "record_fact", "report_finding", "vuln_lookup", "Bash"]) {
      expect(LEAN_WORKER_TOOL_NAMES.has(name)).toBe(true);
    }
    for (const name of ["add_intent", "prove_goal", "set_goals", "Bash"]) {
      expect(LEAN_PLANNER_TOOL_NAMES.has(name)).toBe(true);
    }
    expect(LEAN_WORKER_TOOL_NAMES.has("iis_path_equiv_disclose")).toBe(false);
  });
});
