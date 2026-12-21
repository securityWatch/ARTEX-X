/** Lean mode: a low-token operating profile. Enable with ARTEX_X_LEAN=1.
 *  It keeps the core exploration/write-back tools, trims optional tools, and
 *  caps tool outputs sent to the model. Full raw output remains in activity. */

export function isLeanFromEnv(env: NodeJS.ProcessEnv = process.env): boolean {
  const v = env.ARTEX_X_LEAN;
  return v === "1" || v === "true" || v === "TRUE";
}

export function isLeanMode(): boolean {
  return isLeanFromEnv();
}

export const LEAN_WORKER_TOOL_NAMES = new Set([
  "graph_overview",
  "list_findings",
  "list_facts",
  "node_detail",
  "list_goals",
  "list_assets",
  "vuln_playbook",
  "record_fact",
  "report_finding",
  "traffic_search",
  "traffic_get",
  "insert_assets",
  "add_task_scope",
  "board_read",
  "board_write",
  "report_discovery",
  "delegate_task",
  "save_memory",
  "recall_memories",
  "vuln_lookup",
  "Bash",
  "Read",
  "LS",
]);

export const LEAN_PLANNER_TOOL_NAMES = new Set([
  "graph_overview",
  "list_findings",
  "list_facts",
  "node_detail",
  "list_goals",
  "list_assets",
  "vuln_playbook",
  "add_intent",
  "prove_goal",
  "set_goals",
  "set_constraints",
  "record_digest",
  "board_read",
  "board_write",
  "report_discovery",
  "delegate_task",
  "save_memory",
  "recall_memories",
  "vuln_lookup",
  "Read",
  "LS",
  "Glob",
  "Grep",
  "Bash",
]);
