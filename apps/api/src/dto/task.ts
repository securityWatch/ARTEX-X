import type { TokenTotal } from "../db/exploration.js";
import type { Task, TaskFacets } from "../db/tasks.js";

// TaskDTO — the core task projection shared by list/get/create/patch handlers.
// Mirrors the stable subset of server/dto.go TaskDTO. The whole-task `tokens`
// (TokenTotalDTO) is supplied by list/get handlers from the activity ledger;
// create returns zeros (a brand-new task has no runs yet). `facets` (goal
// progress / live workers / findings-by-severity) is likewise supplied by
// handlers that can aggregate over the reasoning graph + findings table.

const ZERO_TOKENS: TokenTotal = {
  input_tokens: 0,
  output_tokens: 0,
  cache_read_tokens: 0,
  cache_write_tokens: 0,
};

const ZERO_FACETS: TaskFacets = {
  goalsTotal: 0,
  goalsMet: 0,
  inFlight: 0,
  findings: { critical: 0, high: 0, medium: 0, low: 0 },
};

function unix(date: Date | null | undefined): number {
  return date ? Math.floor(date.getTime() / 1000) : 0;
}

export function taskDTO(t: Task, tokens?: TokenTotal, facets?: TaskFacets): Record<string, unknown> {
  // ID is a STRING in the reference contract (dto.go: `ID string json:"id"`); the
  // frontend treats it as a string (sorting via localeCompare, toLowerCase) — the
  // tasks row exposes a numeric id, so stringify it here or the list page crashes.
  const createdUnix = unix(t.createdAt);
  const completedUnix = unix(t.completedAt);
  const segStartUnix = unix(t.runSegmentStartedAt);
  const running = t.status === "running" && !t.paused && !t.queued && segStartUnix > 0;
  const runSeconds = Math.max(0, t.activeRunSeconds) + (running ? Math.max(0, unix(new Date()) - segStartUnix) : 0);
  const f = facets ?? ZERO_FACETS;

  return {
    id: String(t.id),
    name: t.name,
    category_id: t.categoryId,
    description: t.description,
    goal: t.goal,
    exploration_id: t.explorationId,
    parent_task_id: t.parentTaskId === null ? null : String(t.parentTaskId),
    root_task_id: t.rootTaskId === null ? null : String(t.rootTaskId),
    task_kind: t.taskKind,
    task_depth: t.taskDepth,
    status: t.status,
    paused: t.paused,
    pause_reason: t.pauseReason,
    queued: t.queued,
    worker_count: t.workerCount,
    timeout_seconds: t.timeoutSeconds,
    budget_tokens: t.budgetTokens,
    budget_turns: t.budgetTurns,
    intent_budget_tokens: t.intentBudgetTokens,
    intent_budget_turns: t.intentBudgetTurns,
    stop_reason: t.stopReason,
    llm_profile_id: t.llmProfileId,
    active_llm_profile_id: t.activeLlmProfileId,
    llm_chain_revision: t.llmChainRevision,
    coverage_enabled: t.coverageEnabled,
    share_global_assets: t.shareGlobalAssets,
    remark: t.remark,
    pinned: t.pinnedAt !== null,
    pinned_at: t.pinnedAt ? t.pinnedAt.toISOString() : "",
    created_at: t.createdAt.toISOString(),
    created_unix: createdUnix,
    completed_at: t.completedAt ? t.completedAt.toISOString() : null,
    completed_unix: completedUnix,
    run_seconds: runSeconds,
    active_run_seconds: t.activeRunSeconds,
    run_segment_started_unix: segStartUnix,
    goals_total: f.goalsTotal,
    goals_met: f.goalsMet,
    in_flight: f.inFlight,
    findings: f.findings,
    archived_at: t.archivedAt ? t.archivedAt.toISOString() : null,
    tokens: tokens ?? ZERO_TOKENS,
  };
}
