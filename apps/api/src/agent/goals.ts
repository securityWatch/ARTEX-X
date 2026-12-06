import { Session, type Provider } from "@artex-x/norma";
import type { Pool } from "pg";
import type { ExplorationStore } from "../db/exploration.js";
import { ToolSet } from "./toolset.js";
import { captureRun, type Emit } from "./capture.js";
import { goalsSystem } from "./prompts.js";

// Round-0 goal decomposition (ported from agent/goals.go). One LLM call extracts
// operation constraints + asset scope, then splits the task into verifiable goal
// nodes via set_goals. The engine calls this once when a task first starts (iff
// it has no goal nodes yet); the rule-based fallback ensures goals always exist.

export interface GoalsDeps {
  provider: Provider;
  pool: Pool;
  store: ExplorationStore;
  taskId: number;
  goal: string;
  description: string;
  emit: Emit;
  notify?: () => void;
  notifyGoal?: (texts: string[]) => void;
  opsec: boolean;
}

export async function decomposeGoals(d: GoalsDeps): Promise<number> {
  const ts = new ToolSet({
    pool: d.pool,
    store: d.store,
    taskId: d.taskId,
    worker: "goals",
    ownerNode: await d.store.originFactId(),
    notify: d.notify,
    notifyGoal: d.notifyGoal,
  });
  const sys = goalsSystem(d.opsec, true);
  let userMsg = "任务目标：\n" + d.goal;
  if (d.description.trim() !== "") {
    userMsg +=
      "\n\n任务描述（背景信息，可能含靶标范围/数量要求/交战说明；仅供参考，不要臆造其中未提及的内容）：\n" + d.description;
  }
  const session = new Session({
    provider: d.provider,
    systemPrompt: sys,
    tools: ts.goalsTools(),
    maxTurns: 8,
    sessionId: `exp${d.store.id}-goals`,
  });
  // Reference tags round-0 goal activity as worker "planner" so it appears under
  // the plan tab's round-0 marker.
  await captureRun(session, userMsg, d.emit, { nodeId: null, worker: "planner" });
  return ts.writes.goals;
}

/** Rule-based fallback: if the decomposer produced nothing, seed one goal node. */
export async function fallbackGoal(store: ExplorationStore, goal: string): Promise<number> {
  const root = await store.originFactId();
  const id = await store.addGoal({ text: goal }, "system");
  if (root > 0) await store.link(root, "spawns", id);
  return id;
}
