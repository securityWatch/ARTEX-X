import { describe, expect, it } from "vitest";
import { budgetDefaults, budgetForTask, remainingBudget } from "../src/agent/budget.js";

describe("token and turn budgets", () => {
  it("reads defaults from environment and lets task values override", () => {
    const env = {
      ARTEX_X_TASK_BUDGET_TOKENS: "1000",
      ARTEX_X_TASK_BUDGET_TURNS: "20",
      ARTEX_X_INTENT_BUDGET_TOKENS: "200",
      ARTEX_X_INTENT_BUDGET_TURNS: "5",
    } as NodeJS.ProcessEnv;
    expect(budgetDefaults(env)).toEqual({
      taskTokens: 1000,
      taskTurns: 20,
      intentTokens: 200,
      intentTurns: 5,
    });
    expect(
      budgetForTask(
        { budgetTokens: 500, budgetTurns: 0, intentBudgetTokens: 0, intentBudgetTurns: 2 },
        env,
      ),
    ).toEqual({ taskTokens: 500, taskTurns: 20, intentTokens: 200, intentTurns: 2 });
  });

  it("uses the smallest remaining task/intent cap", () => {
    const config = { taskTokens: 1000, taskTurns: 20, intentTokens: 200, intentTurns: 5 };
    expect(remainingBudget(config, { tokens: 300, turns: 2 }, { tokens: 50, turns: 1 })).toEqual({
      maxTokens: 150,
      maxTurns: 4,
      exhausted: null,
    });
  });

  it("reports exhaustion before a new session starts", () => {
    const config = { taskTokens: 1000, taskTurns: 20, intentTokens: 100, intentTurns: 5 };
    expect(remainingBudget(config, { tokens: 100, turns: 1 }, { tokens: 100, turns: 1 }).exhausted).toContain(
      "intent token budget exhausted",
    );
    expect(remainingBudget(config, { tokens: 1000, turns: 0 }).exhausted).toContain("task token budget exhausted");
    expect(remainingBudget(config, { tokens: 0, turns: 20 }).exhausted).toContain("task turn budget exhausted");
  });
});
