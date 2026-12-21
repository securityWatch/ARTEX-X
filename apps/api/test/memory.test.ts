import { describe, expect, it } from "vitest";
import { normalizeMemoryInput } from "../src/db/memory.js";
import type { Task } from "../src/db/tasks.js";

const task = { id: 5, rootTaskId: 1, companyId: 9 } as Task;

describe("agent memory scoping", () => {
  it("binds task scope to the root task and company scope to the task company", () => {
    expect(normalizeMemoryInput(task, { key: "k", content: "v" })).toMatchObject({
      scope: "task",
      rootTaskId: 1,
      companyId: null,
    });
    expect(normalizeMemoryInput(task, { scope: "company", key: "k", content: "v" })).toMatchObject({
      scope: "company",
      rootTaskId: null,
      companyId: 9,
    });
  });

  it("rejects company memory without an owning company and empty fields", () => {
    expect(() => normalizeMemoryInput({ ...task, companyId: null } as Task, { scope: "company", key: "k", content: "v" })).toThrow(/company/);
    expect(() => normalizeMemoryInput(task, { key: " ", content: "v" })).toThrow(/key/);
    expect(() => normalizeMemoryInput(task, { key: "k", content: " " })).toThrow(/content/);
  });
});
