import { describe, expect, it } from "vitest";
import type { Pool } from "pg";
import type { ExplorationStore, Node } from "../src/db/exploration.js";
import { ToolSet } from "../src/agent/toolset.js";

// Exploration-graph parity regressions (mirror reference PlannerTools + addOneIntent):
//  - the planner tool set must NOT expose add_hint — planner-generated hints become
//    isolated nodes that clutter the graph's origin/起点 column (reference has zero
//    hint nodes across every task);
//  - add_intent must record upstream lineage via rel=derived_from (fact/finding
//    parents) and auto-link a parentless intent to the origin fact via derived_from,
//    so the graph keeps exactly one clean root.

interface LinkCall {
  from: number;
  rel: string;
  to: number;
}

function node(id: number, kind: string): Node {
  return {
    id,
    kind,
    payload: {},
    priority: 0,
    state: "open",
    origin: "planner",
    owner: null,
    blockedReason: null,
    deleteReason: null,
    createdAt: new Date(),
  };
}

function makeStore(kinds: Record<number, string>, originId: number, foldFactIds: number[] = []) {
  const links: LinkCall[] = [];
  const intents: Array<{ payload: Record<string, unknown>; anchors: number[] }> = [];
  const digests: Array<{
    payload: { summary: string; classes?: string[]; facts?: number };
    members: { facts?: number[]; intents?: number[] };
  }> = [];
  let nextId = 1000;
  const store = {
    async getNode(id: number) {
      return kinds[id] ? node(id, kinds[id]!) : null;
    },
    async originFactId() {
      return originId;
    },
    async addIntent(payload: Record<string, unknown>, _priority: number, anchors: number[]) {
      const id = nextId++;
      intents.push({ payload, anchors });
      return id;
    },
    async link(from: number, rel: string, to: number) {
      links.push({ from, rel, to });
    },
    async foldableFactIds() {
      return foldFactIds;
    },
    async addDigest(
      payload: { summary: string; classes?: string[]; facts?: number },
      members: { facts?: number[]; intents?: number[] } = {},
    ) {
      const id = nextId++;
      digests.push({ payload, members });
      return id;
    },
  } as unknown as ExplorationStore;
  return { store, links, intents, digests };
}

function makeToolSet(store: ExplorationStore): ToolSet {
  return new ToolSet({ pool: {} as Pool, store, taskId: 4, worker: "planner", ownerNode: 1 });
}

function addIntentTool(ts: ToolSet) {
  const tool = ts.plannerTools().find((t) => t.name === "add_intent");
  if (!tool) throw new Error("add_intent missing from planner tools");
  return tool;
}

describe("exploration graph parity", () => {
  it("planner tool set excludes add_hint but keeps add_intent", () => {
    const { store } = makeStore({}, 0);
    const names = makeToolSet(store).plannerTools().map((t) => t.name);
    expect(names).not.toContain("add_hint");
    expect(names).toContain("add_intent");
  });

  it("add_intent links fact/finding parents via derived_from", async () => {
    const { store, links } = makeStore({ 5: "fact", 6: "finding" }, 1);
    const tool = addIntentTool(makeToolSet(store));
    const r = await tool.call({ summary: "综合多个发现", parent_ids: [5, 6] }, {});
    expect(r.isError).toBeFalsy();
    expect(links).toEqual([
      { from: 5, rel: "derived_from", to: 1000 },
      { from: 6, rel: "derived_from", to: 1000 },
    ]);
  });

  it("add_intent with no parents auto-links the origin fact via derived_from", async () => {
    const { store, links } = makeStore({}, 1);
    const tool = addIntentTool(makeToolSet(store));
    await tool.call({ summary: "顶层全新侦察方向" }, {});
    expect(links).toEqual([{ from: 1, rel: "derived_from", to: 1000 }]);
  });

  it("add_intent rejects a non fact/finding parent and writes nothing", async () => {
    const { store, links, intents } = makeStore({ 9: "intent" }, 1);
    const tool = addIntentTool(makeToolSet(store));
    const r = await tool.call({ summary: "错误锚点", parent_ids: [9] }, {});
    expect(r.isError).toBe(true);
    expect(intents.length).toBe(0);
    expect(links.length).toBe(0);
  });

  it("record_digest folds the cold leaf facts as covers members (digest not a floating root)", async () => {
    // foldableFactIds() already excludes the origin root and hot (parent-of-intent)
    // facts; the tool must forward exactly those ids as covers members.
    const { store, digests } = makeStore({}, 1, [21, 22]);
    const tool = makeToolSet(store).plannerTools().find((t) => t.name === "record_digest");
    if (!tool) throw new Error("record_digest missing from planner tools");
    const r = await tool.call({ summary: "阶段收尾" }, {});
    expect(r.isError).toBeFalsy();
    expect(digests.length).toBe(1);
    expect(digests[0]!.members).toEqual({ facts: [21, 22], intents: [] });
    expect(digests[0]!.payload.facts).toBe(2);
  });
});
