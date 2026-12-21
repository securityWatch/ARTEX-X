import { describe, expect, it } from "vitest";
import type { Pool } from "pg";
import { checkDiscoveryScope, isExplicitSubdomainService, reportDiscovery, serviceMentioned } from "../src/db/discovery.js";
import type { Task } from "../src/db/tasks.js";

function task(overrides: Partial<Task> = {}): Task {
  return {
    id: 7,
    name: "child",
    categoryId: null,
    description: "test",
    goal: "test a.example.com",
    explorationId: 70,
    status: "running",
    paused: false,
    pauseReason: "",
    queued: false,
    queuedAt: null,
    queueMode: "",
    llmProfileId: null,
    activeLlmProfileId: null,
    llmChainRevision: 0,
    companyId: null,
    parentRef: "1",
    parentTaskId: 1,
    rootTaskId: 1,
    taskKind: "child",
    timeoutSeconds: 0,
    stopReason: "",
    planHeartbeatSeconds: 300,
    coverageEnabled: true,
    workerCount: 0,
    shareGlobalAssets: false,
    remark: "",
    pinnedAt: null,
    firstRunAt: null,
    deadlineAt: null,
    activeRunSeconds: 0,
    runSegmentStartedAt: null,
    archivedAt: null,
    deletedAt: null,
    completedAt: null,
    createdAt: new Date(),
    updatedAt: new Date(),
    ...overrides,
  };
}

function makePool(scope: Array<Record<string, unknown>>) {
  const calls: Array<{ text: string; params: unknown[] }> = [];
  const pool = {
    async query(text: string, params: unknown[]) {
      calls.push({ text, params });
      if (text.includes("FROM task_scope")) {
        if (text.includes("kind = 'subdomain'")) {
          const host = String(params[1] ?? "").toLowerCase();
          const rows = scope.filter(
            (row) => String(row.kind) === "subdomain" && String(row.domain ?? "").toLowerCase() === host,
          );
          return { rows, rowCount: rows.length };
        }
        return { rows: scope, rowCount: scope.length };
      }
      if (text.includes("INSERT INTO discovery_events")) {
        const p = params;
        return {
          rows: [
            {
              id: "1",
              root_task_id: String(p[0]),
              reporter_task_id: String(p[1]),
              target: String(p[2]),
              canonical_key: String(p[3]),
              target_kind: String(p[4]),
              reachability: String(p[5]),
              scope_verdict: String(p[6]),
              status: String(p[7]),
              owner_task_id: p[11] === null ? null : String(p[11]),
              reason: String(p[8]),
              evidence: String(p[9]),
              source: String(p[10]),
              created_at: new Date(),
              updated_at: new Date(),
            },
          ],
          rowCount: 1,
        };
      }
      return { rows: [], rowCount: 0 };
    },
  };
  return { pool: pool as unknown as Pool, calls };
}

describe("discovery scope and status", () => {
  it("allows HTTP service children for explicitly listed subdomains", async () => {
    const explicit = makePool([{ kind: "subdomain", domain: "a.example.com", net: null, value: null }]);
    const event = {
      target: "https://a.example.com",
      targetKind: "service",
    } as Parameters<typeof isExplicitSubdomainService>[2];
    expect(await isExplicitSubdomainService(explicit.pool, task({ id: 1, taskKind: "root", parentTaskId: null, rootTaskId: 1 }), event)).toBe(true);

    const broad = makePool([{ kind: "root_domain", domain: "example.com", net: null, value: null }]);
    expect(await isExplicitSubdomainService(broad.pool, task({ id: 1, taskKind: "root", parentTaskId: null, rootTaskId: 1 }), event)).toBe(false);
  });

  it("matches root domains, subdomains, IPs and CIDRs", async () => {
    const { pool } = makePool([
      { kind: "root_domain", domain: "example.com", net: null, value: null },
      { kind: "ip", domain: null, net: "203.0.113.10/32", value: null },
      { kind: "cidr", domain: null, net: "10.0.0.0/8", value: null },
    ]);
    expect(await checkDiscoveryScope(pool, 1, "a.example.com", "subdomain")).toBe("in_scope");
    expect(await checkDiscoveryScope(pool, 1, "203.0.113.10", "ip")).toBe("in_scope");
    expect(await checkDiscoveryScope(pool, 1, "10.4.5.6", "ip")).toBe("in_scope");
    expect(await checkDiscoveryScope(pool, 1, "evil.test", "subdomain")).toBe("out_of_scope");
  });

  it("keeps private targets local and queues public in-scope targets", async () => {
    const inScope = makePool([{ kind: "root_domain", domain: "example.com", net: null, value: null }]);
    const publicEvent = await reportDiscovery(inScope.pool, task(), {
      target: "new.example.com",
      targetKind: "subdomain",
    });
    expect(publicEvent.status).toBe("pending");
    expect(publicEvent.reachability).toBe("public");
    expect(inScope.calls.some((call) => call.text.includes("INSERT INTO discovery_events"))).toBe(true);

    const internal = makePool([{ kind: "cidr", domain: null, net: "10.0.0.0/8", value: null }]);
    const internalEvent = await reportDiscovery(internal.pool, task(), {
      target: "10.0.0.5",
      targetKind: "ip",
    });
    expect(internalEvent.status).toBe("local");
    expect(internalEvent.reachability).toBe("internal");
  });

  it("normalizes HTTP service ports and keeps them on the public queue", async () => {
    const pool = makePool([{ kind: "ip", domain: null, net: "139.224.53.106/32", value: null }]);
    const event = await reportDiscovery(pool.pool, task(), {
      target: "HTTP://139.224.53.106:8081/",
      targetKind: "service",
    });
    expect(event.target).toBe("http://139.224.53.106:8081");
    expect(event.targetKind).toBe("service");
    expect(event.status).toBe("pending");
    expect(event.canonicalKey).toBe("service:http://139.224.53.106:8081");
  });

  it("does not treat a different port as the same HTTP service", () => {
    expect(serviceMentioned("找出 http://139.224.53.106:8081/ 的漏洞", "http://139.224.53.106")).toBe(false);
    expect(serviceMentioned("找出 http://139.224.53.106/ 的漏洞", "http://139.224.53.106")).toBe(true);
    expect(serviceMentioned("找出 http://139.224.53.106:80/ 的漏洞", "http://139.224.53.106")).toBe(true);
    expect(serviceMentioned("找出 http://139.224.53.106:8081/ 的漏洞", "http://139.224.53.106:8081")).toBe(true);
  });

  it("rejects out-of-scope public discoveries and leaves missing scope unknown", async () => {
    const out = makePool([{ kind: "root_domain", domain: "example.com", net: null, value: null }]);
    const rejected = await reportDiscovery(out.pool, task(), {
      target: "other.test",
      targetKind: "subdomain",
    });
    expect(rejected.status).toBe("rejected");
    expect(rejected.scopeVerdict).toBe("out_of_scope");

    const none = makePool([]);
    const unknown = await reportDiscovery(none.pool, task(), {
      target: "pending.example.com",
      targetKind: "subdomain",
    });
    expect(unknown.status).toBe("pending");
    expect(unknown.scopeVerdict).toBe("unknown");
  });
});
