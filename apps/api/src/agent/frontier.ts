import type { Pool } from "pg";
import type { ExplorationStore } from "../db/exploration.js";
import { exec, query } from "../db/query.js";
import type { FactObservationScope } from "./fact-scope.js";

/**
 * Deterministic frontier blind spots beyond the endpoint coverage ledger.
 * Adapted from BaaRai/ARTEX's frontier completeness gate (#1858).
 *
 * The existing coverage gate drives every discovered endpoint. This gate adds
 * three more things a planner can forget before stopping: an unscoped negative
 * claim, a sensitive route only tested anonymously, and an inconclusive lead
 * that never received a follow-up. Each spot is vetoed at most once via
 * task_frontier_spots, so a genuinely blocked direction cannot loop forever.
 */

export interface FrontierSpot {
  key: string;
  kind: "unscoped_negative_claim" | "anonymous_only_sensitive" | "unconsumed_lead";
  host: string;
  route: string;
  missingVector: string;
  priority: number;
  factId: number;
}

export interface FrontierFactInfo {
  id: number;
  summary: string;
  outcome: string;
  scopeWarning?: string;
  scope?: FactObservationScope | null;
  checkpoint?: string;
}

const SENSITIVE_RE =
  /(?:admin|api|account|user|profile|setting|billing|order|invoice|payment|wallet|role|permission|internal|debug|config|export|upload|download|secret|token|dashboard|tenant|report|audit|graphql|delete|update|create|edit|reset|invite|member|console)/i;

export function computeExtraFrontierSpots(facts: readonly FrontierFactInfo[]): FrontierSpot[] {
  const out: FrontierSpot[] = [];
  const seen = new Set<string>();
  const add = (s: Omit<FrontierSpot, "key"> & { key?: string }): void => {
    const key = s.key ?? `${s.kind}|${s.host}|${s.route}|${s.factId}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push({ ...s, key });
  };
  for (const f of facts) {
    const scope = f.scope ?? null;
    const host = scope?.host ?? "";
    const route = scope?.route ?? "";
    if (f.outcome === "inconclusive" && f.scopeWarning) {
      add({
        kind: "unscoped_negative_claim",
        host, route, factId: f.id, priority: 80,
        missingVector: "negative claim lacks exact host/route/method scope; retest with a scoped observation",
      });
    }
    if (f.outcome === "negative" && scope && SENSITIVE_RE.test(route) &&
        (!scope.principal || /^(?:anonymous|anon|anon:)/i.test(scope.principal))) {
      add({
        kind: "anonymous_only_sensitive",
        host, route, factId: f.id, priority: 70,
        missingVector: "sensitive route only tested anonymously; verify with an authenticated principal",
      });
    }
    if (f.outcome === "inconclusive" && !f.scopeWarning) {
      add({
        kind: "unconsumed_lead",
        host, route, factId: f.id, priority: 60,
        missingVector: "inconclusive lead has no verified follow-up; turn it into a concrete wire/intent check",
      });
    }
  }
  return out.sort((a, b) => b.priority - a.priority || a.key.localeCompare(b.key)).slice(0, 5);
}

function summarizeSpot(s: FrontierSpot): string {
  return (
    `【前沿完整性补测】${s.kind}: host=${s.host || "(unknown)"} route=${s.route || "(not scoped)"} ` +
    `missing=${s.missingVector}。这是一个系统计算出的未消费盲点，请围绕该具体条件补一次真实验证并写回 scoped fact；` +
    "不要泛化成全站结论。"
  );
}

/**
 * Load only unprompted spots, record them as prompted, and seed one narrow
 * follow-up intent per spot. Returns how many intents were actually added.
 */
export async function seedExtraFrontierSpots(
  pool: Pool,
  store: ExplorationStore,
  taskId: number,
  spots: readonly FrontierSpot[],
): Promise<number> {
  let added = 0;
  for (const s of spots) {
    const inserted = await exec(
      pool,
      `INSERT INTO task_frontier_spots(root_task_id, key, kind, host, route, missing_vector, priority, prompted_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,now())
       ON CONFLICT (root_task_id, key) DO NOTHING`,
      [taskId, s.key, s.kind, s.host.slice(0, 255), s.route.slice(0, 500), s.missingVector, s.priority],
    );
    if (inserted === 0) continue;
    try {
      await store.addIntent(
        { summary: summarizeSpot(s), frontier_spot: s.key, frontier_kind: s.kind },
        4,
        [],
        "system",
      );
      added += 1;
    } catch {
      /* leave the spot prompted (veto once); don't spin */
    }
  }
  return added;
}

export async function computeTaskFrontierSpots(
  pool: Pool,
  store: ExplorationStore,
  taskId: number,
): Promise<FrontierSpot[]> {
  const facts = await store.listByKind("fact", 1000).catch(() => []);
  const input: FrontierFactInfo[] = facts.map((n) => {
    const p = n.payload as Record<string, unknown>;
    return {
      id: n.id,
      summary: String(p.summary ?? ""),
      outcome: String(p.outcome ?? "observed"),
      scopeWarning: typeof p.scope_warning === "string" ? p.scope_warning : undefined,
      scope: (p.observation_scope as FactObservationScope | undefined) ?? null,
      checkpoint: typeof p.checkpoint === "string" ? p.checkpoint : undefined,
    };
  });
  const candidates = computeExtraFrontierSpots(input);
  if (candidates.length === 0) return [];
  const seen = await query<{ key: string }>(
    pool,
    `SELECT key FROM task_frontier_spots WHERE root_task_id=$1`,
    [taskId],
  ).catch(() => [] as { key: string }[]);
  const seenKeys = new Set(seen.map((r) => r.key));
  return candidates.filter((c) => !seenKeys.has(c.key));
}
