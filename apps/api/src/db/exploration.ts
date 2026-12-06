import type { Pool, QueryResultRow } from "pg";
import { cleanJson, cleanText, exec, query, queryOne, toNum, withTx } from "./query.js";

// Dual-graph "exploration" repository: reasoning nodes (goal/intent/fact/finding/
// hint/digest/begin), typed edges, anchors, activity stream, and main-agent
// session segmentation. Ported from db/exploration.go. The asset graph is global
// (db/assets.ts); this store is one exploration's reasoning trail.

export interface Node {
  id: number;
  kind: string;
  payload: Record<string, unknown>;
  priority: number;
  state: string;
  origin: string | null;
  owner: string | null;
  blockedReason: string | null;
  deleteReason: string | null;
  createdAt: Date;
}

export interface Edge {
  srcId: number;
  dstId: number;
  rel: string;
}

export interface NodesPageFilter {
  kinds?: string[];
  states?: string[];
  q?: string;
  order?: "asc" | "desc";
  page?: number;
  size?: number;
}

export interface Activity {
  id: number;
  nodeId: number | null;
  worker: string | null;
  kind: string | null;
  tool: string | null;
  toolUseId: string | null;
  isError: boolean;
  summary: string | null;
  detail?: string | null;
  metadata: Record<string, unknown>;
  inputTokens: number | null;
  outputTokens: number | null;
  cacheReadTokens: number | null;
  cacheWriteTokens: number | null;
  mainSeg: number | null;
  createdAt: Date;
}

export interface NewActivity {
  nodeId?: number | null;
  worker?: string;
  kind?: string;
  tool?: string;
  toolUseId?: string;
  isError?: boolean;
  summary?: string;
  detail?: string;
  metadata?: Record<string, unknown>;
  inputTokens?: number | null;
  outputTokens?: number | null;
  cacheReadTokens?: number | null;
  cacheWriteTokens?: number | null;
  mainSeg?: number | null;
}

export interface MainSession {
  seq: number;
  createdAt: Date;
}

const NODE_COLS = `id, kind, payload, priority, state, origin, owner, blocked_reason, delete_reason, created_at`;

interface NodeRow extends QueryResultRow {
  id: string;
  kind: string;
  payload: Record<string, unknown>;
  priority: number;
  state: string;
  origin: string | null;
  owner: string | null;
  blocked_reason: string | null;
  delete_reason: string | null;
  created_at: Date;
}

function mapNode(r: NodeRow): Node {
  return {
    id: toNum(r.id),
    kind: r.kind,
    payload: r.payload ?? {},
    priority: r.priority ?? 0,
    state: r.state,
    origin: r.origin,
    owner: r.owner,
    blockedReason: r.blocked_reason,
    deleteReason: r.delete_reason,
    createdAt: r.created_at,
  };
}

const TERMINAL_INTENT_STATES = new Set(["done", "blocked", "exhausted", "stopped"]);
function isTerminalIntent(state: string): boolean {
  return TERMINAL_INTENT_STATES.has(state);
}

/** Row-level concurrency guards. */
export const ERR_INTENT_STATE_CONFLICT = "intent state changed concurrently";
/** A retained finding no longer has a live owning task + finding node (mirrors
 * db.ErrFindingOriginUnavailable): a follow-up ("深化") intent cannot be derived. */
export const ERR_FINDING_ORIGIN_UNAVAILABLE = "finding origin is no longer available";

// --- exploration root -------------------------------------------------------

/** Creates a new exploration root and returns its id. */
export async function createExploration(pool: Pool, description: string, goal: string): Promise<number> {
  const row = await queryOne<{ id: string }>(
    pool,
    `INSERT INTO explorations(description, goal) VALUES ($1, $2) RETURNING id`,
    [cleanText(description), cleanText(goal)],
  );
  return toNum(row?.id);
}

// --- token usage aggregates (dashboard token card + task sessions tab) -------
// Whole-run token totals live only on the terminal kind='result' activity row;
// summing those avoids double-counting the per-turn 'usage' rows. `expId === null`
// aggregates across every exploration so the global dashboard shows a total.
// Ported from db/exploration.go TokenTotal / TokenStatsByWorker / TokenStatsBySession.

export interface TokenUsageRow {
  worker: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

export interface SessionTokenUsageRow {
  session: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

function expWhere(expId: number | null, col = "exploration_id"): { clause: string; params: number[] } {
  return expId === null ? { clause: "", params: [] } : { clause: ` AND ${col} = $1`, params: [expId] };
}

export async function tokenStatsByWorker(pool: Pool, expId: number | null): Promise<TokenUsageRow[]> {
  const { clause, params } = expWhere(expId);
  const rows = await query<{ worker: string; i: string; o: string; cr: string; cw: string }>(
    pool,
    `SELECT COALESCE(worker,'') AS worker,
            COALESCE(SUM(input_tokens),0) AS i, COALESCE(SUM(output_tokens),0) AS o,
            COALESCE(SUM(cache_read_tokens),0) AS cr, COALESCE(SUM(cache_write_tokens),0) AS cw
     FROM activity WHERE kind='result'${clause}
     GROUP BY worker ORDER BY worker`,
    params,
  );
  return rows.map((r) => ({
    worker: r.worker,
    input_tokens: toNum(r.i),
    output_tokens: toNum(r.o),
    cache_read_tokens: toNum(r.cr),
    cache_write_tokens: toNum(r.cw),
  }));
}

export async function tokenStatsBySession(pool: Pool, expId: number | null): Promise<SessionTokenUsageRow[]> {
  const { clause, params } = expWhere(expId, "a.exploration_id");
  const rows = await query<{ session: string; i: string; o: string; cr: string; cw: string }>(
    pool,
    `SELECT CASE
              WHEN COALESCE(a.worker,'')='mainagent' THEN 'main:' || COALESCE(a.main_seg,0)::text
              WHEN COALESCE(a.worker,'')='planner' THEN 'plan'
              WHEN n.id IS NOT NULL THEN 'intent:' || n.id::text
              ELSE '' END AS session,
            COALESCE(SUM(a.input_tokens),0) AS i, COALESCE(SUM(a.output_tokens),0) AS o,
            COALESCE(SUM(a.cache_read_tokens),0) AS cr, COALESCE(SUM(a.cache_write_tokens),0) AS cw
     FROM activity a
     LEFT JOIN exploration_nodes n
       ON n.id=a.node_id AND n.exploration_id=a.exploration_id AND n.kind='intent'
     WHERE a.kind='result'${clause}
       AND (COALESCE(a.worker,'') IN ('mainagent','planner') OR n.id IS NOT NULL)
     GROUP BY session ORDER BY session`,
    params,
  );
  return rows.map((r) => ({
    session: r.session,
    input_tokens: toNum(r.i),
    output_tokens: toNum(r.o),
    cache_read_tokens: toNum(r.cr),
    cache_write_tokens: toNum(r.cw),
  }));
}

export async function tokenResultTotal(
  pool: Pool,
  expId: number | null,
): Promise<{ input_tokens: number; output_tokens: number; cache_read_tokens: number; cache_write_tokens: number }> {
  const { clause, params } = expWhere(expId);
  const row = await queryOne<{ i: string; o: string; cr: string; cw: string }>(
    pool,
    `SELECT COALESCE(SUM(input_tokens),0) AS i, COALESCE(SUM(output_tokens),0) AS o,
            COALESCE(SUM(cache_read_tokens),0) AS cr, COALESCE(SUM(cache_write_tokens),0) AS cw
     FROM activity WHERE kind='result'${clause}`,
    params,
  );
  return {
    input_tokens: toNum(row?.i),
    output_tokens: toNum(row?.o),
    cache_read_tokens: toNum(row?.cr),
    cache_write_tokens: toNum(row?.cw),
  };
}

export interface TokenTotal {
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

// Whole-task token total per exploration in one query (exploration_id → total),
// so the task list can attach per-task consumption without a query per row.
// Mirrors db/exploration.go DB.TokenTotalsAll.
export async function tokenTotalsAll(pool: Pool): Promise<Map<number, TokenTotal>> {
  const rows = await query<{ exploration_id: string; i: string; o: string; cr: string; cw: string }>(
    pool,
    `SELECT exploration_id,
            COALESCE(SUM(input_tokens),0) AS i, COALESCE(SUM(output_tokens),0) AS o,
            COALESCE(SUM(cache_read_tokens),0) AS cr, COALESCE(SUM(cache_write_tokens),0) AS cw
     FROM activity WHERE kind='result' GROUP BY exploration_id`,
    [],
  );
  const out = new Map<number, TokenTotal>();
  for (const r of rows) {
    out.set(toNum(r.exploration_id), {
      input_tokens: toNum(r.i),
      output_tokens: toNum(r.o),
      cache_read_tokens: toNum(r.cr),
      cache_write_tokens: toNum(r.cw),
    });
  }
  return out;
}

/** A handle bound to one exploration id. */
export class ExplorationStore {
  constructor(
    private readonly pool: Pool,
    readonly id: number,
  ) {}

  async root(): Promise<{ description: string; goal: string }> {
    const row = await queryOne<{ description: string | null; goal: string }>(
      this.pool,
      `SELECT description, goal FROM explorations WHERE id = $1`,
      [this.id],
    );
    return { description: row?.description ?? "", goal: row?.goal ?? "" };
  }

  /** Current planner round number (cold-digest debounce counter). */
  async roundNo(): Promise<number> {
    const row = await queryOne<{ round_no: string }>(
      this.pool,
      `SELECT round_no FROM explorations WHERE id = $1`,
      [this.id],
    );
    return toNum(row?.round_no);
  }

  /** Bumps and returns the planner round counter. */
  async bumpRound(): Promise<number> {
    const row = await queryOne<{ round_no: string }>(
      this.pool,
      `UPDATE explorations SET round_no = round_no + 1 WHERE id = $1 RETURNING round_no`,
      [this.id],
    );
    return toNum(row?.round_no);
  }

  // --- nodes ---

  /** Writes a typed reasoning node with optional anchors, returns its id. */
  async addNode(
    kind: string,
    payload: Record<string, unknown>,
    priority: number,
    state: string,
    origin: string,
    anchors: number[] = [],
  ): Promise<number> {
    const raw = JSON.stringify(cleanJson(payload ?? {}));
    return withTx(this.pool, async (tx) => {
      const row = await queryOne<{ id: string }>(
        tx,
        `INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
         VALUES ($1, $2, $3::jsonb, $4, $5, $6) RETURNING id`,
        [this.id, kind, raw, priority, state, cleanText(origin)],
      );
      const nodeId = toNum(row?.id);
      for (const a of anchors) {
        await exec(
          tx,
          `INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`,
          [nodeId, a],
        );
      }
      return nodeId;
    });
  }

  /** Convenience: an open intent (default origin 'planner'). */
  async addIntent(
    payload: Record<string, unknown>,
    priority: number,
    anchors: number[] = [],
    origin = "planner",
  ): Promise<number> {
    return this.addNode("intent", payload, priority, "open", origin || "planner", anchors);
  }

  /** Writes a goal node (state open). */
  async addGoal(payload: Record<string, unknown>, origin: string): Promise<number> {
    return this.addNode("goal", payload, 0, "open", origin, []);
  }

  /** Root fact id (kind='fact', state='origin'); 0 when none. */
  async originFactId(): Promise<number> {
    const row = await queryOne<{ id: string }>(
      this.pool,
      `SELECT id FROM exploration_nodes WHERE exploration_id = $1 AND kind = 'fact' AND state = 'origin' ORDER BY id LIMIT 1`,
      [this.id],
    );
    return toNum(row?.id);
  }

  /** Records a node→asset anchor (idempotent). */
  async anchor(nodeId: number, assetId: number): Promise<void> {
    if (nodeId <= 0 || assetId <= 0) return;
    await exec(this.pool, `INSERT INTO exploration_anchors(node_id, asset_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, [
      nodeId,
      assetId,
    ]);
  }

  /** Adds a typed edge from→rel→to (idempotent). */
  async link(from: number, rel: string, to: number): Promise<void> {
    await exec(
      this.pool,
      `INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES ($1, $2, $3, $4)
       ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`,
      [this.id, from, rel, to],
    );
  }

  /** Updates any node's state (never deletes); bumps content_version. */
  async setNodeState(id: number, state: string): Promise<void> {
    await exec(
      this.pool,
      `UPDATE exploration_nodes SET state = $1, blocked_reason = NULL, content_version = content_version + 1
       WHERE id = $2 AND exploration_id = $3`,
      [state, id, this.id],
    );
  }

  /** Updates an intent node's state; terminal states stamp completed_at. */
  async setIntentState(id: number, state: string): Promise<void> {
    await exec(
      this.pool,
      `UPDATE exploration_nodes
       SET state = $1, blocked_reason = NULL, content_version = content_version + 1,
           completed_at = CASE WHEN $4 THEN now() ELSE NULL END
       WHERE id = $2 AND exploration_id = $3 AND kind = 'intent'`,
      [state, id, this.id, isTerminalIntent(state)],
    );
  }

  /** CAS intent transition; returns whether the row changed (state boundary). */
  async compareAndSetIntentState(id: number, expected: string, state: string): Promise<boolean> {
    const n = await exec(
      this.pool,
      `UPDATE exploration_nodes
       SET state = $1, blocked_reason = NULL, content_version = content_version + 1,
           completed_at = CASE WHEN $5 THEN now() ELSE NULL END
       WHERE id = $2 AND exploration_id = $3 AND kind = 'intent' AND state = $4`,
      [state, id, this.id, expected, isTerminalIntent(state)],
    );
    return n === 1;
  }

  /** Resets any 'running' intent back to 'open' (startup recovery). Returns count. */
  async resetRunningIntents(): Promise<number> {
    return exec(
      this.pool,
      `UPDATE exploration_nodes SET state = 'open', completed_at = NULL, blocked_reason = NULL
       WHERE exploration_id = $1 AND kind = 'intent' AND state = 'running'`,
      [this.id],
    );
  }

  /**
   * Marks every still-open/running intent as 'stopped' (terminal state). Called
   * when a task reaches a terminal state with a non-empty frontier, so a finished
   * task never shows dangling open/running intents (reference drains or closes the
   * frontier on completion). Returns count.
   */
  async stopOpenIntents(): Promise<number> {
    return exec(
      this.pool,
      `UPDATE exploration_nodes SET state = 'stopped', completed_at = now(), blocked_reason = NULL
       WHERE exploration_id = $1 AND kind = 'intent' AND state IN ('open','running')`,
      [this.id],
    );
  }

  /**
   * Consolidates the current exploration into a digest node and supersedes any
   * previous active digest — the reference's cold-graph "digest" long-term memory
   * (kind='digest', state active/superseded, origin='compactor'). Returns the new
   * digest id. Used by the planner's record_digest tool so a long run keeps a
   * compact, current summary instead of an ever-growing fact list.
   *
   * The digest is linked to the nodes it folds via `covers` edges (digest→member)
   * and records those ids in payload.member_ids.{facts,intents}. The web graph's
   * collapseDigestGraph uses the covers edges to fold the members into the digest
   * super-node (members dropped, their edges rewired onto the digest) instead of
   * leaving the digest as a floating, edge-less root at the graph's 起点. The
   * superseded digest's covers edges are dropped in the same transaction so a dead
   * digest no longer claims members.
   */
  async addDigest(
    payload: { summary: string; classes?: string[]; facts?: number },
    members: { facts?: number[]; intents?: number[] } = {},
  ): Promise<number> {
    const factIds = (members.facts ?? []).filter((n) => Number.isFinite(n) && n > 0);
    const intentIds = (members.intents ?? []).filter((n) => Number.isFinite(n) && n > 0);
    const full = {
      ...(cleanJson(payload ?? ({} as Record<string, unknown>)) as Record<string, unknown>),
      member_ids: { facts: factIds, intents: intentIds },
    };
    const raw = JSON.stringify(full);
    return withTx(this.pool, async (tx) => {
      // Supersede old active digests, then drop their covers edges so they stop
      // folding members (the graph hides superseded digests entirely).
      await exec(
        tx,
        `UPDATE exploration_nodes SET state = 'superseded', content_version = content_version + 1
         WHERE exploration_id = $1 AND kind = 'digest' AND state = 'active'`,
        [this.id],
      );
      await exec(
        tx,
        `DELETE FROM exploration_edges
         WHERE exploration_id = $1 AND rel = 'covers'
           AND src_id IN (SELECT id FROM exploration_nodes
                          WHERE exploration_id = $1 AND kind = 'digest' AND state = 'superseded')`,
        [this.id],
      );
      const row = await queryOne<{ id: string }>(
        tx,
        `INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
         VALUES ($1, 'digest', $2::jsonb, 0, 'active', 'compactor') RETURNING id`,
        [this.id, raw],
      );
      const digestId = toNum(row?.id);
      const memberIds = [...factIds, ...intentIds];
      if (memberIds.length === 0) {
        // Nothing to fold: anchor the digest under the origin fact so it never
        // surfaces as an isolated root at the graph's 起点.
        const o = await queryOne<{ id: string }>(
          tx,
          `SELECT id FROM exploration_nodes WHERE exploration_id = $1 AND kind = 'fact' AND state = 'origin' ORDER BY id LIMIT 1`,
          [this.id],
        );
        const originId = toNum(o?.id);
        if (originId > 0 && originId !== digestId) {
          await exec(
            tx,
            `INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES ($1, $2, 'derived_from', $3)
             ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`,
            [this.id, originId, digestId],
          );
        }
      } else {
        for (const m of memberIds) {
          await exec(
            tx,
            `INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id) VALUES ($1, $2, 'covers', $3)
             ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`,
            [this.id, digestId, m],
          );
        }
      }
      return digestId;
    });
  }

  /** Reopens ONE blocked/exhausted/stopped intent to open. Returns whether changed. */
  async reopenIntent(id: number): Promise<boolean> {
    const n = await exec(
      this.pool,
      `UPDATE exploration_nodes SET state = 'open', completed_at = NULL, blocked_reason = NULL
       WHERE id = $1 AND exploration_id = $2 AND kind = 'intent' AND state IN ('blocked','exhausted','stopped')`,
      [id, this.id],
    );
    return n > 0;
  }

  /** Reopens EVERY blocked intent. Returns count. */
  async reopenBlockedIntents(): Promise<number> {
    return exec(
      this.pool,
      `UPDATE exploration_nodes SET state = 'open', completed_at = NULL, blocked_reason = NULL
       WHERE exploration_id = $1 AND kind = 'intent' AND state = 'blocked'`,
      [this.id],
    );
  }

  /** Soft-deletes a pending/running/paused intent (state='deleted'). Returns its summary. */
  async softDeleteIntent(id: number, reason: string): Promise<string> {
    return withTx(this.pool, async (tx) => {
      const row = await queryOne<{ state: string; payload: Record<string, unknown> }>(
        tx,
        `SELECT state, payload FROM exploration_nodes
         WHERE id = $1 AND exploration_id = $2 AND kind = 'intent' FOR UPDATE`,
        [id, this.id],
      );
      if (!row) throw new Error("intent not found");
      if (row.state !== "running" && row.state !== "paused" && row.state !== "open") {
        throw new Error(`${ERR_INTENT_STATE_CONFLICT}: intent state ${row.state} cannot be deleted`);
      }
      await exec(
        tx,
        `UPDATE exploration_nodes
         SET state = 'deleted', delete_reason = $3, blocked_reason = NULL,
             content_version = content_version + 1, completed_at = now()
         WHERE id = $1 AND exploration_id = $2`,
        [id, this.id, cleanText(reason)],
      );
      const summary = typeof row.payload?.summary === "string" ? (row.payload.summary as string) : "";
      return summary;
    });
  }

  /**
   * Atomically creates a priority-10 human intent derived from a live finding
   * node, copies that finding's asset anchors, records the
   * finding --derived_from--> intent lineage edge, and persists its audit
   * activity (mirrors db.AddFindingFollowUpIntent). The returned activity is the
   * committed row and may be broadcast as-is without a second appendActivity
   * call. Throws ERR_FINDING_ORIGIN_UNAVAILABLE when the finding's owning task or
   * node is gone. Used by GET-deepen (POST /api/exploration/findings/:id/deepen).
   */
  async addFindingFollowUpIntent(
    findingId: number,
    findingNodeId: number,
    description: string,
    audit: NewActivity,
  ): Promise<{ intentId: number; activity: Activity }> {
    return withTx(this.pool, async (tx) => {
      const live = await queryOne<{ id: string }>(
        tx,
        `SELECT n.id
           FROM findings f
           JOIN tasks t ON t.id = f.task_id
           JOIN exploration_nodes n ON n.id = f.node_id AND n.exploration_id = t.exploration_id
          WHERE f.id = $1 AND f.node_id = $2 AND t.exploration_id = $3 AND n.kind = 'finding'
          FOR SHARE OF f, t, n`,
        [findingId, findingNodeId, this.id],
      );
      if (!live) throw new Error(ERR_FINDING_ORIGIN_UNAVAILABLE);
      const liveNodeId = toNum(live.id);

      const anchorRows = await query<{ asset_id: string }>(
        tx,
        `SELECT asset_id FROM exploration_anchors WHERE node_id = $1 ORDER BY asset_id`,
        [liveNodeId],
      );
      const anchors = anchorRows.map((r) => toNum(r.asset_id));

      const payload: Record<string, unknown> = {
        summary: description,
        source_finding_id: findingId,
        source_finding_node_id: liveNodeId,
      };
      if (anchors.length > 0) payload.asset_ids = anchors;

      const row = await queryOne<{ id: string }>(
        tx,
        `INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
         VALUES ($1, 'intent', $2::jsonb, 10, 'open', 'human') RETURNING id`,
        [this.id, JSON.stringify(cleanJson(payload))],
      );
      const intentId = toNum(row?.id);

      await exec(
        tx,
        `INSERT INTO exploration_anchors(node_id, asset_id)
           SELECT $1, asset_id FROM exploration_anchors WHERE node_id = $2
           ON CONFLICT DO NOTHING`,
        [intentId, liveNodeId],
      );
      await exec(
        tx,
        `INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
         VALUES ($1, $2, 'derived_from', $3)
         ON CONFLICT (exploration_id, src_id, rel, dst_id) DO NOTHING`,
        [this.id, liveNodeId, intentId],
      );

      const summaryIn = (audit.summary ?? "").trim();
      const summary = summaryIn !== "" ? `${summaryIn} #${intentId}` : null;
      const ins = await queryOne<{ id: string; created_at: Date }>(
        tx,
        `INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
         VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),$7,NULLIF($8,''),NULLIF($9,''),$10::jsonb,$11,$12,$13,$14)
         RETURNING id, created_at`,
        [
          this.id,
          intentId,
          cleanText(audit.worker ?? ""),
          cleanText(audit.kind ?? ""),
          cleanText(audit.tool ?? ""),
          cleanText(audit.toolUseId ?? ""),
          !!audit.isError,
          cleanText(summary ?? ""),
          cleanText(audit.detail ?? ""),
          JSON.stringify(cleanJson(audit.metadata ?? {})),
          audit.inputTokens ?? null,
          audit.outputTokens ?? null,
          audit.cacheReadTokens ?? null,
          audit.cacheWriteTokens ?? null,
        ],
      );

      const activity: Activity = {
        id: toNum(ins?.id),
        nodeId: intentId,
        worker: audit.worker ?? null,
        kind: audit.kind ?? null,
        tool: audit.tool ?? null,
        toolUseId: audit.toolUseId ?? null,
        isError: !!audit.isError,
        summary,
        detail: audit.detail ?? null,
        metadata: (audit.metadata ?? {}) as Record<string, unknown>,
        inputTokens: audit.inputTokens ?? null,
        outputTokens: audit.outputTokens ?? null,
        cacheReadTokens: audit.cacheReadTokens ?? null,
        cacheWriteTokens: audit.cacheWriteTokens ?? null,
        mainSeg: audit.mainSeg ?? null,
        createdAt: ins?.created_at ?? new Date(),
      };
      return { intentId, activity };
    });
  }

  /**
   * Rolls back a just-admitted open intent (task admission failed): deletes its
   * audit activity and the still-open intent node. Mirrors
   * db.DiscardOpenIntent. Throws when the intent was no longer open (another
   * actor already consumed it).
   */
  async discardOpenIntent(id: number): Promise<void> {
    await withTx(this.pool, async (tx) => {
      await exec(tx, `DELETE FROM activity WHERE exploration_id = $1 AND node_id = $2`, [this.id, id]);
      const n = await exec(
        tx,
        `DELETE FROM exploration_nodes WHERE id = $1 AND exploration_id = $2 AND kind = 'intent' AND state = 'open'`,
        [id, this.id],
      );
      if (n !== 1) throw new Error(`open intent ${id} was not available for admission rollback`);
    });
  }

  async getNode(id: number): Promise<Node | null> {
    const row = await queryOne<NodeRow>(
      this.pool,
      `SELECT ${NODE_COLS} FROM exploration_nodes WHERE id = $1 AND exploration_id = $2`,
      [id, this.id],
    );
    return row ? mapNode(row) : null;
  }

  async nodes(limit = 500): Promise<Node[]> {
    const rows = await query<NodeRow>(
      this.pool,
      `SELECT ${NODE_COLS} FROM exploration_nodes WHERE exploration_id = $1 ORDER BY id LIMIT $2`,
      [this.id, limit],
    );
    return rows.map(mapNode);
  }

  async listByKind(kind: string, limit = 500): Promise<Node[]> {
    const rows = await query<NodeRow>(
      this.pool,
      `SELECT ${NODE_COLS} FROM exploration_nodes WHERE exploration_id = $1 AND kind = $2 ORDER BY id LIMIT $3`,
      [this.id, kind, limit],
    );
    return rows.map(mapNode);
  }

  async nodesByIDs(ids: number[]): Promise<Node[]> {
    if (ids.length === 0) return [];
    const rows = await query<NodeRow>(
      this.pool,
      `SELECT ${NODE_COLS} FROM exploration_nodes WHERE exploration_id = $1 AND id = ANY($2::bigint[]) ORDER BY id`,
      [this.id, ids],
    );
    return rows.map(mapNode);
  }

  /**
   * "Cold" fact node ids that are safe to fold into a digest: non-origin facts
   * with NO outgoing edges (i.e. not the upstream parent of any intent). Folding a
   * fact that still has downstream `derived_from` edges would orphan those intents
   * — the web graph's collapseDigestGraph drops the reverse `derived_from` (its
   * inverse `yields` now points at the digest), leaving the intents parentless at
   * the 起点. Leaf facts only have incoming `yields` edges, so folding them merely
   * rewires `intent→yields→digest` and cannot create orphans. Ordered by id.
   */
  async foldableFactIds(): Promise<number[]> {
    const rows = await query<{ id: string }>(
      this.pool,
      `SELECT n.id FROM exploration_nodes n
       WHERE n.exploration_id = $1 AND n.kind = 'fact' AND n.state <> 'origin'
         AND NOT EXISTS (SELECT 1 FROM exploration_edges e WHERE e.exploration_id = $1 AND e.src_id = n.id)
       ORDER BY n.id`,
      [this.id],
    );
    return rows.map((r) => toNum(r.id));
  }

  /** Replaces any node's payload (used by the goal editor). */
  async updateNodePayload(id: number, payload: Record<string, unknown>): Promise<void> {
    await exec(
      this.pool,
      `UPDATE exploration_nodes SET payload = $2::jsonb, content_version = content_version + 1
       WHERE id = $1 AND exploration_id = $3`,
      [id, JSON.stringify(cleanJson(payload ?? {})), this.id],
    );
  }

  /** Hard-deletes a node; edges/anchors cascade via FK. Returns whether a row existed. */
  async deleteNode(id: number): Promise<boolean> {
    return (await exec(this.pool, `DELETE FROM exploration_nodes WHERE id = $1 AND exploration_id = $2`, [id, this.id])) > 0;
  }

  /** Nodes anchored to a given asset (for the asset-refs view). */
  async nodesAnchoredToAsset(assetId: number): Promise<Node[]> {
    const rows = await query<NodeRow>(
      this.pool,
      `SELECT ${NODE_COLS} FROM exploration_nodes
       WHERE exploration_id = $1
         AND id IN (SELECT node_id FROM exploration_anchors WHERE asset_id = $2)
       ORDER BY id`,
      [this.id, assetId],
    );
    return rows.map(mapNode);
  }

  /** Open intents ordered by priority desc, id asc (FIFO tiebreak). */
  async frontier(limit = 50): Promise<Node[]> {
    if (limit <= 0) limit = 50;
    const rows = await query<NodeRow>(
      this.pool,
      `SELECT ${NODE_COLS} FROM exploration_nodes
       WHERE exploration_id = $1 AND kind = 'intent' AND state = 'open'
       ORDER BY priority DESC, id ASC LIMIT $2`,
      [this.id, limit],
    );
    return rows.map(mapNode);
  }

  async hasActiveIntent(): Promise<boolean> {
    const row = await queryOne<{ exists: boolean }>(
      this.pool,
      `SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE exploration_id = $1 AND kind = 'intent' AND state IN ('open','running'))`,
      [this.id],
    );
    return !!row?.exists;
  }

  async hasOpenGoal(): Promise<boolean> {
    const row = await queryOne<{ exists: boolean }>(
      this.pool,
      `SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE exploration_id = $1 AND kind = 'goal' AND state = 'open')`,
      [this.id],
    );
    return !!row?.exists;
  }

  /** Atomically moves an open intent to running. Returns true if claimed. */
  async claimIntent(id: number, owner: string): Promise<boolean> {
    const n = await exec(
      this.pool,
      `UPDATE exploration_nodes SET state = 'running', owner = $1
       WHERE id = $2 AND exploration_id = $3 AND kind = 'intent' AND state = 'open'`,
      [cleanText(owner), id, this.id],
    );
    return n === 1;
  }

  async countOpenIntents(): Promise<number> {
    const row = await queryOne<{ c: string }>(
      this.pool,
      `SELECT count(*) AS c FROM exploration_nodes WHERE exploration_id = $1 AND kind = 'intent' AND state = 'open'`,
      [this.id],
    );
    return toNum(row?.c);
  }

  async countFinishedIntents(): Promise<number> {
    const row = await queryOne<{ c: string }>(
      this.pool,
      `SELECT count(*) AS c FROM exploration_nodes WHERE exploration_id = $1 AND kind = 'intent'
         AND state IN ('done','blocked','exhausted','stopped','deleted')`,
      [this.id],
    );
    return toNum(row?.c);
  }

  /** Node counts grouped by kind. */
  async stats(): Promise<Record<string, number>> {
    const rows = await query<{ kind: string; c: string }>(
      this.pool,
      `SELECT kind, count(*) AS c FROM exploration_nodes WHERE exploration_id = $1 GROUP BY kind`,
      [this.id],
    );
    const out: Record<string, number> = {};
    for (const r of rows) out[r.kind] = toNum(r.c);
    return out;
  }

  // --- edges ---

  async edges(limit = 5000): Promise<Edge[]> {
    const rows = await query<{ src_id: string; dst_id: string; rel: string }>(
      this.pool,
      `SELECT src_id, dst_id, rel FROM exploration_edges WHERE exploration_id = $1 ORDER BY src_id, dst_id LIMIT $2`,
      [this.id, limit],
    );
    return rows.map((r) => ({ srcId: toNum(r.src_id), dstId: toNum(r.dst_id), rel: r.rel }));
  }

  /** Sub-DAG from the exploration root to a node: the node + all its ancestors
   * (nodes that reverse-reach it by walking edges src<-dst), plus every edge
   * whose both endpoints lie in that set (mirrors db/exploration.go FindingLineage).
   * Empty (not an error) for a nonexistent node. */
  async findingLineage(nodeId: number): Promise<{ nodes: Node[]; edges: Edge[] }> {
    const nodeRows = await query<NodeRow>(
      this.pool,
      `WITH RECURSIVE anc(id) AS (
         SELECT $2::bigint
       UNION
         SELECT e.src_id FROM exploration_edges e JOIN anc ON e.dst_id = anc.id WHERE e.exploration_id = $1
       )
       SELECT ${NODE_COLS} FROM exploration_nodes
       WHERE exploration_id = $1 AND id IN (SELECT id FROM anc)
       ORDER BY id`,
      [this.id, nodeId],
    );
    const nodes = nodeRows.map(mapNode);
    if (nodes.length === 0) return { nodes: [], edges: [] };
    const edgeRows = await query<{ src_id: string; dst_id: string; rel: string }>(
      this.pool,
      `WITH RECURSIVE anc(id) AS (
         SELECT $2::bigint
       UNION
         SELECT e.src_id FROM exploration_edges e JOIN anc ON e.dst_id = anc.id WHERE e.exploration_id = $1
       )
       SELECT src_id, dst_id, rel FROM exploration_edges
       WHERE exploration_id = $1
         AND src_id IN (SELECT id FROM anc)
         AND dst_id IN (SELECT id FROM anc)`,
      [this.id, nodeId],
    );
    const edges = edgeRows.map((r) => ({ srcId: toNum(r.src_id), dstId: toNum(r.dst_id), rel: r.rel }));
    return { nodes, edges };
  }

  /** Paged, filtered node listing (kind/state CSV, payload substring, id order). */
  async nodesPage(filter: NodesPageFilter): Promise<{ items: Node[]; total: number }> {
    const where: string[] = ["exploration_id = $1"];
    const params: unknown[] = [this.id];
    if (filter.kinds && filter.kinds.length > 0) {
      params.push(filter.kinds);
      where.push(`kind = ANY($${params.length}::text[])`);
    }
    if (filter.states && filter.states.length > 0) {
      params.push(filter.states);
      where.push(`state = ANY($${params.length}::text[])`);
    }
    if (filter.q && filter.q.trim() !== "") {
      params.push("%" + filter.q.trim() + "%");
      where.push(`payload::text ILIKE $${params.length}`);
    }
    const whereSql = where.join(" AND ");
    const totalRow = await queryOne<{ c: string }>(
      this.pool,
      `SELECT count(*) AS c FROM exploration_nodes WHERE ${whereSql}`,
      params,
    );
    const order = filter.order === "asc" ? "ASC" : "DESC";
    const size = Math.min(Math.max(filter.size ?? 20, 1), 200);
    const page = Math.max(filter.page ?? 1, 1);
    const offset = (page - 1) * size;
    const rows = await query<NodeRow>(
      this.pool,
      `SELECT ${NODE_COLS} FROM exploration_nodes WHERE ${whereSql} ORDER BY id ${order}
       LIMIT $${params.length + 1} OFFSET $${params.length + 2}`,
      [...params, size, offset],
    );
    return { items: rows.map(mapNode), total: toNum(totalRow?.c) };
  }

  /** Edges whose source OR destination is in the given node ids. */
  async edgesTouching(ids: number[]): Promise<Edge[]> {
    if (ids.length === 0) return [];
    const rows = await query<{ src_id: string; dst_id: string; rel: string }>(
      this.pool,
      `SELECT src_id, dst_id, rel FROM exploration_edges
       WHERE exploration_id = $1 AND (src_id = ANY($2::bigint[]) OR dst_id = ANY($2::bigint[]))`,
      [this.id, ids],
    );
    return rows.map((r) => ({ srcId: toNum(r.src_id), dstId: toNum(r.dst_id), rel: r.rel }));
  }

  /** Anchor asset ids per node id (from exploration_anchors). */
  async nodeAssets(ids: number[]): Promise<Record<number, number[]>> {
    if (ids.length === 0) return {};
    const rows = await query<{ node_id: string; asset_id: string }>(
      this.pool,
      `SELECT node_id, asset_id FROM exploration_anchors WHERE node_id = ANY($1::bigint[])`,
      [ids],
    );
    const out: Record<number, number[]> = {};
    for (const r of rows) {
      const n = toNum(r.node_id);
      (out[n] ??= []).push(toNum(r.asset_id));
    }
    return out;
  }

  /** Newest-first page of one node kind, cursor `before` (id < before). */
  async listByKindPage(kind: string, before: number, limit: number): Promise<{ items: Node[]; hasMore: boolean }> {
    const params: unknown[] = [this.id, kind];
    let sql = `SELECT ${NODE_COLS} FROM exploration_nodes WHERE exploration_id = $1 AND kind = $2`;
    if (before > 0) {
      params.push(before);
      sql += ` AND id < $${params.length}`;
    }
    params.push(limit + 1);
    sql += ` ORDER BY id DESC LIMIT $${params.length}`;
    const rows = await query<NodeRow>(this.pool, sql, params);
    const hasMore = rows.length > limit;
    return { items: (hasMore ? rows.slice(0, limit) : rows).map(mapNode), hasMore };
  }

  /** Fetches one activity step by id (for the activity detail endpoint). */
  async getActivity(id: number): Promise<Activity | null> {
    const row = await queryOne<ActivityRow>(
      this.pool,
      `SELECT id, node_id, worker, kind, tool, tool_use_id, is_error, summary, metadata,
              input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg, created_at
       FROM activity WHERE exploration_id = $1 AND id = $2`,
      [this.id, id],
    );
    return row ? mapActivity(row) : null;
  }

  /** Token totals aggregated from the activity stream. */
  async tokenTotals(): Promise<{ input: number; output: number; cacheRead: number; cacheWrite: number }> {
    const row = await queryOne<{ i: string; o: string; cr: string; cw: string }>(
      this.pool,
      `SELECT COALESCE(SUM(input_tokens),0) AS i, COALESCE(SUM(output_tokens),0) AS o,
              COALESCE(SUM(cache_read_tokens),0) AS cr, COALESCE(SUM(cache_write_tokens),0) AS cw
       FROM activity WHERE exploration_id = $1`,
      [this.id],
    );
    return { input: toNum(row?.i), output: toNum(row?.o), cacheRead: toNum(row?.cr), cacheWrite: toNum(row?.cw) };
  }

  /** Fact ids yielded (descendants via yields/derived_from) by an intent. */
  async factsYielded(intentId: number): Promise<number[]> {
    const rows = await query<{ dst_id: string }>(
      this.pool,
      `SELECT dst_id FROM exploration_edges WHERE exploration_id = $1 AND src_id = $2 AND rel IN ('yields','derived_from')`,
      [this.id, intentId],
    );
    return rows.map((r) => toNum(r.dst_id));
  }

  // --- activity ---

  /** Appends one activity step, returns its id. */
  async appendActivity(a: NewActivity): Promise<number> {
    const row = await queryOne<{ id: string }>(
      this.pool,
      `INSERT INTO activity(exploration_id, node_id, worker, kind, tool, tool_use_id, is_error, summary, detail, metadata, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg)
       VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),$7,NULLIF($8,''),NULLIF($9,''),$10::jsonb,$11,$12,$13,$14,$15)
       RETURNING id`,
      [
        this.id,
        a.nodeId ?? null,
        cleanText(a.worker ?? ""),
        cleanText(a.kind ?? ""),
        cleanText(a.tool ?? ""),
        cleanText(a.toolUseId ?? ""),
        !!a.isError,
        cleanText(a.summary ?? ""),
        cleanText(a.detail ?? ""),
        JSON.stringify(cleanJson(a.metadata ?? {})),
        a.inputTokens ?? null,
        a.outputTokens ?? null,
        a.cacheReadTokens ?? null,
        a.cacheWriteTokens ?? null,
        a.mainSeg ?? null,
      ],
    );
    return toNum(row?.id);
  }

  /** Activity for a node (or all when nodeId=null) since a cursor id, oldest first. */
  async activityList(nodeId: number | null, sinceId: number, limit = 200): Promise<{ rows: Activity[]; maxId: number }> {
    const rows = await query<ActivityRow>(
      this.pool,
      `SELECT id, node_id, worker, kind, tool, tool_use_id, is_error, summary, metadata,
              input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, main_seg, created_at
       FROM activity
       WHERE exploration_id = $1 AND ($2::bigint IS NULL OR node_id = $2::bigint) AND id > $3
       ORDER BY id ASC LIMIT $4`,
      [this.id, nodeId, sinceId, limit],
    );
    let maxId = sinceId;
    const out = rows.map((r) => {
      const a = mapActivity(r);
      if (a.id > maxId) maxId = a.id;
      return a;
    });
    return { rows: out, maxId };
  }

  // --- main sessions ---

  /** Current main-agent segment (MAX(seq) or 0). */
  async currentMainSeg(): Promise<number> {
    const row = await queryOne<{ m: string }>(
      this.pool,
      `SELECT COALESCE(MAX(seq), 0) AS m FROM main_sessions WHERE exploration_id = $1`,
      [this.id],
    );
    return toNum(row?.m);
  }

  async listMainSessions(): Promise<MainSession[]> {
    const rows = await query<{ seq: number; created_at: Date }>(
      this.pool,
      `SELECT seq, created_at FROM main_sessions WHERE exploration_id = $1 ORDER BY seq`,
      [this.id],
    );
    return rows.map((r) => ({ seq: r.seq, createdAt: r.created_at }));
  }

  /** Creates a new main-agent session segment and returns it. */
  async newMainSession(): Promise<MainSession> {
    return withTx(this.pool, async (tx) => {
      const row = await queryOne<{ seq: number; created_at: Date }>(
        tx,
        `INSERT INTO main_sessions(exploration_id, seq)
         SELECT $1, COALESCE(MAX(seq), 0) + 1 FROM main_sessions WHERE exploration_id = $1
         RETURNING seq, created_at`,
        [this.id],
      );
      return { seq: row?.seq ?? 1, createdAt: row?.created_at ?? new Date() };
    });
  }
}

interface ActivityRow extends QueryResultRow {
  id: string;
  node_id: string | null;
  worker: string | null;
  kind: string | null;
  tool: string | null;
  tool_use_id: string | null;
  is_error: boolean;
  summary: string | null;
  metadata: Record<string, unknown> | null;
  input_tokens: number | null;
  output_tokens: number | null;
  cache_read_tokens: number | null;
  cache_write_tokens: number | null;
  main_seg: number | null;
  created_at: Date;
}

function mapActivity(r: ActivityRow): Activity {
  return {
    id: toNum(r.id),
    nodeId: r.node_id === null ? null : toNum(r.node_id),
    worker: r.worker,
    kind: r.kind,
    tool: r.tool,
    toolUseId: r.tool_use_id,
    isError: r.is_error,
    summary: r.summary,
    metadata: r.metadata ?? {},
    inputTokens: r.input_tokens,
    outputTokens: r.output_tokens,
    cacheReadTokens: r.cache_read_tokens,
    cacheWriteTokens: r.cache_write_tokens,
    mainSeg: r.main_seg,
    createdAt: r.created_at,
  };
}

/** Returns a bound exploration store handle (mirrors DB.Exploration(id)). */
export function exploration(pool: Pool, id: number): ExplorationStore {
  return new ExplorationStore(pool, id);
}
