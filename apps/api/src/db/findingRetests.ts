import type { Pool } from "pg";
import { exec, query, queryOne, toNum, withTx, type Queryable } from "./query.js";

// Finding-retest repository (mirrors db/finding_retests.go). A retest is the
// durable record of re-verifying a finding through a dedicated conversation: the
// source finding + assets + task constraints are snapshotted at start, an agent
// (key "retester") re-checks it, and a single terminal verdict is sealed back.
// The snapshot is only loaded for the agent, never with the history list.

/** The agent key the retest conversation binds to. */
export const FindingRetestAgentKey = "retester";

/** Raised when a result is saved for a retest that is no longer running. */
export const ErrRetestNotRunning = "本次复测已结束或尚未开始，请从漏洞详情发起新的复测";

/** One historical retest (snapshot omitted; it is agent-only). */
export interface FindingRetest {
  id: number;
  finding_id: number;
  conversation_id: number | null;
  status: string;
  verdict: string;
  notes: string;
  summary: string;
  evidence: string;
  error: string;
  created_at: Date;
  started_at: Date | null;
  finished_at: Date | null;
}

/** A retest plus its raw snapshot JSON (agent-only read path). */
export interface FindingRetestWithSnapshot extends FindingRetest {
  snapshot: unknown;
}

/** Small status payload polled by the findings list (finding id as string). */
export interface ActiveFindingRetest {
  id: number;
  finding_id: string;
  conversation_id: number;
  status: string;
}

/** Outcome of starting a retest: the row (or the already-active one), the bound
 * conversation id, and whether a new run was created (vs. deduplicated). */
export interface CreateFindingRetestResult {
  retest: FindingRetest;
  conversationId: number;
  created: boolean;
}

const RETEST_COLS = `id, finding_id, conversation_id, status, verdict, notes, summary, evidence, error, created_at, started_at, finished_at`;

interface RetestRow {
  id: string;
  finding_id: string;
  conversation_id: string | null;
  status: string;
  verdict: string;
  notes: string;
  summary: string;
  evidence: string;
  error: string;
  created_at: Date;
  started_at: Date | null;
  finished_at: Date | null;
}

function mapRetest(r: RetestRow): FindingRetest {
  return {
    id: toNum(r.id),
    finding_id: toNum(r.finding_id),
    conversation_id: r.conversation_id === null ? null : toNum(r.conversation_id),
    status: r.status,
    verdict: r.verdict,
    notes: r.notes,
    summary: r.summary,
    evidence: r.evidence,
    error: r.error,
    created_at: r.created_at,
    started_at: r.started_at,
    finished_at: r.finished_at,
  };
}

/** History of a finding's retests, newest first. */
export async function listFindingRetests(q: Queryable, findingID: number): Promise<FindingRetest[]> {
  const rows = await query<RetestRow>(
    q,
    `SELECT ${RETEST_COLS} FROM finding_retests WHERE finding_id=$1 ORDER BY id DESC`,
    [findingID],
  );
  return rows.map(mapRetest);
}

/** Retests still pending/running and bound to a conversation, oldest first. */
export async function listActiveFindingRetests(q: Queryable): Promise<ActiveFindingRetest[]> {
  const rows = await query<{ id: string; finding_id: string; conversation_id: string; status: string }>(
    q,
    `SELECT id, finding_id, conversation_id, status FROM finding_retests
     WHERE status IN ('pending','running') AND conversation_id IS NOT NULL ORDER BY id`,
  );
  return rows.map((r) => ({
    id: toNum(r.id),
    finding_id: String(toNum(r.finding_id)),
    conversation_id: toNum(r.conversation_id),
    status: r.status,
  }));
}

/** The agent-facing prompt that opens the retest conversation. */
export function findingRetestInitialMessage(r: FindingRetest): string {
  let msg = `请复测漏洞 #${r.finding_id}。先调用 get_finding_retest_context 读取本会话关联的原始证据与约束，再执行针对性验证，最后调用 record_finding_retest_result 保存结论。`;
  if (r.notes !== "") msg += "\n\n本次复测补充说明：\n" + r.notes;
  return msg;
}

/**
 * Atomically snapshots the source, creates its conversation, and persists the
 * initial message. A finding row lock deduplicates simultaneous clicks across
 * clients; an existing active run is returned without dispatching a new one.
 * Returns null when the finding does not exist (the FOR UPDATE row is absent).
 */
export async function createFindingRetest(
  pool: Pool,
  findingID: number,
  notes: string,
): Promise<CreateFindingRetestResult | null> {
  return withTx(pool, async (tx) => {
    const src = await queryOne<{ title: string; snapshot: unknown }>(
      tx,
      `SELECT COALESCE(NULLIF(f.name,''), NULLIF(f.vulnclass,''), '未分类') AS title,
              jsonb_build_object(
                'finding', to_jsonb(f),
                'assets', COALESCE((SELECT jsonb_agg(to_jsonb(a)) FROM assets a WHERE f.asset_ids @> to_jsonb(ARRAY[a.id])), '[]'::jsonb),
                'constraints', COALESCE((SELECT jsonb_agg(to_jsonb(c)) FROM task_constraints c JOIN tasks t ON t.exploration_id=c.exploration_id WHERE t.id=f.task_id), '[]'::jsonb)
              ) AS snapshot
         FROM findings f WHERE f.id=$1 FOR UPDATE OF f`,
      [findingID],
    );
    if (!src) return null;

    // Dedupe: an active run for this finding is returned without a new dispatch.
    const existing = await queryOne<RetestRow>(
      tx,
      `SELECT ${RETEST_COLS} FROM finding_retests WHERE finding_id=$1 AND status IN ('pending','running')`,
      [findingID],
    );
    if (existing) {
      return {
        retest: mapRetest(existing),
        conversationId: existing.conversation_id === null ? 0 : toNum(existing.conversation_id),
        created: false,
      };
    }

    // Keep the title within the ordinary conversation limit.
    let title = src.title;
    const runes = Array.from(title);
    if (runes.length > 100) title = runes.slice(0, 100).join("");

    const conv = await queryOne<{ id: string }>(
      tx,
      `INSERT INTO conversations(agent_key, title) VALUES ($1, $2) RETURNING id`,
      [FindingRetestAgentKey, `复测 #${findingID} · ${title}`],
    );
    if (!conv) throw new Error("failed to create retest conversation");
    const convId = toNum(conv.id);

    const row = await queryOne<RetestRow>(
      tx,
      `INSERT INTO finding_retests(finding_id, conversation_id, notes, snapshot)
       VALUES ($1, $2, $3, $4::jsonb) RETURNING ${RETEST_COLS}`,
      [findingID, convId, notes.trim(), JSON.stringify(src.snapshot)],
    );
    if (!row) throw new Error("failed to create retest");
    const retest = mapRetest(row);

    await exec(
      tx,
      `INSERT INTO conversation_activities(conversation_id, worker, kind, summary, detail)
       VALUES ($1, $2, 'user', $3, $4)`,
      [convId, FindingRetestAgentKey, `请复测漏洞 #${findingID}`, findingRetestInitialMessage(retest)],
    );

    return { retest, conversationId: convId, created: true };
  });
}

/** Loads a conversation's retest WITH its snapshot (agent-only read path). */
export async function findingRetestForConversation(
  q: Queryable,
  conversationID: number,
): Promise<FindingRetestWithSnapshot | null> {
  const row = await queryOne<RetestRow & { snapshot: unknown }>(
    q,
    `SELECT ${RETEST_COLS}, snapshot FROM finding_retests WHERE conversation_id=$1`,
    [conversationID],
  );
  if (!row) return null;
  return { ...mapRetest(row), snapshot: row.snapshot };
}

/** Marks a pending retest running. Returns false when it was already sealed. */
export async function startFindingRetest(pool: Pool, id: number): Promise<boolean> {
  const n = await exec(
    pool,
    `UPDATE finding_retests SET status='running', started_at=now() WHERE id=$1 AND status='pending'`,
    [id],
  );
  return n === 1;
}

/**
 * Saves the single terminal verdict for a conversation's running retest. Never
 * accepts a finding/conversation id from the model: ownership is the runtime
 * conversation. A repeat with identical values is idempotent; a different second
 * verdict is refused (the row no longer matches the running+empty/equal guard).
 */
export async function recordFindingRetestResult(
  pool: Pool,
  conversationID: number,
  verdict: string,
  summary: string,
  evidence: string,
): Promise<void> {
  if (verdict !== "reproduced" && verdict !== "fixed" && verdict !== "inconclusive") {
    throw new Error("verdict 必须为 reproduced / fixed / inconclusive");
  }
  const sum = summary.trim();
  const ev = evidence.trim();
  if (sum === "" || ev === "") {
    throw new Error("summary 与 evidence 不能为空；无法确认时说明实际检查及阻塞原因");
  }
  if (sum.length > 16000 || ev.length > 128000) {
    throw new Error("复测结论过长（summary ≤ 16KB，evidence ≤ 128KB）");
  }
  const n = await exec(
    pool,
    `UPDATE finding_retests SET verdict=$2, summary=$3, evidence=$4
     WHERE conversation_id=$1 AND status='running'
       AND (verdict='' OR (verdict=$2 AND summary=$3 AND evidence=$4))`,
    [conversationID, verdict, sum, ev],
  );
  if (n === 0) throw new Error(ErrRetestNotRunning);
}

/**
 * Seals a retest with a terminal status. Cancellation/failure takes precedence
 * over a staged verdict so an interrupted test cannot appear successfully fixed.
 * A completed run that recorded no verdict is downgraded to failed. Only a fixed
 * verdict flips the finding to the "fixed" triage status, in the same transaction.
 */
export async function finishFindingRetest(pool: Pool, id: number, status: string, reason: string): Promise<void> {
  if (status !== "completed" && status !== "failed" && status !== "stopped") {
    throw new Error("invalid terminal retest status");
  }
  await withTx(pool, async (tx) => {
    // Lock the finding first, matching creation and cascading deletion.
    const frow = await queryOne<{ id: string }>(
      tx,
      `SELECT f.id FROM findings f WHERE f.id=(SELECT finding_id FROM finding_retests WHERE id=$1) FOR UPDATE OF f`,
      [id],
    );
    if (!frow) return; // finding/retest already deleted
    const upd = await queryOne<{ status: string; verdict: string }>(
      tx,
      `UPDATE finding_retests SET
         status = CASE WHEN $2='completed' AND verdict='' THEN 'failed' ELSE $2 END,
         error  = CASE WHEN $2='completed' AND verdict='' THEN 'Agent 未保存复测结论，请查看会话后重新复测' ELSE $3 END,
         finished_at = now()
       WHERE id=$1 AND status IN ('pending','running')
       RETURNING status, verdict`,
      [id, status, reason],
    );
    if (!upd) return; // a replay must not overwrite a later manual triage decision
    if (upd.status === "completed" && upd.verdict === "fixed") {
      await exec(tx, `UPDATE findings SET status='fixed' WHERE id=$1`, [toNum(frow.id)]);
    }
  });
}

/** Seals a conversation's unfinished retest when the runner could not load it by
 * id (the retest id is unknown on that path). Without it a read error leaves the
 * row 'pending' forever and later 发起复测 is deduped against a dead run. */
export async function failPendingRetestForConversation(
  pool: Pool,
  conversationID: number,
  reason: string,
): Promise<void> {
  await exec(
    pool,
    `UPDATE finding_retests SET status='failed', error=$2, finished_at=now()
     WHERE conversation_id=$1 AND status IN ('pending','running')`,
    [conversationID, reason],
  );
}

/** Startup recovery: a process restart interrupts any in-flight retest, so seal
 * all pending/running rows as stopped with a "please retry" reason. */
export async function recoverFindingRetests(pool: Pool): Promise<void> {
  await exec(
    pool,
    `UPDATE finding_retests SET status='stopped', error='服务重启，复测已中断，请重新发起', finished_at=now()
     WHERE status IN ('pending','running')`,
  );
}
