import type { Pool } from "pg";
import { cleanText, exec, query, queryOne, toNum } from "./query.js";
import type { Activity, NewActivity } from "./exploration.js";

// Conversations repository (mirrors db/conversation.go). A conversation is a
// ChatGPT-style thread bound to an agent key, independent of the pentest task
// graph. Its steps live in conversation_activities; the browser polls
// conversation_activities for live updates (no per-conversation SSE).
//
// The returned Conversation is shaped exactly like the JSON the frontend consumes
// (server/db.Conversation), so routes can serialise it verbatim.

export interface Conversation {
  id: number;
  agent_key: string;
  title: string;
  llm_profile_id?: number; // omitempty
  pinned: boolean;
  pinned_at?: string; // omitempty (ISO)
  created_at: string;
  updated_at: string;
}

export interface ConversationPatch {
  title?: string;
  pinned?: boolean;
}

export interface ConvTokenSummary {
  llm_profile_id?: number;
  created_at: string;
  input_tokens: number;
  output_tokens: number;
  cache_read_tokens: number;
  cache_write_tokens: number;
}

interface ConvRow {
  id: string;
  agent_key: string;
  title: string;
  llm_profile_id: string | null;
  pinned_at: Date | null;
  created_at: Date;
  updated_at: Date;
}

const CONV_COLS = `id, agent_key, title, llm_profile_id, pinned_at, created_at, updated_at`;

function mapConv(r: ConvRow): Conversation {
  const c: Conversation = {
    id: toNum(r.id),
    agent_key: r.agent_key,
    title: r.title,
    pinned: r.pinned_at !== null,
    created_at: r.created_at.toISOString(),
    updated_at: r.updated_at.toISOString(),
  };
  if (r.llm_profile_id !== null) c.llm_profile_id = toNum(r.llm_profile_id);
  if (r.pinned_at !== null) c.pinned_at = r.pinned_at.toISOString();
  return c;
}

/** Opens a new chat thread for agentKey with an initial title. */
export async function createConversation(
  pool: Pool,
  agentKey: string,
  title: string,
  llmProfileId: number | null,
): Promise<Conversation> {
  const row = await queryOne<ConvRow>(
    pool,
    `INSERT INTO conversations(agent_key, title, llm_profile_id) VALUES ($1, $2, $3) RETURNING ${CONV_COLS}`,
    [agentKey, title, llmProfileId],
  );
  if (!row) throw new Error("failed to create conversation");
  return mapConv(row);
}

/** Sets (or clears, with null) the LLM profile override for a conversation. */
export async function updateConversationProfile(pool: Pool, id: number, llmProfileId: number | null): Promise<void> {
  await exec(pool, `UPDATE conversations SET llm_profile_id=$2 WHERE id=$1`, [id, llmProfileId]);
}

/** All threads, most-recently-updated first; pinned threads float to the top. */
export async function listConversations(pool: Pool): Promise<Conversation[]> {
  const rows = await query<ConvRow>(
    pool,
    `SELECT ${CONV_COLS} FROM conversations
ORDER BY (pinned_at IS NOT NULL) DESC, pinned_at DESC NULLS LAST, updated_at DESC, id DESC`,
  );
  return rows.map(mapConv);
}

export async function getConversation(pool: Pool, id: number): Promise<Conversation | null> {
  const row = await queryOne<ConvRow>(pool, `SELECT ${CONV_COLS} FROM conversations WHERE id=$1`, [id]);
  return row ? mapConv(row) : null;
}

/**
 * Applies a partial title/pin mutation and returns the updated row (null when the
 * id is unknown). Pinning an already-pinned thread keeps its original pin order.
 */
export async function updateConversation(pool: Pool, id: number, patch: ConversationPatch): Promise<Conversation | null> {
  const row = await queryOne<ConvRow>(
    pool,
    `UPDATE conversations SET
	title = CASE WHEN $2::boolean THEN $3 ELSE title END,
	pinned_at = CASE
		WHEN $4::boolean IS NULL THEN pinned_at
		WHEN $4::boolean THEN COALESCE(pinned_at, now())
		ELSE NULL
	END
WHERE id=$1
RETURNING ${CONV_COLS}`,
    [id, patch.title !== undefined, patch.title ?? null, patch.pinned ?? null],
  );
  return row ? mapConv(row) : null;
}

/** Sets a thread's title (used by automatic first-message titles). */
export async function renameConversation(pool: Pool, id: number, title: string): Promise<void> {
  await updateConversation(pool, id, { title });
}

/**
 * Updates a thread only while its title is still the initial placeholder/preview,
 * so async auto-title writes never overwrite a concurrent manual rename.
 */
export async function renameConversationIfTitle(pool: Pool, id: number, title: string, initial: string): Promise<void> {
  await exec(pool, `UPDATE conversations SET title=$2 WHERE id=$1 AND title IN ('', '新对话', $3)`, [id, title, initial]);
}

/** Bumps updated_at so the thread floats to the top of the list. */
export async function touchConversation(pool: Pool, id: number): Promise<void> {
  await exec(pool, `UPDATE conversations SET updated_at=now() WHERE id=$1`, [id]);
}

/** Removes a thread; its activities cascade via FK. */
export async function deleteConversation(pool: Pool, id: number): Promise<void> {
  await exec(pool, `DELETE FROM conversations WHERE id=$1`, [id]);
}

/** Removes existing threads in one statement and returns the ids actually present. */
export async function deleteConversations(pool: Pool, ids: number[]): Promise<number[]> {
  if (ids.length === 0) return [];
  const rows = await query<{ id: string }>(pool, `DELETE FROM conversations WHERE id=ANY($1::bigint[]) RETURNING id`, [
    ids,
  ]);
  return rows.map((r) => toNum(r.id));
}

// --- conversation activities -------------------------------------------------

interface ActivityRow {
  id: string;
  worker: string | null;
  kind: string | null;
  tool: string | null;
  tool_use_id: string | null;
  is_error: boolean;
  summary: string | null;
  created_at: Date;
  input_tokens: number | null;
  output_tokens: number | null;
  cache_read_tokens: number | null;
  cache_write_tokens: number | null;
}

const ACT_COLS = `id, COALESCE(worker,'') AS worker, COALESCE(kind,'') AS kind, COALESCE(tool,'') AS tool,
  COALESCE(tool_use_id,'') AS tool_use_id, is_error, COALESCE(summary,'') AS summary, created_at,
  input_tokens, output_tokens, cache_read_tokens, cache_write_tokens`;

function mapActivity(r: ActivityRow): Activity {
  return {
    id: toNum(r.id),
    nodeId: null,
    worker: r.worker ?? "",
    kind: r.kind ?? "",
    tool: r.tool ?? "",
    toolUseId: r.tool_use_id ?? "",
    isError: r.is_error,
    summary: r.summary ?? "",
    metadata: {},
    inputTokens: r.input_tokens,
    outputTokens: r.output_tokens,
    cacheReadTokens: r.cache_read_tokens,
    cacheWriteTokens: r.cache_write_tokens,
    mainSeg: null,
    createdAt: r.created_at,
  };
}

/** Records one step of a conversation and returns its id (nodeId is ignored here). */
export async function appendConvActivity(pool: Pool, convId: number, a: NewActivity): Promise<number> {
  const row = await queryOne<{ id: string }>(
    pool,
    `INSERT INTO conversation_activities(conversation_id, worker, kind, tool, tool_use_id, is_error, summary, detail, input_tokens, output_tokens, cache_read_tokens, cache_write_tokens)
VALUES ($1,NULLIF($2,''),NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,NULLIF($7,''),NULLIF($8,''),$9,$10,$11,$12)
RETURNING id`,
    [
      convId,
      a.worker ? cleanText(a.worker) : "",
      a.kind ? cleanText(a.kind) : "",
      a.tool ? cleanText(a.tool) : "",
      a.toolUseId ? cleanText(a.toolUseId) : "",
      a.isError ?? false,
      a.summary ? cleanText(a.summary) : "",
      a.detail ? cleanText(a.detail) : "",
      a.inputTokens ?? null,
      a.outputTokens ?? null,
      a.cacheReadTokens ?? null,
      a.cacheWriteTokens ?? null,
    ],
  );
  return row ? toNum(row.id) : 0;
}

/** Steps after sinceID (exclusive), summary-only, ascending; returns the new cursor. */
export async function convActivityList(
  pool: Pool,
  convId: number,
  sinceId: number,
  limit: number,
): Promise<{ items: Activity[]; cursor: number }> {
  const lim = limit <= 0 ? 500 : limit;
  const rows = await query<ActivityRow>(
    pool,
    `SELECT ${ACT_COLS} FROM conversation_activities WHERE conversation_id=$1 AND id>$2 ORDER BY id LIMIT $3`,
    [convId, sinceId, lim],
  );
  let cursor = sinceId;
  const items = rows.map((r) => {
    const a = mapActivity(r);
    if (a.id > cursor) cursor = a.id;
    return a;
  });
  return { items, cursor };
}

/**
 * One reverse-pagination page: up to `limit` steps ending before id `before`
 * (before <= 0 = latest), returned ascending. `hasMore` reports still-older steps.
 */
export async function convActivityPage(
  pool: Pool,
  convId: number,
  before: number,
  limit: number,
): Promise<{ items: Activity[]; hasMore: boolean }> {
  const lim = limit <= 0 ? 200 : limit;
  const rows = await query<ActivityRow>(
    pool,
    `SELECT ${ACT_COLS} FROM conversation_activities
WHERE conversation_id=$1 AND ($2 <= 0 OR id < $2)
ORDER BY id DESC LIMIT $3`,
    [convId, before, lim + 1],
  );
  const hasMore = rows.length > lim;
  const desc = hasMore ? rows.slice(0, lim) : rows;
  // reverse newest-first window into ascending id order for display.
  const items = desc.map(mapActivity).reverse();
  return { items, hasMore };
}

/** Lazily returns the full detail blob for one step ("" when absent). */
export async function convActivityDetail(pool: Pool, convId: number, id: number): Promise<string> {
  const row = await queryOne<{ detail: string | null }>(
    pool,
    `SELECT detail FROM conversation_activities WHERE id=$1 AND conversation_id=$2`,
    [id, convId],
  );
  return row?.detail ?? "";
}

/** One row per conversation with its summed result-row token usage. */
export async function conversationTokenSummaries(pool: Pool): Promise<ConvTokenSummary[]> {
  const rows = await query<{
    llm_profile_id: string | null;
    created_at: Date;
    input_tokens: string;
    output_tokens: string;
    cache_read_tokens: string;
    cache_write_tokens: string;
  }>(
    pool,
    `SELECT c.llm_profile_id, c.created_at,
       COALESCE(sum(ca.input_tokens),0) AS input_tokens, COALESCE(sum(ca.output_tokens),0) AS output_tokens,
       COALESCE(sum(ca.cache_read_tokens),0) AS cache_read_tokens, COALESCE(sum(ca.cache_write_tokens),0) AS cache_write_tokens
FROM conversations c
LEFT JOIN conversation_activities ca ON ca.conversation_id = c.id AND ca.kind = 'result'
GROUP BY c.id`,
  );
  return rows.map((r) => {
    const out: ConvTokenSummary = {
      created_at: r.created_at.toISOString(),
      input_tokens: toNum(r.input_tokens),
      output_tokens: toNum(r.output_tokens),
      cache_read_tokens: toNum(r.cache_read_tokens),
      cache_write_tokens: toNum(r.cache_write_tokens),
    };
    if (r.llm_profile_id !== null) out.llm_profile_id = toNum(r.llm_profile_id);
    return out;
  });
}
