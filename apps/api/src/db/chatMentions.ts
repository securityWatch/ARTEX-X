import type { Pool } from "pg";
import { query, toNum } from "./query.js";

// Chat @-mention search (mirrors db/chat_mentions.go). Searches the shared asset /
// finding / company catalog for the composer's reference picker. Uses a keyset
// cursor (last result's stable sort key) instead of an offset, so paging later
// results does not repeatedly skip earlier ones.

export interface ChatMention {
  kind: string;
  id: number;
  label: string;
  description: string;
}

export interface ChatMentionPage {
  items: ChatMention[];
  next_cursor?: string;
}

const VALID_KINDS = new Set([
  "finding",
  "company",
  "asset",
  "endpoint",
  "ip",
  "app",
  "root_domain",
  "subdomain",
  "service",
]);

export function validChatMentionKind(kind: string): boolean {
  return VALID_KINDS.has(kind);
}

export class InvalidChatMentionCursorError extends Error {
  constructor() {
    super("分页位置无效，请重新搜索");
  }
}

interface ChatMentionCursor {
  id: number;
  kind: string;
  exact: boolean;
  scope: string;
  query: string;
}

function decodeCursor(cursor: string): ChatMentionCursor {
  if (cursor.length > 2048) throw new InvalidChatMentionCursorError();
  let after: ChatMentionCursor;
  try {
    const blob = Buffer.from(cursor, "base64url").toString("utf8");
    after = JSON.parse(blob) as ChatMentionCursor;
  } catch {
    throw new InvalidChatMentionCursorError();
  }
  if (
    !after ||
    typeof after.id !== "number" ||
    after.id <= 0 ||
    !validChatMentionKind(after.kind) ||
    typeof after.scope !== "string" ||
    typeof after.query !== "string" ||
    typeof after.exact !== "boolean"
  ) {
    throw new InvalidChatMentionCursorError();
  }
  return after;
}

function escapeLike(query: string): string {
  return query.replace(/[\\%_]/g, (c) => "\\" + c);
}

/** Searches the shared catalog. Values stay SQL parameters; %/_/backslash are literal. */
export async function searchChatMentionsPage(
  pool: Pool,
  kind: string,
  queryStr: string,
  cursor: string,
): Promise<ChatMentionPage> {
  if (kind !== "" && !validChatMentionKind(kind)) {
    throw new Error("不支持的引用类型");
  }
  let after: ChatMentionCursor = { id: 0, kind: "", exact: false, scope: "", query: "" };
  if (cursor !== "") {
    after = decodeCursor(cursor);
    if (after.scope !== kind || after.query !== queryStr) throw new InvalidChatMentionCursorError();
  }
  const pattern = "%" + escapeLike(queryStr) + "%";
  const rows = await query<{ kind: string; id: string; label: string; description: string }>(
    pool,
    `SELECT kind, id, left(label, 160) AS label, left(description, 240) AS description FROM (
 (SELECT 'finding' AS kind, id, COALESCE(NULLIF(name,''), vulnclass) AS label,
         concat_ws(' · ', severity, status, left(summary, 160)) AS description
  FROM findings WHERE ($1='' OR $1='finding') AND
    ($2='' OR id::text=$2 OR concat_ws(' ',name,vulnclass,summary) ILIKE $3)
    AND ($4::bigint=0 OR (id::text=$2)<$6 OR ((id::text=$2)=$6 AND (id<$4 OR (id=$4 AND 'finding'>$5))))
  ORDER BY (id::text=$2) DESC, id DESC LIMIT 21)
 UNION ALL
 (SELECT 'company', id, name, nkey FROM companies
  WHERE ($1='' OR $1='company') AND ($2='' OR id::text=$2 OR name ILIKE $3 OR nkey ILIKE $3)
    AND ($4::bigint=0 OR (id::text=$2)<$6 OR ((id::text=$2)=$6 AND (id<$4 OR (id=$4 AND 'company'>$5))))
  ORDER BY (id::text=$2) DESC, id DESC LIMIT 21)
 UNION ALL
 (SELECT type, id,
    CASE WHEN type='endpoint' THEN concat_ws(' ',NULLIF(method,''),url)
         ELSE COALESCE(NULLIF(app_name,''),NULLIF(url,''),NULLIF(domain,''),NULLIF(ip,''),NULLIF(bundle_id,''),'资产 #'||id::text) END AS label,
    concat_ws(' · ',type,NULLIF(page_title,''),NULLIF(service_name,''),NULLIF(bundle_id,''),NULLIF(ip,''),port::text) AS description
  FROM assets WHERE ($1='' OR $1='asset' OR type=$1) AND
    ($2='' OR id::text=$2 OR concat_ws(' ',domain,root_domain,ip,url,app_name,bundle_id,page_title,service_name,method) ILIKE $3)
    AND ($4::bigint=0 OR (id::text=$2)<$6 OR ((id::text=$2)=$6 AND (id<$4 OR (id=$4 AND type>$5))))
  ORDER BY (id::text=$2) DESC, id DESC LIMIT 21)
) matches ORDER BY (id::text=$2) DESC, id DESC, kind LIMIT 21`,
    [kind, queryStr, pattern, after.id, after.kind, after.exact],
  );

  let items: ChatMention[] = rows.map((r) => ({
    kind: r.kind,
    id: toNum(r.id),
    label: r.label ?? "",
    description: r.description ?? "",
  }));
  const page: ChatMentionPage = { items };
  if (items.length > 20) {
    items = items.slice(0, 20);
    page.items = items;
    const last = items[19]!;
    const cur: ChatMentionCursor = {
      id: last.id,
      kind: last.kind,
      exact: String(last.id) === queryStr,
      scope: kind,
      query: queryStr,
    };
    page.next_cursor = Buffer.from(JSON.stringify(cur), "utf8").toString("base64url");
  }
  return page;
}
