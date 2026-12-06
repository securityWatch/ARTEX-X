import type { Activity } from "../db/exploration.js";

// Maps a db Activity to the frontend "Activity" shape (mirrors server/dto.go
// activityDTO). omitempty fields are only included when non-empty, matching the
// Go JSON tags the frontend contract depends on.

export interface ActivityDTO {
  seq: number;
  intent_id?: string;
  worker: string;
  ts: string;
  kind: string;
  tool?: string;
  tool_use_id?: string;
  is_error: boolean;
  summary: string;
  detail?: string;
  metadata?: Record<string, unknown>;
  source_task_id?: string;
  inherited?: boolean;
  main_seg?: number;
  input_tokens?: number;
  output_tokens?: number;
  cache_read_tokens?: number;
  cache_write_tokens?: number;
}

export function activityDTO(a: Activity): ActivityDTO {
  const d: ActivityDTO = {
    seq: a.id,
    worker: a.worker ?? "",
    ts: a.createdAt.toISOString(),
    kind: a.kind ?? "",
    is_error: a.isError,
    summary: a.summary ?? "",
  };
  if (a.nodeId !== null && a.nodeId !== undefined) d.intent_id = String(a.nodeId);
  if (a.tool) d.tool = a.tool;
  if (a.toolUseId) d.tool_use_id = a.toolUseId;
  if (a.detail) d.detail = a.detail;
  if (a.metadata && Object.keys(a.metadata).length > 0) d.metadata = a.metadata;
  if (a.mainSeg !== null && a.mainSeg !== undefined) d.main_seg = a.mainSeg;
  if (a.inputTokens !== null && a.inputTokens !== undefined) d.input_tokens = a.inputTokens;
  if (a.outputTokens !== null && a.outputTokens !== undefined) d.output_tokens = a.outputTokens;
  if (a.cacheReadTokens !== null && a.cacheReadTokens !== undefined) d.cache_read_tokens = a.cacheReadTokens;
  if (a.cacheWriteTokens !== null && a.cacheWriteTokens !== undefined) d.cache_write_tokens = a.cacheWriteTokens;
  return d;
}
