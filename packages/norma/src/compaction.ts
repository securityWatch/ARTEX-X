import {
  blocksOf,
  type ContentBlock,
  type Message,
  type TextBlock,
  type ToolResultBlock,
  type ToolUseBlock,
} from "./llm/types.js";

// Context-window management, ported from norma/compaction. Two non-destructive
// mechanisms plus a reactive path:
//   - microCompact: clear stale COMPACTABLE tool-result bodies (re-readable).
//   - autoCompact: summarize the working head behind a non-destructive boundary.
//   - reactive: force one autoCompact after a prompt-too-long (413) error.
// The full history is always retained; only the post-boundary "API view" is sent
// to the model. Boundary markers are plain messages tagged by a sentinel so the
// array stays self-describing without a separate side channel.

export type Summarizer = (msgs: Message[], signal?: AbortSignal) => Promise<string>;

export interface CompactionConfig {
  /** Model context window in tokens (default 200000). */
  contextWindow?: number;
  /** Model max output; the summary reservation is min(maxOutput, 20000) (default 8000). */
  maxOutputTokens?: number;
  /** Recent messages autoCompact always preserves as the un-summarized tail (default 8). */
  keepRecent?: number;
}

const COMPACTABLE_TOOLS = new Set(["Read", "Bash", "Grep", "Glob", "WebFetch", "WebSearch", "Edit", "Write"]);
const MICRO_CLEARED = "[Old tool result content cleared]";
const MICRO_KEEP_RECENT = 5;
const TOOL_RESULT_GROWTH_GUESS = 15000;
const MAX_AUTOCOMPACT_FAILS = 3;
const BOUNDARY_PREFIX = "[artex-x:compaction-boundary]";
const CONTINUATION_PREAMBLE =
  "This session is being continued from a previous conversation that ran out of context. The conversation is summarized below:\n\n";

// --- token estimation -------------------------------------------------------

function blockChars(b: ContentBlock): number {
  switch (b.type) {
    case "text":
      return b.text.length;
    case "thinking":
      return b.thinking.length;
    case "tool_use":
      return b.name.length + JSON.stringify(b.input ?? {}).length;
    case "tool_result":
      return b.content.length;
    default:
      return 0;
  }
}

/** Approximate token footprint (~4 chars/token) across all message blocks. */
export function estimateTokens(msgs: Message[]): number {
  let chars = 0;
  for (const m of msgs) for (const b of blocksOf(m)) chars += blockChars(b);
  return Math.floor(chars / 4);
}

// --- boundary markers -------------------------------------------------------

function isBoundary(m: Message): boolean {
  return typeof m.content === "string" && m.content.startsWith(BOUNDARY_PREFIX);
}

function lastBoundaryIndex(msgs: Message[]): number {
  for (let i = msgs.length - 1; i >= 0; i--) {
    if (isBoundary(msgs[i]!)) return i;
  }
  return -1;
}

/** Trims history to the post-boundary "API view" sent to the model. */
export function messagesForApi(msgs: Message[]): Message[] {
  return msgs.slice(lastBoundaryIndex(msgs) + 1);
}

function isCleared(b: ContentBlock): boolean {
  return b.type === "tool_result" && b.content === MICRO_CLEARED;
}

// --- compactor --------------------------------------------------------------

export class Compactor {
  private readonly contextWindow: number;
  private readonly maxOutputTokens: number;
  private readonly keepRecent: number;
  private readonly summarize?: Summarizer;
  private failures = 0;
  private tripped = false;

  constructor(cfg: CompactionConfig = {}, summarize?: Summarizer) {
    this.contextWindow = cfg.contextWindow ?? 200_000;
    this.maxOutputTokens = cfg.maxOutputTokens ?? 8000;
    this.keepRecent = cfg.keepRecent ?? 8;
    this.summarize = summarize;
  }

  private reservedForSummary(): number {
    const r = this.maxOutputTokens;
    return r > 20_000 || r === 0 ? 20_000 : r;
  }
  private effectiveWindow(): number {
    return this.contextWindow - this.reservedForSummary();
  }
  private buffer(): number {
    const ew = this.effectiveWindow();
    if (ew >= 800_000) return 50_000;
    if (ew >= 400_000) return 30_000;
    return 13_000;
  }
  private autoThreshold(): number {
    return this.effectiveWindow() - this.buffer();
  }
  private microThreshold(): number {
    return Math.floor((this.effectiveWindow() * 6) / 10);
  }
  private maxTurnGrowth(): number {
    return this.reservedForSummary() + TOOL_RESULT_GROWTH_GUESS;
  }
  private predictiveOver(tok: number): boolean {
    return tok + this.maxTurnGrowth() > this.effectiveWindow();
  }

  private count(msgs: Message[], lastInputTokens: number): number {
    if (lastInputTokens > 0) return lastInputTokens;
    return Math.floor((estimateTokens(messagesForApi(msgs)) * 4) / 3);
  }

  /** Conditions history before a model request (micro then auto; both non-destructive). */
  async pre(msgs: Message[], lastInputTokens: number, signal?: AbortSignal): Promise<Message[]> {
    if (this.contextWindow <= 0) return msgs;
    let tok = this.count(msgs, lastInputTokens);
    if (tok <= this.microThreshold()) return msgs;

    const micro = this.microCompact(msgs);
    if (micro.changed) {
      msgs = micro.messages;
      tok = this.count(msgs, 0);
    }
    if (tok >= this.autoThreshold() || this.predictiveOver(tok)) {
      const out = await this.autoCompact(msgs, tok, "auto", signal);
      if (out) msgs = out;
    }
    return msgs;
  }

  /** Force-compacts after a prompt-too-long error. Returns whether the API view shrank. */
  async reactive(msgs: Message[], signal?: AbortSignal): Promise<{ messages: Message[]; shrunk: boolean }> {
    const before = this.count(msgs, 0);
    const out = await this.autoCompact(msgs, before, "reactive", signal);
    if (out) return { messages: out, shrunk: this.count(out, 0) < before };
    return { messages: msgs, shrunk: false };
  }

  private microCompact(msgs: Message[]): { messages: Message[]; changed: boolean } {
    const ids: string[] = [];
    for (const m of msgs) {
      for (const b of blocksOf(m)) {
        if (b.type === "tool_use" && COMPACTABLE_TOOLS.has((b as ToolUseBlock).name)) {
          ids.push((b as ToolUseBlock).id);
        }
      }
    }
    if (ids.length <= MICRO_KEEP_RECENT) return { messages: msgs, changed: false };
    const clearSet = new Set(ids.slice(0, ids.length - MICRO_KEEP_RECENT));
    let changed = false;
    const out = msgs.map((m) => {
      if (typeof m.content === "string") return m;
      let mutated = false;
      const blocks = m.content.map((b) => {
        if (b.type === "tool_result" && clearSet.has((b as ToolResultBlock).toolUseId) && !isCleared(b)) {
          mutated = true;
          const cleared: ToolResultBlock = { ...(b as ToolResultBlock), content: MICRO_CLEARED };
          return cleared;
        }
        return b;
      });
      if (!mutated) return m;
      changed = true;
      return { role: m.role, content: blocks } as Message;
    });
    return changed ? { messages: out, changed: true } : { messages: msgs, changed: false };
  }

  private workingBounds(msgs: Message[]): { start: number; tailStart: number } {
    const start = lastBoundaryIndex(msgs) + 1;
    let count = 0;
    let i = msgs.length;
    while (i > 0 && count < this.keepRecent) {
      i--;
      if (!isBoundary(msgs[i]!)) count++;
    }
    return { start, tailStart: Math.max(i, start) };
  }

  private async autoCompact(
    msgs: Message[],
    preTok: number,
    trigger: string,
    signal?: AbortSignal,
  ): Promise<Message[] | undefined> {
    if (!this.summarize || this.tripped) return undefined;
    const { start, tailStart } = this.workingBounds(msgs);
    if (tailStart <= start) return undefined;
    const toSummarize = msgs.slice(start, tailStart).filter((m) => !isBoundary(m));
    if (toSummarize.length === 0) return undefined;

    let summary: string;
    try {
      summary = await this.summarize(toSummarize, signal);
    } catch {
      this.failures++;
      if (this.failures >= MAX_AUTOCOMPACT_FAILS) this.tripped = true;
      return undefined;
    }
    this.failures = 0;

    const boundary: Message = {
      role: "system",
      content: `${BOUNDARY_PREFIX} trigger=${trigger} preTokens=${preTok} summarized=${toSummarize.length}`,
    };
    const summaryMsg: Message = {
      role: "user",
      content: [{ type: "text", text: CONTINUATION_PREAMBLE + summary } satisfies TextBlock],
    };
    // Non-destructive: keep everything before tailStart, insert boundary+summary
    // just before the preserved recent tail.
    return [...msgs.slice(0, tailStart), boundary, summaryMsg, ...msgs.slice(tailStart)];
  }
}

// --- overflow detection -----------------------------------------------------

/** Reports whether an error string looks like a context-length / prompt-too-long failure. */
export function isOverflow(err: unknown): boolean {
  if (!err) return false;
  const s = (err instanceof Error ? err.message : String(err)).toLowerCase();
  return (
    s.includes("too long") ||
    s.includes("context length") ||
    s.includes("context_length") ||
    s.includes("maximum context") ||
    s.includes("status 413")
  );
}
