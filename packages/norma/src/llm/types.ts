// Canonical LLM message/stream model shared by all providers. Providers convert
// to/from their wire format; the agent loop only ever sees these types.

export type Format = "openai" | "anthropic" | "gemini";

export interface TextBlock {
  type: "text";
  text: string;
}
export interface ThinkingBlock {
  type: "thinking";
  thinking: string;
}
export interface ToolUseBlock {
  type: "tool_use";
  id: string;
  name: string;
  input: unknown;
}
export interface ToolResultBlock {
  type: "tool_result";
  toolUseId: string;
  content: string;
  isError: boolean;
}
export type ContentBlock = TextBlock | ThinkingBlock | ToolUseBlock | ToolResultBlock;

export type Role = "system" | "user" | "assistant" | "tool";

export interface Message {
  role: Role;
  content: string | ContentBlock[];
}

export interface ToolSpec {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

export interface Usage {
  inputTokens: number;
  outputTokens: number;
  cacheReadTokens: number;
  cacheWriteTokens: number;
}

export function emptyUsage(): Usage {
  return { inputTokens: 0, outputTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0 };
}

export function addUsage(a: Usage, b: Usage): Usage {
  return {
    inputTokens: a.inputTokens + b.inputTokens,
    outputTokens: a.outputTokens + b.outputTokens,
    cacheReadTokens: a.cacheReadTokens + b.cacheReadTokens,
    cacheWriteTokens: a.cacheWriteTokens + b.cacheWriteTokens,
  };
}

// Content helpers ------------------------------------------------------------

export function blocksOf(m: Message): ContentBlock[] {
  return typeof m.content === "string" ? [{ type: "text", text: m.content }] : m.content;
}

export function textOf(m: Message): string {
  return blocksOf(m)
    .filter((b): b is TextBlock => b.type === "text")
    .map((b) => b.text)
    .join("");
}

export function toolUsesOf(m: Message): ToolUseBlock[] {
  return blocksOf(m).filter((b): b is ToolUseBlock => b.type === "tool_use");
}

// Provider interface ---------------------------------------------------------

export interface ProviderConfig {
  format: Format;
  model: string;
  baseUrl: string;
  apiKey: string;
  temperature?: number;
  maxTokens?: number;
  proxy?: string;
  maxRetries?: number;
  headers?: Record<string, string>;
  reasoningEffort?: string;
  enableThinking?: boolean;
}

export interface CompletionRequest {
  system?: string;
  messages: Message[];
  tools: ToolSpec[];
  signal?: AbortSignal;
  temperature?: number;
  maxTokens?: number;
  // Session identifier carried onto the provider call so a recording decorator can
  // attribute the completion (task / agent lane) without shared mutable state.
  sessionId?: string;
}

export type StopReason = "end" | "tool_use" | "max_tokens" | "stop";

export interface CompletionResult {
  message: Message & { role: "assistant" };
  usage: Usage;
  stopReason: StopReason;
  raw?: unknown;
}

export type ProviderDelta =
  | { kind: "text"; text: string }
  | { kind: "thinking"; text: string }
  | { kind: "tool_input"; id: string; partial: string };

// A streaming provider: yields incremental deltas, returns the final result.
// Implemented as an async generator so the agent loop can forward deltas live.
export interface Provider {
  readonly format: Format;
  stream(req: CompletionRequest): AsyncGenerator<ProviderDelta, CompletionResult, void>;
}

export function joinUrl(base: string, path: string): string {
  const b = base.replace(/\/+$/, "");
  const p = path.startsWith("/") ? path : "/" + path;
  return b + p;
}

export function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason ?? new Error("aborted"));
    const t = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = (): void => {
      clearTimeout(t);
      reject(signal?.reason ?? new Error("aborted"));
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}
