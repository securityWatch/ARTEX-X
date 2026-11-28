import {
  addUsage,
  blocksOf,
  emptyUsage,
  joinUrl,
  sleep,
  textOf,
  toolUsesOf,
  type CompletionRequest,
  type CompletionResult,
  type ContentBlock,
  type Message,
  type Provider,
  type ProviderConfig,
  type ProviderDelta,
  type StopReason,
  type ToolResultBlock,
  type Usage,
} from "./types.js";

interface PendingCall {
  id: string;
  name: string;
  args: string;
}

// OpenAI /chat/completions compatible provider (also serves any gateway that
// exposes the OpenAI wire format, e.g. deepseek-flash). Streams deltas and
// accumulates tool calls across chunks.
export class OpenAIProvider implements Provider {
  readonly format = "openai" as const;

  constructor(private readonly cfg: ProviderConfig) {}

  async *stream(req: CompletionRequest): AsyncGenerator<ProviderDelta, CompletionResult> {
    const maxRetries = this.cfg.maxRetries ?? 3;
    let attempt = 0;
    for (;;) {
      let yielded = 0;
      const mark = (): void => {
        yielded += 1;
      };
      try {
        return yield* this.attempt(req, mark);
      } catch (err) {
        // Never replay after we've delivered output; never retry aborts.
        if (req.signal?.aborted || yielded > 0 || attempt >= maxRetries || !isRetryable(err)) {
          throw err;
        }
        attempt += 1;
        await sleep(backoffMs(attempt), req.signal);
      }
    }
  }

  private buildBody(req: CompletionRequest): Record<string, unknown> {
    const messages: unknown[] = [];
    if (req.system) messages.push({ role: "system", content: req.system });
    for (const m of req.messages) messages.push(...toOpenAIMessages(m));

    const body: Record<string, unknown> = {
      model: this.cfg.model,
      messages,
      stream: true,
      stream_options: { include_usage: true },
    };
    if (req.tools.length > 0) {
      body.tools = req.tools.map((t) => ({
        type: "function",
        function: { name: t.name, description: t.description, parameters: t.inputSchema },
      }));
      body.tool_choice = "auto";
    }
    const temp = req.temperature ?? this.cfg.temperature;
    if (temp !== undefined) body.temperature = temp;
    const maxTok = req.maxTokens ?? this.cfg.maxTokens;
    if (maxTok && maxTok > 0) body.max_tokens = maxTok;
    if (this.cfg.reasoningEffort) body.reasoning_effort = this.cfg.reasoningEffort;
    return body;
  }

  private async *attempt(
    req: CompletionRequest,
    mark: () => void,
  ): AsyncGenerator<ProviderDelta, CompletionResult> {
    const url = joinUrl(this.cfg.baseUrl, "/chat/completions");
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${this.cfg.apiKey}`,
        ...(this.cfg.headers ?? {}),
      },
      body: JSON.stringify(this.buildBody(req)),
      signal: req.signal,
    });
    if (!res.ok || !res.body) {
      throw new HttpError(res.status, await safeText(res));
    }

    const textParts: string[] = [];
    const calls = new Map<number, PendingCall>();
    let usage = emptyUsage();
    let finish: string | undefined;
    let reasoningBuf = "";

    for await (const data of sseIterator(res.body)) {
      if (data === "[DONE]") break;
      let chunk: any;
      try {
        chunk = JSON.parse(data);
      } catch {
        continue;
      }
      if (chunk.usage) usage = mergeOpenAIUsage(usage, chunk.usage);
      const choice = chunk.choices?.[0];
      if (!choice) continue;
      if (choice.finish_reason) finish = choice.finish_reason;
      const delta = choice.delta;
      if (!delta) continue;

      const rtext = delta.reasoning_content ?? delta.reasoning;
      if (typeof rtext === "string" && rtext.length > 0) {
        reasoningBuf += rtext;
        mark();
        yield { kind: "thinking", text: rtext };
      }
      if (typeof delta.content === "string" && delta.content.length > 0) {
        textParts.push(delta.content);
        mark();
        yield { kind: "text", text: delta.content };
      }
      if (Array.isArray(delta.tool_calls)) {
        for (const tc of delta.tool_calls) {
          const idx = typeof tc.index === "number" ? tc.index : 0;
          let cur = calls.get(idx);
          if (!cur) {
            cur = { id: "", name: "", args: "" };
            calls.set(idx, cur);
          }
          if (typeof tc.id === "string" && tc.id) cur.id = tc.id;
          if (tc.function?.name) cur.name = tc.function.name;
          if (typeof tc.function?.arguments === "string" && tc.function.arguments.length > 0) {
            cur.args += tc.function.arguments;
            mark();
            yield { kind: "tool_input", id: cur.id, partial: tc.function.arguments };
          }
        }
      }
    }

    const blocks: ContentBlock[] = [];
    const text = textParts.join("");
    if (text.length > 0) blocks.push({ type: "text", text });
    const ordered = [...calls.entries()].sort((a, b) => a[0] - b[0]);
    for (const [, c] of ordered) {
      blocks.push({ type: "tool_use", id: c.id || crypto.randomUUID(), name: c.name, input: parseJsonSafe(c.args) });
    }
    const message: Message & { role: "assistant" } = {
      role: "assistant",
      content: blocks.length > 0 ? blocks : text,
    };
    const stopReason: StopReason =
      calls.size > 0 ? "tool_use" : finish === "length" ? "max_tokens" : finish === "stop" ? "stop" : "end";
    return { message, usage, stopReason };
  }
}

// --- helpers ---------------------------------------------------------------

export class HttpError extends Error {
  constructor(
    readonly status: number,
    readonly body: string,
  ) {
    super(`HTTP ${status}: ${body.slice(0, 500)}`);
    this.name = "HttpError";
  }
}

// A hard billing/quota rejection (e.g. the gateway's "Budget has been exceeded",
// or a 402). Retrying is pointless: the key is capped or out of funds and every
// call returns the same rejection until someone tops it up. Surfacing it lets the
// engine fail the task fast with an actionable message instead of spending retries
// (and looking "stuck running") against a dead key.
const BILLING_HINT = /budget has been exceeded|insufficient[_\s-]?quota|exceeded your current quota|余额不足/i;

/** True when an error message/body signals an exhausted-budget / billing block. */
export function isBillingMessage(message: string): boolean {
  return BILLING_HINT.test(message);
}

/** True when a provider error is a hard billing/quota rejection (must not retry). */
export function isBillingError(err: unknown): boolean {
  if (!(err instanceof HttpError)) return false;
  if (err.status === 402) return true;
  return isBillingMessage(err.body);
}

function isRetryable(err: unknown): boolean {
  if (err instanceof HttpError) {
    if (isBillingError(err)) return false; // exhausted budget never recovers on retry
    return err.status === 429 || err.status >= 500;
  }
  // Network/fetch failures surface as TypeError; DNS/ECONNRESET etc.
  if (err instanceof Error && (err.name === "AbortError" || err.name === "TypeError")) {
    return err.name === "TypeError";
  }
  return false;
}

function backoffMs(attempt: number): number {
  const base = Math.min(8000, 500 * 2 ** (attempt - 1));
  return base + Math.floor(Math.random() * 250);
}

async function safeText(res: Response): Promise<string> {
  try {
    return await res.text();
  } catch {
    return "";
  }
}

function parseJsonSafe(s: string): unknown {
  if (!s) return {};
  try {
    return JSON.parse(s);
  } catch {
    return {};
  }
}

function mergeOpenAIUsage(prev: Usage, u: any): Usage {
  // Usage may appear incrementally; the final chunk usually carries totals.
  const inputTokens = typeof u.prompt_tokens === "number" ? u.prompt_tokens : prev.inputTokens;
  const outputTokens = typeof u.completion_tokens === "number" ? u.completion_tokens : prev.outputTokens;
  const cacheRead =
    typeof u.prompt_tokens_details?.cached_tokens === "number"
      ? u.prompt_tokens_details.cached_tokens
      : prev.cacheReadTokens;
  return { inputTokens, outputTokens, cacheReadTokens: cacheRead, cacheWriteTokens: prev.cacheWriteTokens };
}

function toOpenAIMessages(m: Message): unknown[] {
  if (m.role === "system") {
    return [{ role: "system", content: typeof m.content === "string" ? m.content : textOf(m) }];
  }
  if (m.role === "user") {
    return [{ role: "user", content: typeof m.content === "string" ? m.content : textOf(m) }];
  }
  if (m.role === "tool") {
    const blocks = blocksOf(m).filter((b): b is ToolResultBlock => b.type === "tool_result");
    return blocks.map((b) => ({ role: "tool", tool_call_id: b.toolUseId, content: b.content }));
  }
  // assistant
  const blocks = blocksOf(m);
  const text = blocks
    .filter((b) => b.type === "text")
    .map((b) => (b as { text: string }).text)
    .join("");
  const toolCalls = toolUsesOf(m).map((t) => ({
    id: t.id,
    type: "function",
    function: { name: t.name, arguments: JSON.stringify(t.input ?? {}) },
  }));
  const out: Record<string, unknown> = { role: "assistant" };
  out.content = text.length > 0 ? text : toolCalls.length > 0 ? null : "";
  if (toolCalls.length > 0) out.tool_calls = toolCalls;
  return [out];
}

// Parses a text/event-stream body into `data:` payloads.
async function* sseIterator(body: ReadableStream<Uint8Array>): AsyncGenerator<string> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      let sep: number;
      while ((sep = buffer.indexOf("\n\n")) !== -1) {
        const raw = buffer.slice(0, sep);
        buffer = buffer.slice(sep + 2);
        const data = extractData(raw);
        if (data !== undefined) yield data;
      }
    }
    if (buffer.trim().length > 0) {
      const data = extractData(buffer);
      if (data !== undefined) yield data;
    }
  } finally {
    reader.releaseLock();
  }
}

function extractData(rawBlock: string): string | undefined {
  const lines = rawBlock.split("\n");
  const dataLines: string[] = [];
  for (const line of lines) {
    const l = line.replace(/\r$/, "");
    if (l.startsWith("data:")) dataLines.push(l.slice(5).replace(/^ /, ""));
  }
  return dataLines.length > 0 ? dataLines.join("\n") : undefined;
}

// Re-exported for provider factory use.
export type { CompletionResult, ProviderDelta };
void addUsage;
