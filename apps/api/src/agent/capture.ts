import type { Session, Usage } from "@artex-x/norma";
import type { NewActivity } from "../db/exploration.js";

// captureRun drives a norma Session and turns its streaming events into activity
// records (the UI's per-step trace). Ported from agent/capture.go: text/thinking
// are coalesced per assistant turn, tool calls/results are recorded individually,
// usage is recorded with token counts, and the terminal result is recorded last.
// The emit callback persists + broadcasts each record.

export type Emit = (a: NewActivity) => void | Promise<void>;

export interface CaptureOptions {
  nodeId: number | null;
  worker: string;
  mainSeg?: number | null;
}

export interface RunOutcome {
  reason: string;
  text: string;
  usage: Usage;
  turns: number;
  /** Underlying provider error description when reason === "model_error". */
  error?: string;
}

function truncate(s: string, n: number): string {
  const r = Array.from(s);
  return r.length <= n ? s : r.slice(0, n).join("") + "…";
}

function summarizeInput(input: unknown): string {
  try {
    return truncate(typeof input === "string" ? input : JSON.stringify(input ?? {}), 400);
  } catch {
    return "";
  }
}

export async function captureRun(session: Session, input: string, emit: Emit, opts: CaptureOptions): Promise<RunOutcome> {
  const base = (): Pick<NewActivity, "nodeId" | "worker" | "mainSeg"> => ({
    nodeId: opts.nodeId,
    worker: opts.worker,
    mainSeg: opts.mainSeg ?? null,
  });

  let pendingText = "";
  let pendingThinking = "";

  const flush = async (): Promise<void> => {
    if (pendingThinking.trim() !== "") {
      await emit({ ...base(), kind: "thinking", summary: truncate(pendingThinking, 500), detail: pendingThinking });
      pendingThinking = "";
    }
    if (pendingText.trim() !== "") {
      await emit({ ...base(), kind: "text", summary: truncate(pendingText, 500), detail: pendingText });
      pendingText = "";
    }
  };

  let usage: Usage = { inputTokens: 0, outputTokens: 0, cacheReadTokens: 0, cacheWriteTokens: 0 };
  let turns = 0;
  let finalText = "";
  let reason = "completed";
  let resultError: string | undefined;

  for await (const ev of session.prompt(input)) {
    switch (ev.kind) {
      case "thinking":
        pendingThinking += ev.text;
        break;
      case "text":
        pendingText += ev.text;
        break;
      case "tool_use": {
        await flush();
        await emit({
          ...base(),
          kind: "tool_use",
          tool: ev.name,
          toolUseId: ev.id,
          summary: summarizeInput(ev.input),
          metadata: { input: ev.input },
        });
        break;
      }
      case "tool_result": {
        await emit({
          ...base(),
          kind: "tool_result",
          tool: ev.name,
          toolUseId: ev.id,
          isError: ev.isError,
          summary: truncate(ev.output, 500),
          detail: ev.output,
        });
        break;
      }
      case "usage": {
        usage = {
          inputTokens: usage.inputTokens + ev.usage.inputTokens,
          outputTokens: usage.outputTokens + ev.usage.outputTokens,
          cacheReadTokens: usage.cacheReadTokens + ev.usage.cacheReadTokens,
          cacheWriteTokens: usage.cacheWriteTokens + ev.usage.cacheWriteTokens,
        };
        if (ev.usage.inputTokens || ev.usage.outputTokens) {
          await emit({
            ...base(),
            kind: "usage",
            summary: `in ${ev.usage.inputTokens} / out ${ev.usage.outputTokens}`,
            inputTokens: ev.usage.inputTokens,
            outputTokens: ev.usage.outputTokens,
            cacheReadTokens: ev.usage.cacheReadTokens,
            cacheWriteTokens: ev.usage.cacheWriteTokens,
          });
        }
        break;
      }
      case "result": {
        reason = ev.reason;
        turns = ev.turns;
        finalText = ev.text;
        resultError = ev.error;
        break;
      }
    }
  }

  await flush();
  await emit({
    ...base(),
    kind: "result",
    summary: truncate(finalText, 500),
    detail: finalText,
    metadata: { reason, turns, ...(resultError ? { error: resultError } : {}) },
    inputTokens: usage.inputTokens,
    outputTokens: usage.outputTokens,
    cacheReadTokens: usage.cacheReadTokens,
    cacheWriteTokens: usage.cacheWriteTokens,
  });

  return { reason, text: finalText, usage, turns, ...(resultError ? { error: resultError } : {}) };
}
