// Why an agent run ended. Mirrors norma/harness.TerminalReason.
export type TerminalReason =
  | "completed"
  | "max_turns"
  | "max_tokens"
  | "timeout"
  | "model_error"
  | "blocking_limit"
  | "prompt_too_long"
  | "image_error"
  | "hook_stopped"
  | "aborted_streaming"
  | "aborted_tools";

export interface Terminal {
  reason: TerminalReason;
  text: string;
  err?: Error;
  turns: number;
}

// Reasons that represent a hard failure (vs. graceful completion / turn limits).
export function isFailure(reason: TerminalReason): boolean {
  return (
    reason === "model_error" ||
    reason === "prompt_too_long" ||
    reason === "image_error" ||
    reason === "aborted_streaming" ||
    reason === "aborted_tools"
  );
}

// Reasons that indicate the run hit a ceiling and may be resumable / worth a
// settlement (wrap-up) round.
export function needsSettlement(reason: TerminalReason): boolean {
  return reason === "max_turns" || reason === "max_tokens" || reason === "timeout" || reason === "blocking_limit";
}
