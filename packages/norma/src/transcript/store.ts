import { appendFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import type { Message } from "../llm/types.js";

// Persists the raw conversation, one JSONL file per session (mirrors
// norma/transcript.Store). Used for replay, debugging and compaction.
export interface TranscriptStore {
  append(sessionId: string, message: Message): void;
}

export class FileTranscriptStore implements TranscriptStore {
  constructor(private readonly dir: string) {}

  append(sessionId: string, message: Message): void {
    mkdirSync(this.dir, { recursive: true });
    const file = join(this.dir, `${sanitize(sessionId)}.jsonl`);
    appendFileSync(file, JSON.stringify(message) + "\n", "utf8");
  }
}

function sanitize(id: string): string {
  return id.replace(/[^a-zA-Z0-9._-]/g, "_");
}
