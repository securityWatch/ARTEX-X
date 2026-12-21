import type { ToolSpec } from "../llm/types.js";

// Context handed to a tool at call time (cancellation + lineage identifiers +
// working-directory / env for the builtin filesystem and shell tools).
export interface ToolContext {
  signal?: AbortSignal;
  sessionId?: string;
  taskId?: number;
  intentId?: number;
  workingDir?: string;
  env?: Record<string, string>;
  /** Optional filesystem jail for builtin Read/Write/Edit/LS/Glob/Grep. */
  allowedRoots?: string[];
  /** Run shell commands under this uid/gid when the API process is root. */
  workerUid?: number;
  workerGid?: number;
}

export interface ToolResult {
  content: string;
  isError?: boolean;
}

// A tool the model can call. Mirrors norma/tool.CoreTool.
export interface CoreTool {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  isReadOnly?: boolean;
  isConcurrencySafe?: boolean;
  call(input: unknown, ctx: ToolContext): Promise<ToolResult>;
}

export function toolSpecs(tools: CoreTool[]): ToolSpec[] {
  return tools.map((t) => ({ name: t.name, description: t.description, inputSchema: t.inputSchema }));
}
