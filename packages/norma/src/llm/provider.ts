import { OpenAIProvider } from "./openai.js";
import type {
  CompletionRequest,
  CompletionResult,
  Format,
  Provider,
  ProviderConfig,
  ProviderDelta,
} from "./types.js";

// Anthropic / Gemini providers are ported in a follow-on step within M1. Until
// then they fail fast with a clear message so misconfiguration surfaces early.
class UnimplementedProvider implements Provider {
  constructor(
    readonly format: Format,
    private readonly cfg: ProviderConfig,
  ) {}
  // eslint-disable-next-line require-yield
  async *stream(_req: CompletionRequest): AsyncGenerator<ProviderDelta, CompletionResult> {
    throw new Error(`provider format '${this.format}' is not implemented yet (model=${this.cfg.model})`);
  }
}

export function createProvider(cfg: ProviderConfig): Provider {
  switch (cfg.format) {
    case "openai":
      return new OpenAIProvider(cfg);
    case "anthropic":
    case "gemini":
      return new UnimplementedProvider(cfg.format, cfg);
    default: {
      const never: never = cfg.format;
      throw new Error(`unknown provider format: ${String(never)}`);
    }
  }
}

// Heuristically infer the wire format from a model name / base URL when the
// caller hasn't pinned one (mirrors reference provider auto-detection).
export function detectFormat(model: string, baseUrl: string, explicit?: string): Format {
  if (explicit === "openai" || explicit === "anthropic" || explicit === "gemini") return explicit;
  const hay = `${model} ${baseUrl}`.toLowerCase();
  if (hay.includes("claude") || hay.includes("anthropic")) return "anthropic";
  if (hay.includes("gemini") || hay.includes("generativelanguage")) return "gemini";
  return "openai";
}
