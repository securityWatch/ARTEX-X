import "dotenv/config";

// Runtime configuration for artex-x, mirroring the reference layout:
//   - PostgreSQL DSN  (env > config.json > component env > default)
//   - data / skills dirs anchored next to the app
//   - LLM provider defaults (the UI can override these at runtime)
export interface LLMDefaults {
  provider: string;
  model: string;
  baseUrl: string;
  apiKey: string;
  proxy: string;
}

export interface AppConfig {
  httpAddr: string;
  httpPort: number;
  dataDir: string;
  skillDir: string;
  /** Base dir (next to the app) for the JWT signing key; never the browsable workspace. */
  baseDir: string;
  pgDsn: string;
  llm: LLMDefaults;
  httpUserAgent: string;
  /** Loopback port for the MITM recording proxy (traffic_capture toggle). */
  trafficPort?: number;
}

function envStr(name: string, fallback = ""): string {
  const v = process.env[name];
  return v === undefined ? fallback : v.trim();
}

// Resolve a listen address of the form ":8787" or "0.0.0.0:8787".
function parseAddr(raw: string): { host: string; port: number } {
  const idx = raw.lastIndexOf(":");
  if (idx === -1) return { host: "0.0.0.0", port: Number(raw) || 8787 };
  const host = raw.slice(0, idx) || "0.0.0.0";
  const port = Number(raw.slice(idx + 1)) || 8787;
  return { host, port };
}

// Build a DSN from discrete PG* env vars when no explicit DSN is provided.
function componentDsn(): string {
  const host = envStr("PGHOST");
  const port = envStr("PGPORT", "5432");
  const user = envStr("PGUSER", "artexx");
  const password = envStr("PGPASSWORD", "artexx");
  const db = envStr("PGDATABASE", "artexx");
  const sslmode = envStr("PGSSLMODE", "disable");
  const h = host || "127.0.0.1";
  const auth = password ? `${encodeURIComponent(user)}:${encodeURIComponent(password)}` : encodeURIComponent(user);
  return `postgres://${auth}@${h}:${port}/${db}?sslmode=${sslmode}`;
}

export function loadConfig(): AppConfig {
  const addr = envStr("ARTEX_X_HTTP_ADDR", envStr("ADDR", ":8787"));
  const { host, port } = parseAddr(addr);
  const dataDir = envStr("ARTEX_X_DATA_DIR", "data");
  const skillDir = envStr("ARTEX_X_SKILL_DIR", "skills");
  // Base dir defaults to the process cwd; ARTEX_X_BASE_DIR lets the deploy anchor it.
  const baseDir = envStr("ARTEX_X_BASE_DIR", process.cwd());

  const pgDsn =
    envStr("ARTEX_X_PG_DSN") ||
    envStr("ARTEX_PG_DSN") ||
    envStr("DATABASE_URL") ||
    componentDsn();

  const llm: LLMDefaults = {
    provider: envStr("ARTEX_X_LLM_PROVIDER", envStr("ARTEX_X_LLM_PROVIDER")),
    model: envStr("ARTEX_X_LLM_MODEL"),
    baseUrl: envStr("ARTEX_X_LLM_BASE_URL"),
    // Keys may be supplied under several names; first non-empty wins.
    apiKey:
      envStr("ARTEX_X_LLM_API_KEY") ||
      envStr("OPENAI_API_KEY") ||
      envStr("ANTHROPIC_API_KEY") ||
      envStr("GEMINI_API_KEY"),
    proxy: envStr("ARTEX_X_LLM_PROXY"),
  };

  return {
    httpAddr: addr,
    httpPort: port,
    dataDir,
    skillDir,
    baseDir,
    pgDsn,
    llm,
    httpUserAgent: envStr("ARTEX_X_HTTP_USER_AGENT"),
    trafficPort: Number(envStr("ARTEX_X_TRAFFIC_PORT", "8788")) || 8788,
  };
}
