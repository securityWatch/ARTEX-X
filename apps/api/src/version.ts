// Build version, injected via ARTEX_X_VERSION at runtime (mirrors the Go
// `-ldflags -X main.version` behavior). Defaults to "dev" for local builds.
export const VERSION: string = process.env.ARTEX_X_VERSION?.trim() || "dev";
