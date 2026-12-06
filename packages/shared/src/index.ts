// Shared DTOs / types used by both @artex-x/api and @artex-x/web. Grows per milestone
// to mirror the reference JSON contracts (Go json:"..." tags).
export type Id = number;

export interface HealthResponse {
  ok: boolean;
}

export interface VersionResponse {
  version: string;
}
