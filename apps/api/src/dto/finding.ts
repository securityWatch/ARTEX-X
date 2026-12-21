import type { Asset } from "../db/assets.js";
import type { Finding } from "../db/findings.js";

// Maps a db Finding + its anchored assets to the frontend "Finding" shape
// (mirrors server/dto.go findingFromDB / assetLabel / FindingAssetDTO). Traffic,
// evidence-version, and case fields arrive with the traffic/evidence subsystems
// (M8); here they default to 0/false/omitted as the reference does for a plain
// standalone findings row.

export interface FindingAssetDTO {
  id: string;
  type: string;
  label: string;
}

/** Renders an asset's most identifying field for compact display. */
export function assetLabel(a: Asset): string {
  if (a.url) return a.method ? `${a.method} ${a.url}` : a.url;
  if (a.domain) return a.port !== null && a.port > 0 ? `${a.domain}:${a.port}` : a.domain;
  if (a.ip) return a.port !== null && a.port > 0 ? `${a.ip}:${a.port}` : a.ip;
  if (a.appName) return a.appName;
  if (a.bundleId) return a.bundleId;
  if (a.serviceName) return a.serviceName;
  if (a.rootDomain) return a.rootDomain;
  return `#${a.id}`;
}

/** Maps anchored asset ids to display DTOs, skipping ids with no loaded row. */
export function findingAssetDTOs(ids: number[], assets: Map<number, Asset>): FindingAssetDTO[] {
  const out: FindingAssetDTO[] = [];
  for (const aid of ids) {
    const a = assets.get(aid);
    if (a) out.push({ id: String(a.id), type: a.type, label: assetLabel(a) });
  }
  return out;
}

export interface FindingDTO {
  id: string;
  finding_id?: string;
  vulnclass: string;
  name?: string;
  severity: string;
  status: string;
  summary: string;
  evidence: string;
  verification_status?: string;
  verification_note?: string;
  proof_quote?: string;
  poe_level?: number;
  report?: string;
  task_id?: string;
  task_description?: string;
  source_task_id?: string;
  inherited?: boolean;
  assets?: FindingAssetDTO[];
  ts: string;
}

/** Converts a standalone findings-table row to a FindingDTO. */
export function findingFromDB(f: Finding, assets: Map<number, Asset>): FindingDTO {
  const d: FindingDTO = {
    id: String(f.id),
    finding_id: String(f.id),
    vulnclass: f.vulnclass,
    severity: f.severity,
    status: f.status || "pending",
    summary: f.summary,
    evidence: f.evidence,
    verification_status: f.verificationStatus,
    verification_note: f.verificationNote,
    proof_quote: f.proofQuote,
    poe_level: f.poeLevel,
    ts: f.createdAt.toISOString(),
  };
  if (f.name) d.name = f.name;
  if (f.report) d.report = f.report;
  if (f.taskId !== null && f.taskId !== undefined) d.task_id = String(f.taskId);
  const dtoAssets = findingAssetDTOs(f.assetIds, assets);
  if (dtoAssets.length > 0) d.assets = dtoAssets;
  return d;
}
