import type { Asset } from "../db/assets.js";

// Maps a db Asset (camelCase) to the frontend "Asset" shape using the reference
// db.Asset json tags (snake_case). Keeps the global asset page contract 1:1
// with the Go handlers writing raw db.Asset values.

export interface AssetDTO {
  id: number;
  type: string;
  company_id: number | null;
  task_ids: number[];
  domain: string | null;
  root_domain: string | null;
  ip: string | null;
  port: number | null;
  url: string | null;
  method: string | null;
  service_type: string | null;
  service_name: string | null;
  app_name: string | null;
  bundle_id: string | null;
  status_code: number | null;
  page_title: string | null;
  content_length: number | null;
  technologies: string[];
  extra: Record<string, unknown>;
  last_seen: string;
  created_at: string;
}

export function assetDTO(a: Asset): AssetDTO {
  return {
    id: a.id,
    type: a.type,
    company_id: a.companyId,
    task_ids: a.taskIds,
    domain: a.domain,
    root_domain: a.rootDomain,
    ip: a.ip,
    port: a.port,
    url: a.url,
    method: a.method,
    service_type: a.serviceType,
    service_name: a.serviceName,
    app_name: a.appName,
    bundle_id: a.bundleId,
    status_code: a.statusCode,
    page_title: a.pageTitle,
    content_length: a.contentLength,
    technologies: a.technologies,
    extra: a.extra,
    last_seen: a.lastSeen.toISOString(),
    created_at: a.createdAt.toISOString(),
  };
}

export function assetDTOs(input: Asset[]): AssetDTO[] {
  return input.map(assetDTO);
}
