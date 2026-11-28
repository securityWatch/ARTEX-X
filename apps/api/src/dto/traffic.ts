import type { ExchangeMeta } from "../subsystems/traffic/store.js";

// TrafficExchange DTO (mirrors server/dto.go TrafficExchangeDTO). The list view
// is deliberately lightweight — index metadata only, never bodies. ts is emitted
// as RFC3339 (from the stored unix seconds), matching the reference.

export interface TrafficExchangeDTO {
  id: string;
  ts: string;
  host: string;
  method: string;
  url: string;
  status: number;
  content_type: string;
  resp_len: number;
}

function rfc3339(unixSeconds: number): string {
  return new Date(unixSeconds * 1000).toISOString();
}

export function trafficDTO(e: ExchangeMeta): TrafficExchangeDTO {
  return {
    id: e.id,
    ts: rfc3339(e.ts),
    host: e.host,
    method: e.method,
    url: e.url,
    status: e.status,
    content_type: e.contentType,
    resp_len: e.respLen,
  };
}

export function trafficDTOs(rows: ExchangeMeta[]): TrafficExchangeDTO[] {
  return rows.map(trafficDTO);
}
