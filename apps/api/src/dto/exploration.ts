import type { Edge, Node } from "../db/exploration.js";

// Maps dual-graph exploration rows to the frontend "TaskNode"/"Edge" shapes
// (mirrors server/dto.go taskNodeDTO/edgeDTO). Payload is emitted as a JSON
// string (omitempty in Go — an empty payload serialized as ""), timestamps as
// RFC3339/ISO strings.

export interface TaskNodeDTO {
  id: string;
  type: string;
  payload?: string;
  priority: number;
  state: string;
  origin: string;
  ts: string;
  source_task_id?: string;
  inherited?: boolean;
  delete_reason?: string;
}

export function taskNodeDTO(n: Node): TaskNodeDTO {
  const d: TaskNodeDTO = {
    id: String(n.id),
    type: n.kind,
    priority: n.priority,
    state: n.state,
    origin: n.origin ?? "",
    ts: n.createdAt.toISOString(),
  };
  const payload = JSON.stringify(n.payload ?? {});
  if (payload !== "") d.payload = payload;
  if (n.deleteReason) d.delete_reason = n.deleteReason;
  return d;
}

export function taskNodeDTOs(input: Node[]): TaskNodeDTO[] {
  return input.map(taskNodeDTO);
}

export interface EdgeDTO {
  src: string;
  dst: string;
  rel: string;
}

export function edgeDTO(e: Edge): EdgeDTO {
  return { src: String(e.srcId), dst: String(e.dstId), rel: e.rel };
}

export function edgeDTOs(input: Edge[]): EdgeDTO[] {
  return input.map(edgeDTO);
}
