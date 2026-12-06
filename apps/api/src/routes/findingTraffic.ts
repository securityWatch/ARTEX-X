import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import type { Db } from "../db/pool.js";
import { getFinding } from "../db/findings.js";
import { editFindingTraffic, getFindingTraffic, EvidenceError, type FindingTraffic, type TrafficEvidenceSnapshot, type TrafficRef } from "../db/findingTraffic.js";
import type { EvidenceStore } from "../subsystems/evidence/store.js";
import { resolveTask } from "./resolveTask.js";
import { queryStr, writeErr, writeJSON } from "../http.js";

// Finding-traffic evidence binding (mirrors server/finding_traffic.go). Seven
// endpoints under /api/exploration/findings/{id}/traffic let the UI list, bind,
// edit, reorder, remove, preview and download the immutable traffic snapshots a
// finding cites as proof.

export interface FindingTrafficDeps {
  pool: Db;
  evidence: EvidenceStore;
}

/** Maps a typed evidence error to its HTTP status (409/404/422) else 500. */
function evidenceError(reply: FastifyReply, err: unknown): void {
  if (err instanceof EvidenceError) {
    const status = err.kind === "conflict" || err.kind === "archive_state" ? 409 : err.kind === "invalid" ? 400 : 404;
    writeErr(reply, status, err.message);
    return;
  }
  writeErr(reply, 500, err instanceof Error ? err.message : String(err));
}

/** Strips wire heads from bindings for summary responses. */
function trafficSummary(inp: FindingTraffic): FindingTraffic {
  return {
    ...inp,
    bindings: inp.bindings.map((b) => ({
      ...b,
      snapshot: { ...b.snapshot, req_head: "", resp_head: "" },
    })),
  };
}

/**
 * Resolves and authorizes the finding id from the path/query. We do not model
 * cross-task inheritance, so a context_task must own the finding.
 */
async function findingTrafficAccess(
  req: FastifyRequest,
  pool: Db,
  write: boolean,
): Promise<{ id: number } | { error: { code: number; msg: string } }> {
  const raw = (req.params as { id?: string }).id ?? "";
  const id = Number.parseInt(raw, 10);
  if (Number.isNaN(id) || id <= 0 || String(id) !== raw) return { error: { code: 400, msg: "invalid finding id" } };
  const f = await getFinding(pool, id);
  if (!f) return { error: { code: 404, msg: "finding not found" } };
  const ctx = queryStr(req, "context_task");
  if (ctx !== "") {
    const task = await resolveTask(pool, ctx);
    if (!task) return { error: { code: 404, msg: "context task not found" } };
    if (f.taskId !== task.id) return { error: { code: 404, msg: "finding not available in task context" } };
    if (write && f.taskId !== task.id) return { error: { code: 403, msg: "继承漏洞只读，请在来源任务中修改" } };
  }
  return { id };
}

interface PreviewDTO {
  content: string;
  offset: number;
  total: number;
  next_offset: number;
  truncated: boolean;
  binary: boolean;
}

/** True when bytes[start..] begin with a complete UTF-8 sequence. */
function fullRuneAt(buf: Buffer, start: number): boolean {
  const lead = buf[start];
  if (lead === undefined) return true;
  if (lead < 0x80) return true;
  let need: number;
  if ((lead & 0xe0) === 0xc0) need = 2;
  else if ((lead & 0xf0) === 0xe0) need = 3;
  else if ((lead & 0xf8) === 0xf0) need = 4;
  else return true;
  return buf.length - start >= need;
}

function isValidUtf8(buf: Buffer): boolean {
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(buf);
    return true;
  } catch {
    return false;
  }
}

/** Reads a bounded, UTF-8-safe preview of a snapshot body (mirrors readEvidencePreview). */
function readEvidencePreview(
  store: EvidenceStore,
  snapshot: TrafficEvidenceSnapshot,
  side: string,
  offset: number,
  length: number,
): PreviewDTO {
  if (offset < 0 || length < 0) throw new EvidenceError("invalid", "offset / length 不能为负数");
  if (length === 0 || length > 8192) length = 8192;
  const { data, length: total } = store.openBody(snapshot, side);
  if (offset > total) throw new EvidenceError("invalid", "offset 超出正文长度");
  let raw = data.subarray(offset, Math.min(total, offset + length));
  if (offset + raw.length < total && raw.length >= 4) {
    let start = raw.length - 1;
    while (start > 0 && (raw[start]! & 0xc0) === 0x80) start--;
    if (!fullRuneAt(raw, start)) raw = raw.subarray(0, start);
  }
  const truncated = offset + raw.length < total;
  const binary = raw.includes(0) || (offset === 0 && !isValidUtf8(raw));
  const content = binary
    ? `[二进制正文，${total} 字节；请下载查看]`
    : raw.toString("utf8");
  return { content, offset, total, next_offset: offset + raw.length, truncated, binary };
}

export function findingTrafficRoutes(app: FastifyInstance, deps: FindingTrafficDeps): void {
  const { pool, evidence } = deps;

  app.get("/api/exploration/findings/:id/traffic", async (req, reply) => {
    const acc = await findingTrafficAccess(req, pool, false);
    if ("error" in acc) return writeErr(reply, acc.error.code, acc.error.msg);
    try {
      const out = await getFindingTraffic(pool, acc.id);
      writeJSON(reply, 200, trafficSummary(out));
    } catch (err) {
      evidenceError(reply, err);
    }
  });

  app.post("/api/exploration/findings/:id/traffic", async (req, reply) => {
    const acc = await findingTrafficAccess(req, pool, true);
    if ("error" in acc) return writeErr(reply, acc.error.code, acc.error.msg);
    const body = (req.body ?? {}) as { traffic_refs?: TrafficRef[] };
    if (!Array.isArray(body.traffic_refs)) return writeErr(reply, 400, "invalid body");
    if (body.traffic_refs.length === 0) return writeErr(reply, 400, "请选择流量");
    try {
      const out = await evidence.bind(acc.id, body.traffic_refs);
      writeJSON(reply, 200, trafficSummary(out));
    } catch (err) {
      evidenceError(reply, err);
    }
  });

  const editHandler = async (req: FastifyRequest, reply: FastifyReply): Promise<void> => {
    const acc = await findingTrafficAccess(req, pool, true);
    if ("error" in acc) return writeErr(reply, acc.error.code, acc.error.msg);
    const body = (req.body ?? {}) as { version?: number; role?: string | null; note?: string | null; binding_ids?: string[] };
    if (body.version === undefined || body.version === null) return writeErr(reply, 400, "version 和有效请求体必填");
    let order: number[] | null = null;
    let bindingId = 0;
    if (req.method === "PUT") {
      if (!Array.isArray(body.binding_ids)) return writeErr(reply, 400, "binding_ids 必填");
      order = [];
      for (const raw of body.binding_ids) {
        const v = Number.parseInt(String(raw), 10);
        if (Number.isNaN(v) || v <= 0 || String(v) !== String(raw).trim()) return writeErr(reply, 400, "invalid binding id");
        order.push(v);
      }
    } else {
      const rawBid = (req.params as { binding_id?: string }).binding_id ?? "";
      bindingId = Number.parseInt(rawBid, 10);
      if (Number.isNaN(bindingId) || bindingId <= 0 || String(bindingId) !== rawBid) return writeErr(reply, 400, "invalid binding id");
    }
    try {
      await editFindingTraffic(
        pool,
        acc.id,
        bindingId,
        Number(body.version),
        body.role ?? null,
        body.note ?? null,
        req.method === "DELETE",
        order,
      );
      const out = await getFindingTraffic(pool, acc.id);
      writeJSON(reply, 200, trafficSummary(out));
    } catch (err) {
      evidenceError(reply, err);
    }
  };
  app.patch("/api/exploration/findings/:id/traffic/:binding_id", editHandler);
  app.delete("/api/exploration/findings/:id/traffic/:binding_id", editHandler);
  app.put("/api/exploration/findings/:id/traffic/order", editHandler);

  app.get("/api/exploration/findings/:id/traffic/:binding_id", async (req, reply) => {
    const acc = await findingTrafficAccess(req, pool, false);
    if ("error" in acc) return writeErr(reply, acc.error.code, acc.error.msg);
    const rawBid = (req.params as { binding_id?: string }).binding_id ?? "";
    const bid = Number.parseInt(rawBid, 10);
    if (Number.isNaN(bid) || bid <= 0 || String(bid) !== rawBid) return writeErr(reply, 400, "invalid binding id");
    try {
      const result = await evidence.withBinding(acc.id, bid, (b) => ({
        binding: b,
        request: readEvidencePreview(evidence, b.snapshot, "request", 0, 8192),
        response: readEvidencePreview(evidence, b.snapshot, "response", 0, 8192),
      }));
      writeJSON(reply, 200, result);
    } catch (err) {
      evidenceError(reply, err);
    }
  });

  app.get("/api/exploration/findings/:id/traffic/:binding_id/body", async (req, reply) => {
    const acc = await findingTrafficAccess(req, pool, false);
    if ("error" in acc) return writeErr(reply, acc.error.code, acc.error.msg);
    const rawBid = (req.params as { binding_id?: string }).binding_id ?? "";
    const bid = Number.parseInt(rawBid, 10);
    if (Number.isNaN(bid) || bid <= 0 || String(bid) !== rawBid) return writeErr(reply, 400, "invalid binding id");
    const side = queryStr(req, "side");
    try {
      const b = await evidence.binding(acc.id, bid);
      if (queryStr(req, "download") === "1") {
        const { data } = evidence.openBody(b.snapshot, side);
        reply
          .code(200)
          .type("application/octet-stream")
          .header("X-Content-Type-Options", "nosniff")
          .header("Content-Disposition", `attachment; filename="evidence-${bid}-${side || "body"}.bin"`)
          .header("Content-Length", String(data.length));
        return reply.send(data);
      }
      const offsetRaw = queryStr(req, "offset");
      const lengthRaw = queryStr(req, "length");
      let offset = 0;
      let length = 8192;
      if (offsetRaw !== "") {
        offset = Number.parseInt(offsetRaw, 10);
        if (Number.isNaN(offset)) return evidenceError(reply, new EvidenceError("invalid", "invalid offset"));
      }
      if (lengthRaw !== "") {
        length = Number.parseInt(lengthRaw, 10);
        if (Number.isNaN(length)) return evidenceError(reply, new EvidenceError("invalid", "invalid length"));
      }
      const preview = readEvidencePreview(evidence, b.snapshot, side, offset, length);
      writeJSON(reply, 200, preview);
    } catch (err) {
      evidenceError(reply, err);
    }
  });
}
