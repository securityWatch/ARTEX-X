import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, readdirSync, renameSync, rmSync, statSync, unlinkSync, utimesSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import type { Pool } from "pg";
import type { Traffic } from "../traffic/store.js";
import { exec, query } from "../../db/query.js";
import {
  addFindingTrafficTx,
  evidenceNotFoundError,
  EvidenceError,
  findingTrafficTx,
  lockFindingEvidenceTx,
  normalizeSnapshot,
  normalizeTrafficRefs,
  trafficSnapshotID,
  withEvidenceTx,
  type FindingTraffic,
  type FindingTrafficBinding,
  type PreparedTrafficEvidence,
  type TrafficEvidenceSnapshot,
  type TrafficRef,
} from "../../db/findingTraffic.js";

// Evidence store (mirrors evidence/store.go). Preserves finding evidence
// independently of the disposable traffic store: request/response bodies are
// copied into content-addressed blob files under <dir>/blobs/<aa>/<sha>.bin so a
// finding survives even after the original traffic recording is deleted. All
// blob + SQL mutations run under the shared evidence advisory lock (see
// db/findingTraffic withEvidenceTx).

const GRACE_MS = 24 * 60 * 60 * 1000;

export class EvidenceStore {
  private readonly pool: Pool;
  private readonly traffic: () => Traffic | null;
  readonly dir: string;

  constructor(pool: Pool, traffic: () => Traffic | null, dir: string) {
    this.pool = pool;
    this.traffic = traffic;
    this.dir = dir;
  }

  /** <dir>/blobs/<first two hex>/<hash>.bin (rejects malformed hashes). */
  private hashPath(base: string, hash: string): string {
    if (!/^[0-9a-f]{64}$/.test(hash)) throw new Error("invalid evidence hash");
    return join(base, "blobs", hash.slice(0, 2), `${hash}.bin`);
  }

  /** Verifies a stored blob's sha256 and length. Throws on mismatch. */
  private verifyFile(path: string, hash: string, length: number): void {
    const data = readFileSync(path);
    if (data.length !== length) throw new Error(`证据正文校验失败: ${hash}`);
    const got = createHash("sha256").update(data).digest("hex");
    if (got !== hash) throw new Error(`证据正文校验失败: ${hash}`);
  }

  /**
   * Writes a body into the content-addressed store. A new blob only becomes
   * visible after a durable write; an existing blob is re-verified. Failed SQL
   * commits may leave unreferenced files, which GC reaps after a grace period.
   */
  writeBody(body: Uint8Array, expectedLength: number, expectedHash: string): string {
    const hash = createHash("sha256").update(body).digest("hex");
    if (body.length !== expectedLength) {
      throw new Error(`正文不完整: 预期 ${expectedLength} 字节，读取 ${body.length} 字节`);
    }
    if (expectedHash !== "" && expectedHash !== hash) throw new Error("原始流量正文哈希不匹配");
    const path = this.hashPath(this.dir, hash);
    let exists = false;
    try {
      exists = statSync(path).isFile();
    } catch {
      exists = false;
    }
    if (exists) {
      this.verifyFile(path, hash, body.length);
      const now = new Date();
      try {
        utimesSync(path, now, now);
      } catch {
        // best-effort grace refresh
      }
      return hash;
    }
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    const staging = join(this.dir, ".staging");
    mkdirSync(staging, { recursive: true, mode: 0o700 });
    const tmp = join(staging, `body-${Date.now()}-${Math.random().toString(16).slice(2)}.tmp`);
    writeFileSync(tmp, body);
    try {
      renameSync(tmp, path);
    } catch (err) {
      try {
        rmSync(tmp, { force: true });
      } catch {
        // ignore
      }
      throw err;
    }
    return hash;
  }

  /** Copies the referenced traffic bodies into blobs and builds their snapshots. */
  prepare(refs: readonly TrafficRef[]): PreparedTrafficEvidence[] {
    const norm = normalizeTrafficRefs(refs);
    if (norm.length === 0) return [];
    const tr = this.traffic();
    if (!tr) throw new EvidenceError("evidence_not_found", "流量存储不可用");
    const byId = new Map(norm.map((r) => [r.traffic_id, r]));
    const exchanges = tr.readEvidence(norm.map((r) => r.traffic_id));
    const out: PreparedTrafficEvidence[] = [];
    for (const e of exchanges) {
      const reqHash = this.writeBody(e.reqBody, e.reqLen, e.reqHash);
      const respHash = this.writeBody(e.respBody, e.respLen, e.respHash);
      let snap: TrafficEvidenceSnapshot = {
        id: "",
        source_traffic_id: e.id,
        captured_at: e.ts,
        url: e.url,
        method: e.method,
        status: e.status,
        content_type: e.contentType,
        req_head: e.reqHead,
        resp_head: e.respHead,
        req_hash: reqHash,
        resp_hash: respHash,
        req_len: e.reqLen,
        resp_len: e.respLen,
        created_at: new Date(0),
      };
      snap = normalizeSnapshot(snap);
      snap.id = trafficSnapshotID(snap);
      out.push({ ref: byId.get(e.id)!, snapshot: snap });
    }
    return out;
  }

  /** Binds traffic refs to an existing finding and returns the new binding list. */
  async bind(findingId: number, refs: readonly TrafficRef[]): Promise<FindingTraffic> {
    return withEvidenceTx(this.pool, async (tx) => {
      await lockFindingEvidenceTx(tx, findingId, null);
      const prepared = this.prepare(refs);
      await addFindingTrafficTx(tx, findingId, prepared);
      return findingTrafficTx(tx, findingId);
    });
  }

  /** Resolves one binding under the evidence lock and passes it to fn. */
  async withBinding<T>(
    findingId: number,
    bindingId: number,
    fn: (b: FindingTrafficBinding) => Promise<T> | T,
  ): Promise<T> {
    return withEvidenceTx(this.pool, async (tx) => {
      const list = await findingTrafficTx(tx, findingId);
      for (const b of list.bindings) {
        if (Number.parseInt(b.id, 10) === bindingId) return fn(b);
      }
      throw evidenceNotFoundError();
    });
  }

  /** Resolves one binding's metadata under the lock, releasing it before return. */
  async binding(findingId: number, bindingId: number): Promise<FindingTrafficBinding> {
    return this.withBinding(findingId, bindingId, (b) => b);
  }

  /** Reads a snapshot's request/response body bytes (verifying the blob). */
  openBody(snapshot: TrafficEvidenceSnapshot, side: string): { data: Buffer; length: number } {
    let hash: string;
    let length: number;
    if (side === "response") {
      hash = snapshot.resp_hash;
      length = snapshot.resp_len;
    } else if (side === "request") {
      hash = snapshot.req_hash;
      length = snapshot.req_len;
    } else {
      throw new EvidenceError("invalid", "side 必须为 request 或 response");
    }
    const path = this.hashPath(this.dir, hash);
    this.verifyFile(path, hash, length);
    return { data: readFileSync(path), length };
  }

  /**
   * Marks unreferenced snapshots, deletes those past the 24h grace period, then
   * reaps orphan blob files. Mirrors evidence.Store.Collect.
   */
  async collect(now: Date = new Date()): Promise<void> {
    const refs = await withEvidenceTx(this.pool, async (tx) => {
      await exec(
        tx,
        `UPDATE traffic_evidence_snapshots s SET unreferenced_at=$1
         WHERE unreferenced_at IS NULL AND NOT EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)`,
        [now],
      );
      await exec(
        tx,
        `DELETE FROM traffic_evidence_snapshots s WHERE unreferenced_at<$1
         AND NOT EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)`,
        [new Date(now.getTime() - GRACE_MS)],
      );
      const rows = await query<{ hash: string }>(
        tx,
        `SELECT req_hash AS hash FROM traffic_evidence_snapshots UNION SELECT resp_hash FROM traffic_evidence_snapshots`,
      );
      return new Set(rows.map((r) => r.hash));
    });
    for (const root of [join(this.dir, "blobs"), join(this.dir, ".staging")]) {
      for (const full of walkFiles(root)) {
        const base = full.split(/[\\/]/).pop() ?? "";
        if (!base.endsWith(".bin") && !base.endsWith(".tmp")) continue;
        const hash = base.replace(/\.(bin|tmp)$/, "");
        if (refs.has(hash)) continue;
        try {
          const info = statSync(full);
          if (!info.isFile()) continue;
          if (now.getTime() - info.mtimeMs < GRACE_MS) continue;
          unlinkSync(full);
        } catch {
          // ignore files that vanished or are locked
        }
      }
    }
  }
}

/** Lists every file path under root (depth-first); missing root yields []. */
function walkFiles(root: string): string[] {
  let entries: string[];
  try {
    entries = readdirSync(root);
  } catch {
    return [];
  }
  const out: string[] = [];
  for (const name of entries) {
    const full = join(root, name);
    let info;
    try {
      info = statSync(full);
    } catch {
      continue;
    }
    if (info.isDirectory()) out.push(...walkFiles(full));
    else out.push(full);
  }
  return out;
}
