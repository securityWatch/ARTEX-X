import { createHash } from "node:crypto";
import { promises as fsp } from "node:fs";
import path from "node:path";
import type { Db } from "../../db/pool.js";
import type { AppConfig } from "../../config.js";
import { query, queryOne, exec, toNum } from "../../db/query.js";
import { createTaskWithExploration, getTaskAny } from "../../db/tasks.js";
import {
  deleteTaskArchiveRow,
  listArchivesInStates,
  updateArchiveState,
  type TaskArchive,
} from "../../db/archives.js";

// Background archive worker (packages the reference's deferred packaging /
// restore / delete worker). Picks up *_queued rows, snapshots a task to a
// versioned JSON package under <dataDir>/archives/<id>/ (plus a copy of its
// workspace files), and flips the row to ready. Restore recreates a NEW task
// (prefixed "[恢复]") from the package; delete removes the package + row. Every
// item is isolated: a failure marks that row state=failed with the error and
// never crashes the loop.

const FORMAT = "artex-x-archive";
const VERSION = 1;
const TICK_MS = 10_000;

interface PkgNode {
  old_id: number;
  kind: string;
  payload: unknown;
  priority: number;
  state: string;
  origin: string | null;
  owner: string | null;
  blocked_reason: string | null;
  delete_reason: string | null;
  created_at: string | null;
  updated_at: string | null;
  completed_at: string | null;
}
interface PkgEdge {
  src: number;
  dst: number;
  rel: string;
}
interface PkgFinding {
  vulnclass: string;
  name: string;
  severity: string;
  summary: string;
  evidence: string;
  worker: string;
  status: string;
  report: string;
  asset_ids: number[];
  node_old_id: number | null;
  created_at: string | null;
}
interface PkgAsset {
  old_id: number;
  row: Record<string, unknown>;
}
interface PackageData {
  format: string;
  version: number;
  created_at: string;
  task: {
    name: string;
    description: string;
    goal: string;
    category_id: number | null;
    category_name: string;
    original_status: string;
    worker_count: number;
    timeout_seconds: number;
    coverage_enabled: boolean;
    remark: string;
  };
  nodes: PkgNode[];
  edges: PkgEdge[];
  findings: PkgFinding[];
  assets: PkgAsset[];
  files: string[];
}

function archivesRoot(config: AppConfig): string {
  return path.join(config.dataDir, "archives");
}
function packageDir(config: AppConfig, id: number): string {
  return path.join(archivesRoot(config), String(id));
}
function taskWorkspace(config: AppConfig, taskId: number): string {
  return path.join(config.dataDir, "tasks", String(taskId));
}

/** Recursively copies `src` into `dst`, returning the relative file paths copied. */
async function copyTree(src: string, dst: string, rel = ""): Promise<{ files: string[]; bytes: number }> {
  const out: { files: string[]; bytes: number } = { files: [], bytes: 0 };
  let entries: import("node:fs").Dirent[];
  try {
    entries = await fsp.readdir(src, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const ent of entries) {
    const childRel = rel ? path.posix.join(rel, ent.name) : ent.name;
    const sAbs = path.join(src, ent.name);
    const dAbs = path.join(dst, ent.name);
    if (ent.isDirectory()) {
      const sub = await copyTree(sAbs, dAbs, childRel);
      out.files.push(...sub.files);
      out.bytes += sub.bytes;
    } else if (ent.isFile()) {
      try {
        await fsp.mkdir(path.dirname(dAbs), { recursive: true });
        await fsp.copyFile(sAbs, dAbs);
        const st = await fsp.stat(dAbs);
        out.files.push(childRel);
        out.bytes += st.size;
      } catch {
        /* skip unreadable file */
      }
    }
  }
  return out;
}

/** Snapshots a task + its exploration graph + findings + assets + files. */
async function gatherPackage(pool: Db, config: AppConfig, taskId: number): Promise<{ data: PackageData; fileBytes: number }> {
  const task = await getTaskAny(pool, taskId);
  if (!task) throw new Error("任务不存在");

  const nodeRows = await query<{
    id: string;
    kind: string;
    payload: unknown;
    priority: number;
    state: string;
    origin: string | null;
    owner: string | null;
    blocked_reason: string | null;
    delete_reason: string | null;
    created_at: Date | null;
    updated_at: Date | null;
    completed_at: Date | null;
  }>(
    pool,
    `SELECT id, kind, payload, priority, state, origin, owner, blocked_reason, delete_reason,
            created_at, updated_at, completed_at
       FROM exploration_nodes WHERE exploration_id = $1 ORDER BY id`,
    [task.explorationId],
  );

  const edgeRows = await query<{ src_id: string; dst_id: string; rel: string }>(
    pool,
    `SELECT src_id, dst_id, rel FROM exploration_edges WHERE exploration_id = $1`,
    [task.explorationId],
  );

  const findingRows = await query<{
    vulnclass: string;
    name: string;
    severity: string;
    summary: string;
    evidence: string;
    worker: string;
    status: string;
    report: string;
    asset_ids: unknown;
    node_id: string | null;
    created_at: Date | null;
  }>(
    pool,
    `SELECT vulnclass, name, severity, summary, evidence, worker, status, report, asset_ids, node_id, created_at
       FROM findings WHERE task_id = $1 ORDER BY id`,
    [taskId],
  );

  const assetRows = await query<{ old_id: string; j: Record<string, unknown> }>(
    pool,
    `SELECT id::text AS old_id, to_jsonb(a) AS j FROM assets a WHERE $1 = ANY(a.task_ids)`,
    [taskId],
  );

  const data: PackageData = {
    format: FORMAT,
    version: VERSION,
    created_at: new Date().toISOString(),
    task: {
      name: task.name,
      description: task.description,
      goal: task.goal,
      category_id: task.categoryId,
      category_name: "",
      original_status: task.status,
      worker_count: task.workerCount,
      timeout_seconds: task.timeoutSeconds,
      coverage_enabled: true,
      remark: task.remark ?? "",
    },
    nodes: nodeRows.map((r) => ({
      old_id: toNum(r.id),
      kind: r.kind,
      payload: r.payload,
      priority: r.priority,
      state: r.state,
      origin: r.origin,
      owner: r.owner,
      blocked_reason: r.blocked_reason,
      delete_reason: r.delete_reason,
      created_at: r.created_at ? r.created_at.toISOString() : null,
      updated_at: r.updated_at ? r.updated_at.toISOString() : null,
      completed_at: r.completed_at ? r.completed_at.toISOString() : null,
    })),
    edges: edgeRows.map((r) => ({ src: toNum(r.src_id), dst: toNum(r.dst_id), rel: r.rel })),
    findings: findingRows.map((r) => ({
      vulnclass: r.vulnclass,
      name: r.name,
      severity: r.severity,
      summary: r.summary,
      evidence: r.evidence,
      worker: r.worker,
      status: r.status,
      report: r.report,
      asset_ids: Array.isArray(r.asset_ids) ? (r.asset_ids as Array<string | number>).map((v) => toNum(v)) : [],
      node_old_id: r.node_id === null ? null : toNum(r.node_id),
      created_at: r.created_at ? r.created_at.toISOString() : null,
    })),
    assets: assetRows.map((r) => ({ old_id: toNum(r.old_id), row: r.j })),
    files: [],
  };

  // Copy the per-task workspace (may not exist for a bare task).
  const copy = await copyTree(taskWorkspace(config, taskId), path.join(packageDir(config, 0), "_pending"));
  data.files = copy.files;
  return { data, fileBytes: copy.bytes };
}

/** Writes the package (JSON + files) to <dataDir>/archives/<id>/ and returns metrics. */
async function writePackage(
  config: AppConfig,
  id: number,
  data: PackageData,
): Promise<{ bytes: number; sha256: string; fileCount: number }> {
  const dir = packageDir(config, id);
  await fsp.rm(dir, { recursive: true, force: true });
  await fsp.mkdir(dir, { recursive: true });
  // Move the staged "_pending" file copy (if gatherPackage created one) into place.
  const pending = path.join(packageDir(config, 0), "_pending");
  try {
    await fsp.rename(pending, path.join(dir, "files"));
  } catch {
    await fsp.mkdir(path.join(dir, "files"), { recursive: true });
  }
  const body = JSON.stringify(data);
  await fsp.writeFile(path.join(dir, "package.json"), body, "utf8");
  const fileBytes = (await dirSize(path.join(dir, "files"))) || 0;
  const bytes = Buffer.byteLength(body, "utf8") + fileBytes;
  const sha256 = createHash("sha256").update(body).digest("hex");
  return { bytes, sha256, fileCount: data.files.length };
}

async function dirSize(dir: string): Promise<number> {
  const walk = async (d: string): Promise<number> => {
    let total = 0;
    let entries: import("node:fs").Dirent[];
    try {
      entries = await fsp.readdir(d, { withFileTypes: true });
    } catch {
      return 0;
    }
    for (const ent of entries) {
      const abs = path.join(d, ent.name);
      if (ent.isDirectory()) total += await walk(abs);
      else if (ent.isFile()) {
        try {
          total += (await fsp.stat(abs)).size;
        } catch {
          /* ignore */
        }
      }
    }
    return total;
  };
  return walk(dir);
}

/** Reads a package.json for the given archive id, or throws. */
async function readPackage(config: AppConfig, id: number): Promise<PackageData> {
  const body = await fsp.readFile(path.join(packageDir(config, id), "package.json"), "utf8");
  const data = JSON.parse(body) as PackageData;
  if (data.format !== FORMAT) throw new Error("归档包格式不匹配");
  return data;
}

/** Recreates a NEW task (+ exploration graph, findings, assets, files) from a package. */
async function restorePackage(pool: Db, config: AppConfig, id: number): Promise<number> {
  const data = await readPackage(config, id);
  const created = await createTaskWithExploration(pool, {
    name: "[恢复] " + data.task.name,
    description: data.task.description,
    goal: data.task.goal,
    workerCount: data.task.worker_count,
    timeoutSeconds: data.task.timeout_seconds,
    coverageEnabled: data.task.coverage_enabled,
    remark: data.task.remark,
  });
  const newTaskId = created.id;
  const newExp = created.explorationId;

  // Map the archive's origin fact to the freshly-created task's origin fact.
  const originRow = await queryOne<{ id: string }>(
    pool,
    `SELECT id FROM exploration_nodes WHERE exploration_id = $1 AND kind = 'fact' AND state = 'origin' LIMIT 1`,
    [newExp],
  );
  const freshOrigin = originRow ? toNum(originRow.id) : null;
  const nodeMap = new Map<number, number>();

  for (const n of data.nodes) {
    if (n.origin === "system" && n.kind === "fact" && (n.state === "origin")) {
      if (freshOrigin !== null) nodeMap.set(n.old_id, freshOrigin);
      continue;
    }
    const row = await queryOne<{ id: string }>(
      pool,
      `INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin, owner,
          blocked_reason, delete_reason, created_at, updated_at, completed_at)
       VALUES ($1,$2,$3::jsonb,$4,$5,$6,$7,$8,$9,COALESCE($10::timestamptz, now()),COALESCE($11::timestamptz, now()),$12::timestamptz)
       RETURNING id`,
      [
        newExp,
        n.kind,
        JSON.stringify(n.payload ?? {}),
        n.priority ?? 0,
        n.state,
        n.origin ?? null,
        n.owner ?? null,
        n.blocked_reason ?? null,
        n.delete_reason ?? null,
        n.created_at,
        n.updated_at,
        n.completed_at,
      ],
    );
    if (row) nodeMap.set(n.old_id, toNum(row.id));
  }

  for (const e of data.edges) {
    const src = nodeMap.get(e.src);
    const dst = nodeMap.get(e.dst);
    if (src === undefined || dst === undefined || src === dst) continue;
    await exec(
      pool,
      `INSERT INTO exploration_edges(exploration_id, src_id, dst_id, rel) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
      [newExp, src, dst, e.rel],
    );
  }

  // Re-create assets (core columns; JSONB[] enrichment arrays reset). Build an
  // old→new id map so findings.asset_ids can be remapped.
  const assetMap = new Map<number, number>();
  for (const a of data.assets) {
    const r = a.row as Record<string, unknown>;
    const row = await queryOne<{ id: string }>(
      pool,
      `INSERT INTO assets(type, company_source, task_ids, domain, root_domain, ip, port, url, method,
          service_type, service_name, app_name, bundle_id, status_code, page_title, content_length,
          technologies, category, app_description, app_icp, icp, record_type, record_value,
          bound_domains, favicon_mmh3, c_segment, extra)
       VALUES ($1,'explicit',ARRAY[$2::bigint],$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,
          $18,$19,$20,$21,$22,$23,$24,$25,$26::jsonb)
       RETURNING id`,
      [
        r.type,
        newTaskId,
        r.domain ?? null,
        r.root_domain ?? null,
        r.ip ?? null,
        r.port ?? null,
        r.url ?? null,
        r.method ?? null,
        r.service_type ?? null,
        r.service_name ?? null,
        r.app_name ?? null,
        r.bundle_id ?? null,
        r.status_code ?? null,
        r.page_title ?? null,
        r.content_length ?? null,
        Array.isArray(r.technologies) ? r.technologies : [],
        r.category ?? null,
        r.app_description ?? null,
        r.app_icp ?? null,
        r.icp ?? null,
        r.record_type ?? null,
        Array.isArray(r.record_value) ? r.record_value : [],
        Array.isArray(r.bound_domains) ? r.bound_domains : [],
        r.favicon_mmh3 ?? null,
        r.c_segment ?? null,
        JSON.stringify(r.extra ?? {}),
      ],
    );
    if (row) assetMap.set(a.old_id, toNum(row.id));
  }

  for (const f of data.findings) {
    const nodeId = f.node_old_id === null ? null : nodeMap.get(f.node_old_id) ?? null;
    const assetIds = f.asset_ids.map((old) => assetMap.get(old)).filter((v): v is number => v !== undefined);
    await exec(
      pool,
      `INSERT INTO findings(task_id, node_id, vulnclass, name, severity, summary, evidence, worker,
          asset_ids, status, report, created_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11,COALESCE($12::timestamptz, now()))`,
      [
        newTaskId,
        nodeId,
        f.vulnclass,
        f.name,
        f.severity,
        f.summary,
        f.evidence,
        f.worker ?? "",
        JSON.stringify(assetIds),
        f.status || "pending",
        f.report ?? "",
        f.created_at,
      ],
    );
  }

  // Restore workspace files.
  const srcFiles = path.join(packageDir(config, id), "files");
  const dstFiles = taskWorkspace(config, newTaskId);
  await fsp.mkdir(dstFiles, { recursive: true });
  await copyTree(srcFiles, dstFiles);

  return newTaskId;
}

export class ArchiveWorker {
  private timer: ReturnType<typeof setInterval> | null = null;
  private busy = false;

  constructor(
    private readonly pool: Db,
    private readonly config: AppConfig,
  ) {}

  start(): void {
    if (this.timer) return;
    this.timer = setInterval(() => {
      void this.tick().catch(() => {});
    }, TICK_MS);
    this.timer.unref?.();
    void this.tick().catch(() => {});
  }

  stop(): void {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }

  async tick(): Promise<void> {
    if (this.busy) return;
    this.busy = true;
    try {
      for (const a of await listArchivesInStates(this.pool, ["archive_queued"], 5)) await this.archive(a);
      for (const a of await listArchivesInStates(this.pool, ["restore_queued"], 5)) await this.restore(a);
      for (const a of await listArchivesInStates(this.pool, ["delete_queued"], 5)) await this.remove(a);
    } finally {
      this.busy = false;
    }
  }

  private async archive(a: TaskArchive): Promise<void> {
    try {
      await updateArchiveState(this.pool, a.id, { state: "archiving", phase: "pack", progress: 10, error: "" });
      const { data } = await gatherPackage(this.pool, this.config, a.taskId);
      const metrics = await writePackage(this.config, a.id, data);
      const sev: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 };
      for (const f of data.findings) {
        const k = (f.severity || "medium").toLowerCase();
        if (sev[k] != null) sev[k] += 1;
      }
      await updateArchiveState(this.pool, a.id, {
        state: "ready",
        phase: "done",
        progress: 100,
        sha256: metrics.sha256,
        originalSize: metrics.bytes,
        compressedSize: metrics.bytes,
        dataCounts: {
          nodes: data.nodes.length,
          edges: data.edges.length,
          findings: data.findings.length,
          assets: data.assets.length,
          files: data.files.length,
        },
        aggregateStats: { findings: data.findings.length, severity: sev },
        archivedAt: new Date(),
      });
    } catch (err) {
      await updateArchiveState(this.pool, a.id, { state: "failed", phase: "error", error: (err as Error).message });
    }
  }

  private async restore(a: TaskArchive): Promise<void> {
    try {
      await updateArchiveState(this.pool, a.id, { state: "restoring", phase: "restore", progress: 10, error: "" });
      const newTaskId = await restorePackage(this.pool, this.config, a.id);
      await updateArchiveState(this.pool, a.id, {
        state: "restored",
        phase: "done",
        progress: 100,
        warnings: [{ restored_task_id: newTaskId }],
      });
    } catch (err) {
      await updateArchiveState(this.pool, a.id, { state: "failed", phase: "error", error: (err as Error).message });
    }
  }

  private async remove(a: TaskArchive): Promise<void> {
    try {
      await updateArchiveState(this.pool, a.id, { state: "deleting", phase: "delete", progress: 30, error: "" });
      await fsp.rm(packageDir(this.config, a.id), { recursive: true, force: true });
      await deleteTaskArchiveRow(this.pool, a.id);
    } catch (err) {
      await updateArchiveState(this.pool, a.id, { state: "failed", phase: "error", error: (err as Error).message });
    }
  }
}
