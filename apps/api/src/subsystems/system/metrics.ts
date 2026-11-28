import { promises as fsp } from "node:fs";
import { cpus } from "node:os";
import { join } from "node:path";

// Host/container resource snapshot (mirrors server/system_metrics.go +
// system_metrics_linux.go). Reads cgroup v1/v2 counters when present and falls
// back to statfs for disk usage. On non-Linux hosts the cgroup reads simply
// report unsupported (cpu/memory stay 0) while disk still reports.

export interface MetricValue {
  used_bytes: number;
  total_bytes: number;
  percent: number;
}

export interface SystemMetrics {
  scope: string;
  supported: boolean;
  timestamp: string;
  cpu: MetricValue;
  memory: MetricValue;
  disk: MetricValue;
  data_disk: MetricValue;
  container_metrics: boolean;
}

// CPU usage deltas are relative to the previous call; keep module-level state so
// successive scrapes yield a rate (the first scrape reports 0%).
let lastCpuUse = 0;
let lastCpuAt = 0;

function clampPercent(v: number): number {
  if (v < 0) return 0;
  if (v > 100) return 100;
  return v;
}

function percent(used: number, total: number): number {
  if (total <= 0) return 0;
  return clampPercent((used / total) * 100);
}

function emptyMetric(): MetricValue {
  return { used_bytes: 0, total_bytes: 0, percent: 0 };
}

async function readUint(path: string): Promise<number | null> {
  try {
    const s = await fsp.readFile(path, "utf8");
    const n = Number.parseInt(s.trim(), 10);
    return Number.isNaN(n) ? null : n;
  } catch {
    return null;
  }
}

async function cgroupCpu(): Promise<{ use: number; limit: number; ok: boolean }> {
  for (const dir of ["/sys/fs/cgroup", "/sys/fs/cgroup/cpu"]) {
    let use = 0;
    try {
      const stat = await fsp.readFile(join(dir, "cpu.stat"), "utf8");
      for (const line of stat.split("\n")) {
        const f = line.trim().split(/\s+/);
        if (f.length === 2 && f[0] === "usage_usec") use = Number.parseInt(f[1]!, 10) || 0;
      }
    } catch {
      continue;
    }
    let limit = cpus().length || 1;
    try {
      const q = await fsp.readFile(join(dir, "cpu.max"), "utf8");
      const f = q.trim().split(/\s+/);
      if (f.length === 2 && f[0] !== "max") {
        const quota = Number.parseFloat(f[0]!);
        const period = Number.parseFloat(f[1]!);
        if (period > 0) limit = quota / period;
      }
    } catch {
      /* no cpu.max on cgroup v1 — keep the CPU-count fallback */
    }
    if (use > 0) return { use, limit, ok: true };
  }
  return { use: 0, limit: 0, ok: false };
}

async function hostMemoryTotal(): Promise<number> {
  try {
    const buf = await fsp.readFile("/proc/meminfo", "utf8");
    for (const line of buf.split("\n")) {
      const f = line.trim().split(/\s+/);
      if (f.length >= 2 && f[0] === "MemTotal:") {
        const n = Number.parseInt(f[1]!, 10);
        return Number.isNaN(n) ? 0 : n * 1024;
      }
    }
  } catch {
    /* not Linux */
  }
  return 0;
}

async function cgroupMemory(): Promise<{ used: number; total: number; ok: boolean }> {
  for (const dir of ["/sys/fs/cgroup", "/sys/fs/cgroup/memory"]) {
    const cur = await readUint(join(dir, "memory.current"));
    const max = await readUint(join(dir, "memory.max"));
    if (cur !== null && max !== null) return { used: cur, total: max, ok: max > 0 };
    if (cur !== null) {
      try {
        const raw = await fsp.readFile(join(dir, "memory.max"), "utf8");
        if (raw.trim() === "max") return { used: cur, total: await hostMemoryTotal(), ok: true };
      } catch {
        /* fall through to v1 counters */
      }
    }
    const used1 = await readUint(join(dir, "memory.usage_in_bytes"));
    const limit1 = await readUint(join(dir, "memory.limit_in_bytes"));
    if (used1 !== null && limit1 !== null && limit1 < Number.MAX_SAFE_INTEGER / 2) {
      return { used: used1, total: limit1, ok: true };
    }
  }
  return { used: 0, total: 0, ok: false };
}

async function diskMetric(path: string): Promise<MetricValue> {
  if (!path) return emptyMetric();
  try {
    const st = await fsp.statfs(path);
    const total = st.blocks * st.bsize;
    const free = st.bavail * st.bsize;
    const used = total - free;
    return { used_bytes: used, total_bytes: total, percent: percent(used, total) };
  } catch {
    return emptyMetric();
  }
}

/** Builds the metrics snapshot; `dataDir` is the data disk path. */
export async function systemMetricsSnapshot(dataDir: string): Promise<SystemMetrics> {
  const cpuInfo = await cgroupCpu();
  let cpuPct = 0;
  if (cpuInfo.ok) {
    const now = Date.now();
    if (lastCpuAt !== 0 && cpuInfo.use >= lastCpuUse && cpuInfo.limit > 0) {
      const elapsed = (now - lastCpuAt) / 1000;
      if (elapsed > 0) cpuPct = ((cpuInfo.use - lastCpuUse) / 1e6) / elapsed / cpuInfo.limit * 100;
    }
    lastCpuUse = cpuInfo.use;
    lastCpuAt = now;
  }
  const mem = await cgroupMemory();
  const root = await diskMetric("/");
  let data = await diskMetric(dataDir);
  if (data.total_bytes === 0) data = root;
  return {
    scope: "container",
    supported: true,
    timestamp: new Date().toISOString(),
    cpu: { used_bytes: 0, total_bytes: 0, percent: clampPercent(cpuPct) },
    memory: { used_bytes: mem.used, total_bytes: mem.total, percent: percent(mem.used, mem.total) },
    disk: root,
    data_disk: data,
    container_metrics: cpuInfo.ok || mem.ok,
  };
}
