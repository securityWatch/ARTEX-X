import type { FindingExportRow } from "../../db/findings.js";

// 发现页「导出」用的渲染（mirrors report/findings.go）。把一批 findings 表行渲染
// 成汇总 Markdown、单条 Markdown、CSV；JSON 由 route 层直接用 FindingDTO 序列化。
// md-zip(一漏洞一文件)打包用本文件的纯 TS store-only zip 实现，避免引入压缩依赖
// （报告是文本，store 即可，浏览器可正常解压）。

/** Compact traffic-evidence summary the renderers append when present. */
export interface ExportTrafficBinding {
  id: string;
  role: string;
  note: string;
  method: string;
  url: string;
  status: number;
}
export interface ExportTraffic {
  version: number;
  bindings: ExportTrafficBinding[];
}
export type ExportTrafficMap = Map<number, ExportTraffic>;

const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, "": 4 };
function sevRank(sev: string): number {
  return Object.prototype.hasOwnProperty.call(SEV_RANK, sev) ? SEV_RANK[sev]! : 4;
}
function nz(v: string, fallback: string): string {
  return v && v.trim() !== "" ? v : fallback;
}
function findingTitle(row: FindingExportRow): string {
  const f = row.finding;
  return nz(f.name, nz(f.vulnclass, "未分类"));
}
function fmtTime(d: Date): string {
  const pad = (n: number): string => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

/** Severity desc, then time desc (stable) — matches the 汇总报告 group order. */
function sortForExport(rows: FindingExportRow[]): FindingExportRow[] {
  return [...rows].sort((a, b) => {
    const r = sevRank(a.finding.severity) - sevRank(b.finding.severity);
    if (r !== 0) return r;
    return b.finding.createdAt.getTime() - a.finding.createdAt.getTime();
  });
}

function trafficMarkdown(t: ExportTraffic | undefined, attachments: boolean, findingId: number): string {
  if (!t || t.bindings.length === 0) return "";
  const out: string[] = [];
  out.push("\n## 关联流量证据\n");
  out.push(`证据版本：${t.version}；绑定数量：${t.bindings.length}。\n`);
  let i = 0;
  for (const b of t.bindings) {
    i += 1;
    const url = b.url.replace(/`/g, "%60");
    out.push(`${i}. **证据 #${b.id} · ${b.role}** — \`${b.method} ${url}\`，状态码 ${b.status}`);
    if (b.note !== "") out.push(`   ${b.note.replace(/\n/g, "\n   ")}`);
    if (attachments) {
      out.push(`   [请求报文](evidence/${findingId}/${b.id}/request.http) · [响应报文](evidence/${findingId}/${b.id}/response.http)`);
    }
  }
  out.push("");
  return out.join("\n") + "\n";
}

/** Aggregated Markdown report for a batch of findings. */
export function findingsMarkdown(rows: FindingExportRow[], now: Date, traffic?: ExportTrafficMap): string {
  const items = sortForExport(rows);
  const b: string[] = [];
  b.push("# 漏洞发现汇总报告\n");
  b.push(`- **生成时间**：${fmtTime(now)}`);
  b.push(`- **发现总数**：${items.length} 个\n`);
  const counts: Record<string, number> = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const r of items) counts[r.finding.severity] = (counts[r.finding.severity] ?? 0) + 1;
  b.push("## 摘要\n");
  b.push("| 严重等级 | 数量 |\n| --- | --- |");
  const labels: [string, string][] = [
    ["critical", "严重"],
    ["high", "高危"],
    ["medium", "中危"],
    ["low", "低危"],
  ];
  for (const [key, label] of labels) b.push(`| ${label} | ${counts[key] ?? 0} |`);
  b.push("");
  if (items.length === 0) {
    b.push("_无匹配的漏洞。_");
    return b.join("\n") + "\n";
  }
  b.push("## 漏洞明细\n");
  items.forEach((row, idx) => {
    const f = row.finding;
    b.push(`### ${idx + 1}. [${nz(f.severity, "info").toUpperCase()}] ${findingTitle(row)}\n`);
    if (f.vulnclass !== "") b.push(`- **类别**：${f.vulnclass}`);
    b.push(`- **状态**：${nz(f.status, "pending")}`);
    if (row.taskDescription.trim() !== "") b.push(`- **所属任务**：${row.taskDescription}`);
    b.push(`- **发现时间**：${fmtTime(f.createdAt)}\n`);
    if (f.summary.trim() !== "") b.push(`${f.summary}\n`);
    if (f.evidence.trim() !== "") b.push(`**证据：**\n\n\`\`\`\n${f.evidence}\n\`\`\`\n`);
    if (f.report.trim() !== "") b.push(`**详细报告：**\n\n${f.report}\n`);
    b.push(trafficMarkdown(traffic?.get(f.id), false, f.id));
    b.push("---\n");
  });
  return b.join("\n") + "\n";
}

/** One standalone Markdown per finding (for the md-zip bundle). */
export function singleFindingMarkdown(row: FindingExportRow, now: Date, traffic?: ExportTrafficMap): string {
  const f = row.finding;
  const b: string[] = [];
  b.push(`# [${nz(f.severity, "info").toUpperCase()}] ${findingTitle(row)}\n`);
  if (f.vulnclass !== "") b.push(`- **类别**：${f.vulnclass}`);
  b.push(`- **严重等级**：${nz(f.severity, "info")}`);
  b.push(`- **状态**：${nz(f.status, "pending")}`);
  if (row.taskDescription.trim() !== "") b.push(`- **所属任务**：${row.taskDescription}`);
  b.push(`- **发现时间**：${fmtTime(f.createdAt)}`);
  b.push(`- **生成时间**：${fmtTime(now)}\n`);
  if (f.summary.trim() !== "") b.push(`## 概述\n\n${f.summary}\n`);
  if (f.evidence.trim() !== "") b.push(`## 证据\n\n\`\`\`\n${f.evidence}\n\`\`\`\n`);
  if (f.report.trim() !== "") b.push(`## 详细报告\n\n${f.report}\n`);
  b.push(trafficMarkdown(traffic?.get(f.id), true, f.id));
  return b.join("\n") + "\n";
}

const UNSAFE_FILENAME = /[^\p{Script=Han}\p{L}\p{N}._-]+/gu;

/** Safe per-finding .md filename, e.g. `critical_SQL注入_#123.md` (deduped by
 * caller). Strips path separators/controls to defeat zip-slip. */
export function findingFilename(row: FindingExportRow): string {
  const f = row.finding;
  const sev = nz(f.severity, "info");
  let name = `${sev}_${findingTitle(row)}_#${f.id}`.replace(UNSAFE_FILENAME, "_").replace(/^[._]+|[._]+$/g, "");
  if (name === "") name = `finding_${f.id}`;
  name = name.replace(/[\\/]/g, "_").slice(0, 120);
  return name + ".md";
}

function csvCell(v: string): string {
  if (/[",\n\r]/.test(v)) return '"' + v.replace(/"/g, '""') + '"';
  return v;
}

/** CSV export (UTF-8 BOM so Excel reads Chinese correctly). */
export function findingsCSV(rows: FindingExportRow[], traffic?: ExportTrafficMap): string {
  const items = sortForExport(rows);
  const header = ["ID", "名称", "类别", "严重等级", "状态", "所属任务", "发现时间", "概述", "流量证据数量", "流量证据ID"];
  const lines: string[] = [header.map(csvCell).join(",")];
  for (const row of items) {
    const f = row.finding;
    const t = traffic?.get(f.id);
    const ids = (t?.bindings ?? []).map((x) => x.id).join(",");
    lines.push(
      [
        String(f.id),
        findingTitle(row),
        f.vulnclass,
        nz(f.severity, "info"),
        nz(f.status, "pending"),
        row.taskDescription,
        fmtTime(f.createdAt),
        f.summary.trim(),
        String(t?.bindings.length ?? 0),
        ids,
      ]
        .map(csvCell)
        .join(","),
    );
  }
  return "\uFEFF" + lines.join("\r\n") + "\r\n";
}

// --- pure-TS store-only zip (no compression, UTF-8 names) --------------------

const CRC_TABLE: Uint32Array = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABLE[(c ^ buf[i]!) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function dosDateTime(d: Date): { time: number; date: number } {
  const time = ((d.getHours() & 0x1f) << 11) | ((d.getMinutes() & 0x3f) << 5) | ((Math.floor(d.getSeconds() / 2)) & 0x1f);
  const date = (((d.getFullYear() - 1980) & 0x7f) << 9) | (((d.getMonth() + 1) & 0x0f) << 5) | (d.getDate() & 0x1f);
  return { time, date };
}

export interface ZipEntry {
  name: string;
  data: Buffer;
}

/** Builds a store-method (uncompressed) zip archive from in-memory entries. */
export function buildZip(entries: ZipEntry[], now: Date): Buffer {
  const { time, date } = dosDateTime(now);
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;
  for (const e of entries) {
    const nameBuf = Buffer.from(e.name, "utf8");
    const crc = crc32(e.data);
    const size = e.data.length;

    const lh = Buffer.alloc(30);
    lh.writeUInt32LE(0x04034b50, 0);
    lh.writeUInt16LE(20, 4); // version needed
    lh.writeUInt16LE(0x0800, 6); // UTF-8 name flag
    lh.writeUInt16LE(0, 8); // method: store
    lh.writeUInt16LE(time, 10);
    lh.writeUInt16LE(date, 12);
    lh.writeUInt32LE(crc, 14);
    lh.writeUInt32LE(size, 18);
    lh.writeUInt32LE(size, 22);
    lh.writeUInt16LE(nameBuf.length, 26);
    lh.writeUInt16LE(0, 28); // extra len
    locals.push(lh, nameBuf, e.data);

    const ch = Buffer.alloc(46);
    ch.writeUInt32LE(0x02014b50, 0);
    ch.writeUInt16LE(20, 4); // version made by
    ch.writeUInt16LE(20, 6); // version needed
    ch.writeUInt16LE(0x0800, 8);
    ch.writeUInt16LE(0, 10);
    ch.writeUInt16LE(time, 12);
    ch.writeUInt16LE(date, 14);
    ch.writeUInt32LE(crc, 16);
    ch.writeUInt32LE(size, 20);
    ch.writeUInt32LE(size, 24);
    ch.writeUInt16LE(nameBuf.length, 28);
    ch.writeUInt16LE(0, 30); // extra len
    ch.writeUInt16LE(0, 32); // comment len
    ch.writeUInt16LE(0, 34); // disk number
    ch.writeUInt16LE(0, 36); // internal attrs
    ch.writeUInt32LE(0, 38); // external attrs
    ch.writeUInt32LE(offset, 42); // local header offset
    centrals.push(ch, nameBuf);

    offset += lh.length + nameBuf.length + e.data.length;
  }
  const centralStart = offset;
  const centralBuf = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4); // disk
  eocd.writeUInt16LE(0, 6); // cd disk
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(centralStart, 16);
  eocd.writeUInt16LE(0, 20); // comment len
  return Buffer.concat([...locals, centralBuf, eocd]);
}
