// Deliverable Markdown report from a task's exploration graph: confirmed
// findings (with severity/summary/PoC) plus a per-type asset rollup. Ported from
// report/report.go so GET /api/report renders byte-for-byte the same document.

export interface ReportFinding {
  payload: Record<string, unknown>;
}

export interface ReportInput {
  title: string;
  goal: string;
  generatedAt: Date;
  assetCounts: Record<string, number>;
  findings: ReportFinding[];
}

interface FindingView {
  vulnClass: string;
  name: string;
  severity: string;
  summary: string;
  poc: string;
}

function str(v: unknown): string {
  return typeof v === "string" ? v : "";
}

function parseFinding(n: ReportFinding): FindingView {
  const p = n.payload ?? {};
  const evidence = p.evidence && typeof p.evidence === "object" ? (p.evidence as Record<string, unknown>) : {};
  return {
    vulnClass: str(p.vulnclass),
    name: str(p.name),
    severity: str(p.severity),
    summary: str(p.summary),
    poc: str(evidence.poc),
  };
}

// Missing severities rank as 0 (matching Go's map zero value); "" is last.
const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, "": 4 };
function sevRank(sev: string): number {
  return Object.prototype.hasOwnProperty.call(SEV_RANK, sev) ? SEV_RANK[sev]! : 0;
}

/** nz returns d when s is empty/whitespace (mirrors report.nz). */
function nz(s: string, d: string): string {
  return s.trim() === "" ? d : s;
}

// Mirrors Go's time.Format("2006-01-02 15:04:05") in local time.
function fmtLocal(d: Date): string {
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

/** Renders the deliverable Markdown report (mirrors report.Markdown). */
export function renderReport(input: ReportInput): string {
  const out: string[] = [];
  out.push(`# 渗透测试报告 — ${nz(input.title, "未命名任务")}`, "");
  out.push(`- **任务目标**：${nz(input.goal, "（未指定）")}`);
  out.push(`- **生成时间**：${fmtLocal(input.generatedAt)}`, "");

  // summary
  out.push("## 摘要", "");
  out.push(`- 确认发现：**${input.findings.length}** 个`);
  const types = Object.keys(input.assetCounts).sort();
  const parts = types.map((t) => `${t} ${input.assetCounts[t]!}`);
  out.push(`- 资产：${parts.join("、")}`, "");

  // findings
  out.push("## 发现", "");
  if (input.findings.length === 0) {
    out.push("_本次未确认漏洞。_", "");
  } else {
    const views = input.findings.map(parseFinding);
    // Stable sort by severity rank (critical first).
    views.sort((a, b) => sevRank(a.severity) - sevRank(b.severity));
    views.forEach((f, i) => {
      out.push(`### ${i + 1}. [${nz(f.severity, "info").toUpperCase()}] ${nz(f.name, nz(f.vulnClass, "未分类"))}`, "");
      out.push(nz(f.summary, ""), "");
      if (f.poc !== "") {
        out.push("**PoC / 证据：**", "", "```", f.poc, "```", "");
      }
    });
  }

  return out.join("\n");
}
