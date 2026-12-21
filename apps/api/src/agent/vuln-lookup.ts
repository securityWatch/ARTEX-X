import catalogJson from "./data/cisa-kev.json" with { type: "json" };

/** Bundled CISA KEV snapshot (catalog version in the JSON). The lookup is
 *  offline-first; no network call is made by the tool. */
export interface VulnIntel {
  cve_id: string;
  vendor: string;
  product: string;
  name: string;
  date_added: string;
  description: string;
  required_action: string;
  due_date: string;
  ransomware: string;
  notes: string;
}

interface RawVuln {
  cveID?: string;
  vendorProject?: string;
  product?: string;
  vulnerabilityName?: string;
  dateAdded?: string;
  shortDescription?: string;
  requiredAction?: string;
  dueDate?: string;
  knownRansomwareCampaignUse?: string;
  notes?: string;
}

const RAW = (catalogJson as { vulnerabilities?: RawVuln[] }).vulnerabilities ?? [];
export const VULN_CATALOG_VERSION = String((catalogJson as { catalogVersion?: string }).catalogVersion ?? "");

const CATALOG: VulnIntel[] = RAW.map((v) => ({
  cve_id: v.cveID ?? "",
  vendor: v.vendorProject ?? "",
  product: v.product ?? "",
  name: v.vulnerabilityName ?? "",
  date_added: v.dateAdded ?? "",
  description: v.shortDescription ?? "",
  required_action: v.requiredAction ?? "",
  due_date: v.dueDate ?? "",
  ransomware: v.knownRansomwareCampaignUse ?? "",
  notes: v.notes ?? "",
}));

function haystack(v: VulnIntel): string {
  return `${v.cve_id} ${v.vendor} ${v.product} ${v.name} ${v.description} ${v.notes}`.toLowerCase();
}

export function searchVulnIntel(query: string, limit = 10): VulnIntel[] {
  const q = query.trim().toLowerCase();
  const max = Math.min(50, Math.max(1, Math.trunc(limit)));
  if (!q) {
    return CATALOG.slice()
      .sort((a, b) => b.date_added.localeCompare(a.date_added))
      .slice(0, max);
  }
  const tokens = q.split(/\s+/).filter(Boolean);
  const scored: Array<{ v: VulnIntel; score: number }> = [];
  for (const v of CATALOG) {
    const h = haystack(v);
    let score = 0;
    if (v.cve_id.toLowerCase() === q) score += 1000;
    else if (v.cve_id.toLowerCase().includes(q)) score += 400;
    if (v.vendor.toLowerCase() === q) score += 200;
    if (v.product.toLowerCase().includes(q)) score += 100;
    if (v.name.toLowerCase().includes(q)) score += 80;
    if (h.includes(q)) score += 50;
    if (tokens.every((t) => h.includes(t))) score += 20;
    let tokenHits = 0;
    for (const t of tokens) if (h.includes(t)) tokenHits += 1;
    score += tokenHits * 5;
    if (score > 0) scored.push({ v, score });
  }
  scored.sort((a, b) => b.score - a.score || b.v.date_added.localeCompare(a.v.date_added));
  return scored.slice(0, max).map((x) => x.v);
}
