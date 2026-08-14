import type { Severity } from "@prisma/client";

import type { ReachabilityLabel } from "@/lib/agents/reachability";

/*
 * KEV + EPSS prioritization. Enriches the existing vuln-scan/SCA CVE findings with two
 * free, deterministic public feeds, each fetched ONCE per sweep (never per CVE in a
 * loop):
 *   - the CISA Known Exploited Vulnerabilities (KEV) catalog: is this CVE exploited in
 *     the wild;
 *   - FIRST.org EPSS: the exploit-prediction probability and percentile for the CVE.
 *
 * Honesty rules, load-bearing:
 *   - Every feed fails gracefully to honest-unavailable with the real reason; the base
 *     CVE findings are left intact, never dropped.
 *   - A CVE absent from EPSS reads as "no EPSS data", never as zero risk.
 *   - Nothing is ever fabricated: when a feed is unreachable we do not invent a KEV flag
 *     or an EPSS score.
 *   - The default fetchers are injectable, so tests use fixtures, never the live network,
 *     and the gate never requires the feed.
 */

export type EpssScore = { probability: number; percentile: number };
export type CveEnrichment = { onKev: boolean; epss: EpssScore | null };

export type EnrichmentResult = {
  // CVE id (upper-case) -> enrichment. Only CVE-bearing ids are present.
  byId: Record<string, CveEnrichment>;
  // Was enrichment attempted at all (there was at least one CVE to enrich).
  attempted: boolean;
  // Feed availability for this sweep (only meaningful when attempted).
  kevAvailable: boolean;
  epssAvailable: boolean;
  kevReason: string | null; // the real reason when the KEV feed was unavailable
  epssReason: string | null; // the real reason when the EPSS feed was unavailable
  cveCount: number; // distinct CVE ids enriched (or that would be enriched)
  kevCount: number; // of those, how many are on the CISA KEV catalog
};

const CVE_RE = /^CVE-\d{4}-\d{3,}$/i;
export function isCveId(id: string): boolean {
  return CVE_RE.test((id || "").trim());
}

// Parse the CISA KEV catalog JSON into the set of exploited CVE ids (upper-case). The
// official feed is { vulnerabilities: [{ cveID, ... }] }. Returns null when the body is
// not the expected shape (so a bad/empty body reads unavailable, never an empty-but-clean
// "nothing is on KEV"). Pure and exported for testing.
export function parseKevCatalog(raw: string): Set<string> | null {
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    return null;
  }
  const d = data && typeof data === "object" && !Array.isArray(data) ? (data as Record<string, unknown>) : null;
  if (!d || !Array.isArray(d.vulnerabilities)) return null;
  const out = new Set<string>();
  for (const vRaw of d.vulnerabilities) {
    if (!vRaw || typeof vRaw !== "object") continue;
    const id = (vRaw as Record<string, unknown>).cveID;
    if (typeof id === "string" && isCveId(id)) out.add(id.toUpperCase());
  }
  return out;
}

// Parse the FIRST.org EPSS bulk query JSON (GET /data/v1/epss?cve=...). The response is
// { status, data: [{ cve, epss, percentile, date }] }. epss/percentile are strings.
// Returns null when the body is not the expected shape. Pure and exported for testing.
export function parseEpssResponse(raw: string): Map<string, EpssScore> | null {
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    return null;
  }
  const d = data && typeof data === "object" && !Array.isArray(data) ? (data as Record<string, unknown>) : null;
  if (!d || !Array.isArray(d.data)) return null;
  const out = new Map<string, EpssScore>();
  for (const rRaw of d.data) {
    if (!rRaw || typeof rRaw !== "object") continue;
    const r = rRaw as Record<string, unknown>;
    const cve = typeof r.cve === "string" ? r.cve.toUpperCase() : null;
    if (!cve || !isCveId(cve)) continue;
    const probability = Number(r.epss);
    const percentile = Number(r.percentile);
    if (!Number.isFinite(probability)) continue;
    out.set(cve, { probability, percentile: Number.isFinite(percentile) ? percentile : 0 });
  }
  return out;
}

// Parse the EPSS bulk CSV (epss_scores-current.csv: a header comment line, then a header
// row "cve,epss,percentile", then rows). An alternative to the JSON bulk query. Pure.
export function parseEpssCsv(raw: string): Map<string, EpssScore> | null {
  if (!raw || !/cve\s*,\s*epss/i.test(raw)) return null;
  const out = new Map<string, EpssScore>();
  for (const line of raw.split(/\r?\n/)) {
    if (!line || line.startsWith("#") || /^cve\s*,/i.test(line)) continue;
    const parts = line.split(",");
    if (parts.length < 3) continue;
    const cve = parts[0].trim().toUpperCase();
    if (!isCveId(cve)) continue;
    const probability = Number(parts[1]);
    const percentile = Number(parts[2]);
    if (!Number.isFinite(probability)) continue;
    out.set(cve, { probability, percentile: Number.isFinite(percentile) ? percentile : 0 });
  }
  return out.size > 0 ? out : null;
}

// The combined remediation-priority score (HIGHER is more urgent), so findings sort
// descending. It combines reachability (is the package even used), on-KEV (exploited in
// the wild, the dominant factor), the EPSS probability, and severity. Deterministic and
// pure, so a reachable + KEV-listed + high-EPSS CVE sorts to the very top.
const REACH_WEIGHT: Record<ReachabilityLabel, number> = {
  "direct, imported": 300,
  "present but not imported": 150,
  "transitive": 60,
  "reachability unknown": 0,
};
const SEV_WEIGHT: Record<Severity, number> = { critical: 40, high: 30, medium: 20, low: 10, info: 0 };
export function cvePriorityScore(opts: { reachability?: ReachabilityLabel; onKev: boolean; epss: EpssScore | null; severity: Severity }): number {
  const reach = opts.reachability ? REACH_WEIGHT[opts.reachability] : 0;
  const kev = opts.onKev ? 1000 : 0; // exploited in the wild dominates the ordering
  const epss = opts.epss ? Math.max(0, Math.min(1, opts.epss.probability)) * 100 : 0;
  return kev + reach + epss + SEV_WEIGHT[opts.severity];
}

// The honest badge text for a CVE, derived ONLY from real enrichment. No em dashes.
//   - on KEV: "on CISA KEV (exploited in the wild)"
//   - EPSS present: "EPSS 0.420 (87th percentile)"
//   - EPSS feed read but this CVE absent: "no EPSS data for this CVE"
//   - EPSS feed unavailable this sweep: "EPSS enrichment unavailable"
export function kevEpssBadge(enr: CveEnrichment | undefined, epssAvailable: boolean): string {
  const parts: string[] = [];
  if (enr?.onKev) parts.push("on CISA KEV (exploited in the wild)");
  if (enr?.epss) {
    const pct = Math.round((enr.epss.percentile || 0) * 100);
    parts.push(`EPSS ${enr.epss.probability.toFixed(3)} (${pct}th percentile)`);
  } else if (!epssAvailable) {
    parts.push("EPSS enrichment unavailable");
  } else {
    parts.push("no EPSS data for this CVE");
  }
  return parts.join("; ");
}

const FEED_TIMEOUT_MS = 8000;

// Default KEV fetcher: the official CISA KEV JSON. Never throws; returns null (and the
// real reason) when unreachable, so enrichment degrades to honest-unavailable.
async function fetchKevDefault(): Promise<{ raw: string | null; reason: string | null }> {
  const url = process.env.KEV_CATALOG_URL || "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
  try {
    const r = await fetch(url, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(FEED_TIMEOUT_MS) });
    if (!r.ok) return { raw: null, reason: `CISA KEV feed returned HTTP ${r.status}` };
    return { raw: await r.text(), reason: null };
  } catch (e) {
    return { raw: null, reason: `CISA KEV feed unreachable: ${e instanceof Error ? e.message.replace(/\s+/g, " ").trim() : "network error"}` };
  }
}

// Default EPSS fetcher: the FIRST.org bulk query by CVE list (one request for all CVEs).
// Never throws; returns null and the real reason when unreachable.
async function fetchEpssDefault(cveIds: string[]): Promise<{ raw: string | null; reason: string | null }> {
  const base = process.env.EPSS_API_URL || "https://api.first.org/data/v1/epss";
  try {
    const url = `${base}?cve=${encodeURIComponent(cveIds.join(","))}`;
    const r = await fetch(url, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(FEED_TIMEOUT_MS) });
    if (!r.ok) return { raw: null, reason: `EPSS feed returned HTTP ${r.status}` };
    return { raw: await r.text(), reason: null };
  } catch (e) {
    return { raw: null, reason: `EPSS feed unreachable: ${e instanceof Error ? e.message.replace(/\s+/g, " ").trim() : "network error"}` };
  }
}

// Enrich a list of CVE ids with KEV + EPSS. Each feed is fetched ONCE (cached for this
// call), never per CVE. Injectable fetchers so tests use fixtures, not the live network.
export async function enrichCveFindings(
  cveIds: string[],
  opts: {
    fetchKev?: () => Promise<{ raw: string | null; reason: string | null }>;
    fetchEpss?: (cveIds: string[]) => Promise<{ raw: string | null; reason: string | null }>;
  } = {}
): Promise<EnrichmentResult> {
  const ids = [...new Set(cveIds.map((c) => (c || "").trim().toUpperCase()).filter(isCveId))];
  if (ids.length === 0) {
    return { byId: {}, attempted: false, kevAvailable: false, epssAvailable: false, kevReason: null, epssReason: null, cveCount: 0, kevCount: 0 };
  }

  const fetchKev = opts.fetchKev ?? fetchKevDefault;
  const fetchEpss = opts.fetchEpss ?? fetchEpssDefault;

  // Both feeds fetched ONCE for the whole CVE set.
  const [kevRes, epssRes] = await Promise.all([fetchKev(), fetchEpss(ids)]);
  const kevSet = kevRes.raw != null ? parseKevCatalog(kevRes.raw) : null;
  const epssMap = epssRes.raw != null ? (parseEpssResponse(epssRes.raw) ?? parseEpssCsv(epssRes.raw)) : null;
  const kevAvailable = kevSet != null;
  const epssAvailable = epssMap != null;
  const kevReason = kevAvailable ? null : (kevRes.reason ?? "CISA KEV feed returned an unexpected body");
  const epssReason = epssAvailable ? null : (epssRes.reason ?? "EPSS feed returned an unexpected body");

  const byId: Record<string, CveEnrichment> = {};
  let kevCount = 0;
  for (const id of ids) {
    const onKev = kevAvailable ? kevSet!.has(id) : false;
    const epss = epssAvailable ? epssMap!.get(id) ?? null : null;
    if (onKev) kevCount++;
    byId[id] = { onKev, epss };
  }

  return { byId, attempted: true, kevAvailable, epssAvailable, kevReason, epssReason, cveCount: ids.length, kevCount };
}
