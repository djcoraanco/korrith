import type { Prisma, Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordEvent } from "@/lib/events";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import type { CmsEvidence } from "@/lib/finding-evidence-schema";
import { enrichCveFindings, kevEpssBadge, isCveId, type EnrichmentResult } from "@/lib/agents/kev-epss";
import { wpScanVulnLookupFromEnv, makeCachedVulnLookup, rawToRich, dbWpScanCacheStore, type CmsVulnLookupRich, type CmsVulnFreshness } from "@/lib/agents/wpscan";
import type { ActiveScope } from "@/lib/profile";

/*
 * cms-scan: outside-in detection of an outdated or known-vulnerable CMS (starting with
 * WordPress) on a client's own domains. Unlike the estate-only Layer 2 capabilities, this
 * is OUTSIDE-IN: it reads only what a public client can see (the homepage HTML, a few
 * public paths), so it runs LIVE for a client domain where a CMS is detected, and the
 * findings are scoped to the client's own site (entityType "site"), client-visible.
 *
 * What it reads, honestly partial:
 *   - the CMS fingerprint (WordPress generator meta, /wp-content, /wp-includes, /wp-json);
 *   - the core version from the generator meta;
 *   - the plugins and themes that leave OUTSIDE-IN traces (asset paths under
 *     /wp-content/plugins/<slug>/ and /wp-content/themes/<slug>/, with a ?ver= when the
 *     site exposes it). This is explicitly a PARTIAL enumeration, not a complete
 *     inventory; the full inventory arrives later with the installable host agent.
 *
 * Outdated is flagged by comparing the detected version against the upstream latest
 * (WordPress.org). Known-vulnerable is flagged against a vuln database, which is
 * configurable via an optional env (WPSCAN_API_TOKEN); when it is absent the capability
 * degrades honestly (it still reports outdated via version comparison, and reports known
 * CVEs only when the vuln DB is available). Any resulting CVEs flow through the KEV/EPSS
 * prioritization (Part A).
 *
 * Honest states: no CMS detected reads "not applicable" (never a fake finding or fake
 * clean); a domain that could not be fetched reads "unavailable"; partial enumeration is
 * labelled as such. PII-free: only versions and public slugs, never user data.
 *
 * Every feed fails gracefully to honest-unavailable and is injectable, so tests use
 * fixtures, never the live network, and the gate never requires the feed.
 */

export const CMS_SCAN_AGENT = "cms-scan";

export type CmsKind = "wordpress";
export type CmsComponentKind = "plugin" | "theme";
export type CmsSiteStatus = "detected" | "not-applicable" | "unavailable";

export type CmsComponent = {
  kind: CmsComponentKind;
  slug: string;
  version: string | null; // null when the site does not expose the version
  latest: string | null; // null when the upstream latest could not be read
  outdated: boolean;
  cves: string[]; // known CVEs (only when the vuln DB is available)
};

export type CmsSiteResult = {
  siteId: string;
  domain: string;
  status: CmsSiteStatus;
  cms: CmsKind | null;
  coreVersion: string | null;
  coreLatest: string | null;
  coreOutdated: boolean;
  components: CmsComponent[];
  partial: boolean; // outside-in enumeration is partial, never a complete inventory
  vulnDbAvailable: boolean; // a configured vuln DB was queried (else outdated-only)
  // The vuln-DB freshness for this scan: "none" when no vuln DB is configured (outdated-only); "fresh"
  // when the lookups were a live/within-TTL read; "stale" when a 429/outage served the last-known cached
  // result (vulnDbAsOf carries its as-of time); "unavailable" when an outage had no cached result. A
  // "stale" or "unavailable" status means the known-vulnerable count is NOT a fresh clean: never read 0 as
  // "no known vulnerabilities" when the DB could not be freshly consulted.
  vulnDbStatus: "none" | CmsVulnFreshness;
  vulnDbAsOf: Date | null;
  error: string | null;
};

// Aggregate the per-component vuln-DB freshness into one honest site status: the worst freshness governs
// (unavailable beats stale beats fresh), and the as-of is the oldest cached read among them.
function aggregateFreshness(results: { freshness: CmsVulnFreshness; asOf: Date | null }[]): { status: CmsVulnFreshness; asOf: Date | null } {
  if (results.length === 0) return { status: "fresh", asOf: null };
  let status: CmsVulnFreshness = "fresh";
  let asOf: Date | null = null;
  for (const r of results) {
    if (r.freshness === "unavailable") status = "unavailable";
    else if (r.freshness === "stale" && status !== "unavailable") status = "stale";
    if (r.asOf && (asOf == null || r.asOf.getTime() < asOf.getTime())) asOf = r.asOf;
  }
  return { status, asOf };
}

type Json = Record<string, unknown>;
function str(v: unknown): string | null {
  return typeof v === "string" && v.trim() ? v.trim() : null;
}

// Compare two dotted versions numerically: -1 if a < b, 0 if equal, 1 if a > b. A
// non-numeric tail is ignored. Pure and exported for testing.
export function compareVersions(a: string, b: string): number {
  const pa = a.split(/[.+-]/).map((x) => parseInt(x, 10));
  const pb = b.split(/[.+-]/).map((x) => parseInt(x, 10));
  const n = Math.max(pa.length, pb.length);
  for (let i = 0; i < n; i++) {
    const x = Number.isFinite(pa[i]) ? pa[i] : 0;
    const y = Number.isFinite(pb[i]) ? pb[i] : 0;
    if (x !== y) return x < y ? -1 : 1;
  }
  return 0;
}

// True when `version` is behind `latest` (both dotted versions). False when either is
// missing (we never guess outdated without a real comparison).
export function isOutdated(version: string | null, latest: string | null): boolean {
  if (!version || !latest) return false;
  return compareVersions(version, latest) < 0;
}

// Fingerprint a homepage for WordPress and the outside-in traces. Pure and exported for
// testing. Detection signals: a WordPress generator meta, or asset/REST traces
// (/wp-content, /wp-includes, /wp-json). The core version is read from the generator
// meta. Plugins and themes are read from asset paths under /wp-content/(plugins|themes)/,
// with a version from a ?ver= query when the site exposes it.
export function fingerprintWordPress(html: string): {
  isWordPress: boolean;
  coreVersion: string | null;
  plugins: { slug: string; version: string | null }[];
  themes: { slug: string; version: string | null }[];
} {
  const h = html || "";
  const gen = /<meta[^>]+name=["']generator["'][^>]+content=["']WordPress\s*([0-9][0-9.]*)?["']/i.exec(h);
  const hasTraces = /\/wp-content\//i.test(h) || /\/wp-includes\//i.test(h) || /\/wp-json\b/i.test(h);
  const isWordPress = gen != null || hasTraces;
  const coreVersion = gen && gen[1] ? gen[1] : null;

  const collect = (kind: "plugins" | "themes"): { slug: string; version: string | null }[] => {
    const re = new RegExp(`/wp-content/${kind}/([a-z0-9][a-z0-9._-]*)/[^"'\\s)]*?(?:\\?ver=([0-9][0-9.]*))?["'\\s)]`, "gi");
    const bySlug = new Map<string, string | null>();
    let m: RegExpExecArray | null;
    while ((m = re.exec(h)) != null) {
      const slug = m[1].toLowerCase();
      const version = m[2] || null;
      // Keep the first non-null version seen for a slug.
      if (!bySlug.has(slug) || (version && !bySlug.get(slug))) bySlug.set(slug, version);
    }
    return [...bySlug.entries()].map(([slug, version]) => ({ slug, version })).sort((a, b) => a.slug.localeCompare(b.slug));
  };

  return { isWordPress, coreVersion, plugins: collect("plugins"), themes: collect("themes") };
}

// ---- default outside-in fetchers (injectable; all fail gracefully to null) -----------

const FETCH_TIMEOUT_MS = 8000;

async function fetchUrlDefault(url: string): Promise<{ body: string | null; reason: string | null }> {
  try {
    const r = await fetch(url, { headers: { "user-agent": "Korrith-cms-scan/1.0 (read-only)" }, redirect: "follow", signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
    if (!r.ok) return { body: null, reason: `homepage returned HTTP ${r.status}` };
    return { body: await r.text(), reason: null };
  } catch (e) {
    return { body: null, reason: `homepage unreachable: ${e instanceof Error ? e.message.replace(/\s+/g, " ").trim() : "network error"}` };
  }
}

// WordPress.org latest core version (the stable offer). Returns null on any failure.
async function fetchCoreLatestDefault(): Promise<string | null> {
  try {
    const r = await fetch("https://api.wordpress.org/core/version-check/1.7/", { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
    if (!r.ok) return null;
    const d = (await r.json()) as Json;
    const offers = Array.isArray(d.offers) ? d.offers : [];
    for (const o of offers) {
      const v = o && typeof o === "object" ? str((o as Json).version) : null;
      if (v) return v;
    }
    return null;
  } catch {
    return null;
  }
}

// WordPress.org latest version for a plugin or theme slug. Returns null on any failure
// (including a 404 for a slug not in the directory). One request per unique slug, never
// per CVE.
async function fetchComponentLatestDefault(kind: CmsComponentKind, slug: string): Promise<string | null> {
  try {
    const url = kind === "plugin"
      ? `https://api.wordpress.org/plugins/info/1.0/${encodeURIComponent(slug)}.json`
      : `https://api.wordpress.org/themes/info/1.1/?action=theme_information&request[slug]=${encodeURIComponent(slug)}`;
    const r = await fetch(url, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS) });
    if (!r.ok) return null;
    const d = (await r.json()) as Json;
    return str(d.version);
  } catch {
    return null;
  }
}

export type CmsScanOpts = {
  fetchUrl?: (url: string) => Promise<{ body: string | null; reason: string | null }>;
  fetchCoreLatest?: () => Promise<string | null>;
  fetchComponentLatest?: (kind: CmsComponentKind, slug: string) => Promise<string | null>;
  // The known-vuln DB: returns the CVE ids affecting a component version, or null when no
  // vuln DB is configured (degrade honestly: outdated-only). The default reads the
  // optional WPSCAN_API_TOKEN; when unset it returns null (no vuln DB).
  fetchVulns?: ((kind: CmsComponentKind | "core", slug: string, version: string | null) => Promise<string[] | null>) | null;
  fetchKev?: () => Promise<{ raw: string | null; reason: string | null }>;
  fetchEpss?: (cveIds: string[]) => Promise<{ raw: string | null; reason: string | null }>;
};

// The default vuln-DB lookup: the real WPScan Vulnerability Database provider when WPSCAN_API_TOKEN is set
// at the deploy boundary, else null. Without the token the capability degrades honestly to outdated-only
// (no known-CVE reporting), never a fabricated clean. Only public component slugs and versions are sent to
// WPScan, never client data. The real provider is wrapped in the quota-aware daily cache so repeated
// sweeps reuse the cached result (preserving the free daily quota) and a 429/outage reads honest-stale.
function defaultRichVulnLookup(): CmsVulnLookupRich | null {
  const raw = wpScanVulnLookupFromEnv();
  return raw ? makeCachedVulnLookup(raw, dbWpScanCacheStore()) : null;
}

// Scan one site's domain outside-in. Records a per-site cms.scanned event and per-site
// findings (entityType "site", so a client sees its own). Returns the result.
export async function runCmsScanForSite(
  orgId: string,
  site: { siteId: string; domain: string },
  opts: CmsScanOpts = {}
): Promise<CmsSiteResult> {
  const fetchUrl = opts.fetchUrl ?? fetchUrlDefault;
  const fetchCoreLatest = opts.fetchCoreLatest ?? fetchCoreLatestDefault;
  const fetchComponentLatest = opts.fetchComponentLatest ?? fetchComponentLatestDefault;
  // Resolve the vuln-DB lookup to the RICH (freshness-aware) shape. An injected raw stub is adapted
  // without touching the shared cache (so a test stays hermetic); the production default is the real
  // WPScan provider wrapped in the quota-aware daily cache. null when no vuln DB is configured.
  const richVulns: CmsVulnLookupRich | null =
    opts.fetchVulns !== undefined
      ? (opts.fetchVulns ? rawToRich(opts.fetchVulns) : null)
      : defaultRichVulnLookup();
  const vulnDbAvailable = richVulns != null;

  const base = `https://${site.domain.replace(/^https?:\/\//, "").replace(/\/$/, "")}/`;
  const home = await fetchUrl(base);
  if (home.body == null) {
    const result: CmsSiteResult = { siteId: site.siteId, domain: site.domain, status: "unavailable", cms: null, coreVersion: null, coreLatest: null, coreOutdated: false, components: [], partial: true, vulnDbAvailable, vulnDbStatus: vulnDbAvailable ? "fresh" : "none", vulnDbAsOf: null, error: home.reason ?? "the site could not be fetched" };
    await recordCmsSiteResult(orgId, result, null);
    return result;
  }

  const fp = fingerprintWordPress(home.body);
  if (!fp.isWordPress) {
    const result: CmsSiteResult = { siteId: site.siteId, domain: site.domain, status: "not-applicable", cms: null, coreVersion: null, coreLatest: null, coreOutdated: false, components: [], partial: true, vulnDbAvailable, vulnDbStatus: vulnDbAvailable ? "fresh" : "none", vulnDbAsOf: null, error: null };
    await recordCmsSiteResult(orgId, result, null);
    return result;
  }

  // Core: compare against the upstream latest (one fetch).
  const coreLatest = await fetchCoreLatest();
  const coreOutdated = isOutdated(fp.coreVersion, coreLatest);

  // Components: one upstream-latest fetch per UNIQUE slug (cached here), never per CVE. Each vuln-DB lookup
  // carries its freshness (fresh / stale / unavailable), aggregated below so an outage never reads clean.
  const vulnFreshness: { freshness: CmsVulnFreshness; asOf: Date | null }[] = [];
  const components: CmsComponent[] = [];
  const all: { kind: CmsComponentKind; slug: string; version: string | null }[] = [
    ...fp.plugins.map((p) => ({ kind: "plugin" as const, slug: p.slug, version: p.version })),
    ...fp.themes.map((t) => ({ kind: "theme" as const, slug: t.slug, version: t.version })),
  ];
  for (const c of all) {
    const latest = await fetchComponentLatest(c.kind, c.slug);
    let cves: string[] = [];
    if (richVulns) {
      const r = await richVulns(c.kind, c.slug, c.version);
      cves = r.cves.filter(isCveId);
      vulnFreshness.push({ freshness: r.freshness, asOf: r.asOf });
    }
    components.push({ kind: c.kind, slug: c.slug, version: c.version, latest, outdated: isOutdated(c.version, latest), cves });
  }
  // Core CVEs too, when a vuln DB is available.
  let coreCves: string[] = [];
  if (richVulns && fp.coreVersion) {
    const r = await richVulns("core", "wordpress", fp.coreVersion);
    coreCves = r.cves.filter(isCveId);
    vulnFreshness.push({ freshness: r.freshness, asOf: r.asOf });
  }
  // Aggregate the vuln-DB freshness: "none" when there is no vuln DB at all, else the worst freshness across
  // the component/core lookups (so a stale or unavailable read is surfaced, never read as a fresh clean).
  const agg = aggregateFreshness(vulnFreshness);
  const vulnDbStatus: CmsSiteResult["vulnDbStatus"] = !vulnDbAvailable ? "none" : agg.status;
  const vulnDbAsOf = vulnDbStatus === "stale" ? agg.asOf : null;

  // KEV/EPSS enrichment of any CVEs, cached once for the whole CVE set.
  const cveIds = [...new Set([...coreCves, ...components.flatMap((c) => c.cves)])];
  const enrichment = await enrichCveFindings(cveIds, { fetchKev: opts.fetchKev, fetchEpss: opts.fetchEpss });

  const result: CmsSiteResult = {
    siteId: site.siteId,
    domain: site.domain,
    status: "detected",
    cms: "wordpress",
    coreVersion: fp.coreVersion,
    coreLatest,
    coreOutdated,
    components,
    partial: true,
    vulnDbAvailable,
    vulnDbStatus,
    vulnDbAsOf,
    error: null,
  };
  await recordCmsSiteResult(orgId, result, { coreCves, enrichment });
  return result;
}

const clean = (s: string) => s.replace(/\s*[—–]\s*/g, " - ").replace(/\s{2,}/g, " ").trim();

// Build the capability findings from a CmsSiteResult. Pure and exported so the exact text AND
// the structured evidence are unit-testable without a live scan (Stage 1/2 pattern). S4 Stage 3:
// each cms-facts finding shape (core-outdated, component-with-CVEs, component-outdated)
// ALSO-writes its CmsComponent/core facts as CmsEvidence (a superset of what the S2 cms
// extractor parses). The title/recommendation text is UNCHANGED (byte-for-byte). The
// availability findings (scan-unavailable, stale/unavailable vuln DB) are coverage findings,
// not cms-facts findings, so they carry no evidence and keep the text fallback. A finding with
// no CVEs carries cves: [] (honest-empty, never invented).
export function buildCmsFindingInputs(r: CmsSiteResult, enrichment?: EnrichmentResult): CapabilityFindingInput[] {
  const inputs: CapabilityFindingInput[] = [];
  const enr = enrichment;
  const badgeFor = (cve: string): string => (enr ? ` Exploitation context: ${kevEpssBadge(enr.byId[cve.toUpperCase()], enr.epssAvailable)}.` : "");
  const asJson = (e: CmsEvidence) => e as unknown as Prisma.InputJsonValue;

  if (r.status === "unavailable") {
    inputs.push({
      title: clean(`CMS scan unavailable for ${r.domain}`).slice(0, 200),
      severity: "low",
      recommendation: clean(`The CMS could not be assessed outside-in for ${r.domain}: ${r.error ?? "the site could not be fetched"}. No CMS posture is asserted (no clean bill implied). Re-run when the site is reachable.`),
    });
  } else if (r.status === "detected") {
    if (r.coreOutdated) {
      inputs.push({
        title: clean(`WordPress core outdated on ${r.domain} (${r.coreVersion}, latest ${r.coreLatest})`).slice(0, 200),
        severity: "medium",
        recommendation: clean(`The WordPress core on ${r.domain} is version ${r.coreVersion}; the upstream latest is ${r.coreLatest}. Update the core to the latest release. This is an outside-in version comparison, a partial view; the full inventory arrives with the host agent. Control mapping: CIS Control 7 (Continuous Vulnerability Management), NIST SP 800-53 SI-2, ISO 27001 A.8.8.`),
        evidence: asJson({ type: "cms", kind: "core", slug: r.cms ?? "wordpress", version: r.coreVersion, latest: r.coreLatest, outdated: true, cves: [] }),
      });
    }
    for (const c of r.components) {
      if (c.cves.length) {
        inputs.push({
          title: clean(`${c.kind} ${c.slug} ${c.version ?? ""} has known vulnerabilities on ${r.domain}`).slice(0, 200),
          severity: (r.vulnDbAvailable ? "high" : "medium") as Severity,
          recommendation: clean(`The ${c.kind} ${c.slug}${c.version ? ` ${c.version}` : ""} on ${r.domain} has known vulnerabilities: ${c.cves.slice(0, 6).join(", ")}.${c.cves[0] ? badgeFor(c.cves[0]) : ""} Update ${c.slug}${c.latest ? ` to ${c.latest}` : " to the latest release"}, then re-scan. Outside-in and partial. Control mapping: CIS Control 7, NIST SP 800-53 SI-2.`),
          evidence: asJson({ type: "cms", kind: c.kind, slug: c.slug, version: c.version, latest: c.latest, outdated: c.outdated, cves: c.cves }),
        });
      } else if (c.outdated) {
        inputs.push({
          title: clean(`${c.kind} ${c.slug} outdated on ${r.domain} (${c.version}, latest ${c.latest})`).slice(0, 200),
          severity: "low",
          recommendation: clean(`The ${c.kind} ${c.slug} on ${r.domain} is version ${c.version}; the upstream latest is ${c.latest}. Update it and re-scan. ${r.vulnDbAvailable ? "" : "No vuln database is configured, so only the outdated status is reported, not known CVEs. "}Outside-in and partial. Control mapping: CIS Control 7, NIST SP 800-53 SI-2.`),
          evidence: asJson({ type: "cms", kind: c.kind, slug: c.slug, version: c.version, latest: c.latest, outdated: true, cves: c.cves }),
        });
      }
    }
    // The vuln DB could not be FRESHLY consulted (quota exhausted / outage): surface an honest coverage
    // note so a 0-known-vulnerable readout is never mistaken for a fresh clean. Stale serves the last-known
    // result with its as-of; unavailable has no cached result at all. Never a fabricated clean.
    if (r.vulnDbStatus === "stale") {
      inputs.push({
        title: clean(`Known-vulnerability data is stale for ${r.domain}`).slice(0, 200),
        severity: "low",
        recommendation: clean(`The WordPress vulnerability database (WPScan) could not be freshly queried for ${r.domain} (the daily quota is exhausted or it was unavailable), so the known-vulnerability picture is the last-known result as of ${r.vulnDbAsOf ? r.vulnDbAsOf.toISOString().slice(0, 10) : "an earlier scan"}. This is NOT a fresh clean: any CVEs shown are last-known and new ones may not yet be reflected. It refreshes automatically on the next daily cycle.`),
      });
    } else if (r.vulnDbStatus === "unavailable") {
      inputs.push({
        title: clean(`Known-vulnerability data unavailable for ${r.domain}`).slice(0, 200),
        severity: "low",
        recommendation: clean(`The WordPress vulnerability database (WPScan) could not be queried for ${r.domain} (the daily quota is exhausted or it was unavailable) and there is no cached result, so no known-vulnerability assessment is asserted for this scan (no clean bill implied). The outdated-component status above still stands. It refreshes automatically on the next daily cycle.`),
      });
    }
    // A detected CMS that is fully current is genuinely clean for what was scanned (no
    // finding), but the partial-enumeration caveat is carried in the event/readout.
  }
  // A "not-applicable" site raises NO finding (no CMS to assess), never a fake clean.
  return inputs;
}

// Record the per-site cms.scanned event and the per-site findings. Findings are
// client-visible (entityType "site"), reconciled through the Layer 2 verification loop.
async function recordCmsSiteResult(
  orgId: string,
  r: CmsSiteResult,
  extra: { coreCves: string[]; enrichment: EnrichmentResult } | null
): Promise<void> {
  const ev = await recordEvent({
    orgId,
    source: CMS_SCAN_AGENT,
    type: "cms.scanned",
    severity: "info",
    entityType: "site",
    entityId: r.siteId,
    payload: {
      status: r.status,
      domain: r.domain,
      cms: r.cms,
      coreVersion: r.coreVersion,
      coreLatest: r.coreLatest,
      coreOutdated: r.coreOutdated,
      components: r.components.slice(0, 60),
      partial: r.partial,
      vulnDbAvailable: r.vulnDbAvailable,
      // The vuln-DB freshness (honest-stale, never a fabricated fresh clean) and its as-of time.
      vulnDbStatus: r.vulnDbStatus,
      vulnDbAsOf: r.vulnDbAsOf ? r.vulnDbAsOf.toISOString() : null,
      error: r.status === "unavailable" ? r.error : null,
      outdatedCount: (r.coreOutdated ? 1 : 0) + r.components.filter((c) => c.outdated).length,
      vulnCount: (extra?.coreCves.length ?? 0) + r.components.reduce((n, c) => n + c.cves.length, 0),
    },
  });

  const inputs = buildCmsFindingInputs(r, extra?.enrichment);

  await reconcileCapabilityFindings(
    orgId,
    { sourceAgent: CMS_SCAN_AGENT, entityType: "site", entityId: r.siteId },
    { scanRan: r.status !== "unavailable", findings: inputs, scanEventId: ev.id }
  );
}

// Scan every in-scope domain outside-in (used by the sweep). With a clientId, only that
// client's domains; otherwise the whole org. Best effort per site, never breaks the sweep.
export async function runCmsScan(orgId: string, opts: CmsScanOpts & { clientId?: string } = {}): Promise<CmsSiteResult[]> {
  const sites = await prisma.site.findMany({ where: { orgId, domain: { isNot: null }, ...(opts.clientId ? { clientId: opts.clientId } : {}) }, include: { domain: true } });
  const out: CmsSiteResult[] = [];
  for (const s of sites) {
    if (!s.domain) continue;
    try {
      out.push(await runCmsScanForSite(orgId, { siteId: s.id, domain: s.domain.name }, opts));
    } catch {
      // never let one site break the sweep
    }
  }
  return out;
}

// ---- scope read-back ---------------------------------------------------------

export type CmsScopeState = {
  // "live" when a CMS was detected on at least one in-scope domain; "not-applicable" when
  // sites were scanned but no CMS was found; "unavailable" when no in-scope domain could
  // be fetched; "available" when no scan has run yet for this scope.
  state: "live" | "not-applicable" | "unavailable" | "available";
  sitesScanned: number;
  detectedCount: number;
  outdatedCount: number;
  vulnCount: number;
  vulnDbAvailable: boolean;
  // The aggregate vuln-DB freshness across the scope's detected sites: "none" (no vuln DB configured),
  // "fresh", "stale" (a 429/outage served the last-known cached result; vulnDbAsOf carries its as-of) or
  // "unavailable". When stale/unavailable the vulnCount is NOT a fresh clean and must read honestly.
  vulnDbStatus: "none" | CmsVulnFreshness;
  vulnDbAsOf: Date | null;
  sites: { domain: string; status: CmsSiteStatus; cms: CmsKind | null; coreVersion: string | null; coreLatest: string | null; coreOutdated: boolean; outdated: number; vulns: number; partial: boolean }[];
};

export async function cmsScanForScope(orgId: string, scope: ActiveScope): Promise<CmsScopeState> {
  const sites = await prisma.site.findMany({
    where: { orgId, domain: { isNot: null }, ...(scope.kind === "client" ? { clientId: scope.clientId } : {}) },
    select: { id: true },
  });
  const siteIds = sites.map((s) => s.id);
  if (siteIds.length === 0) {
    return { state: "available", sitesScanned: 0, detectedCount: 0, outdatedCount: 0, vulnCount: 0, vulnDbAvailable: false, vulnDbStatus: "none", vulnDbAsOf: null, sites: [] };
  }
  // The latest cms.scanned event per in-scope site.
  const events = await prisma.event.findMany({
    where: { orgId, source: CMS_SCAN_AGENT, type: "cms.scanned", entityType: "site", entityId: { in: siteIds } },
    orderBy: { createdAt: "desc" },
  });
  const latest = new Map<string, (typeof events)[number]>();
  for (const e of events) if (!latest.has(e.entityId)) latest.set(e.entityId, e);
  if (latest.size === 0) {
    return { state: "available", sitesScanned: 0, detectedCount: 0, outdatedCount: 0, vulnCount: 0, vulnDbAvailable: false, vulnDbStatus: "none", vulnDbAsOf: null, sites: [] };
  }

  const rows: CmsScopeState["sites"] = [];
  let detectedCount = 0;
  let outdatedCount = 0;
  let vulnCount = 0;
  let unavailableCount = 0;
  let vulnDbAvailable = false;
  const freshnessRows: { freshness: CmsVulnFreshness; asOf: Date | null }[] = [];
  for (const ev of latest.values()) {
    const p = (ev.payload ?? {}) as Json;
    const status = (p.status === "detected" || p.status === "not-applicable" || p.status === "unavailable" ? p.status : "unavailable") as CmsSiteStatus;
    if (status === "detected") detectedCount++;
    if (status === "unavailable") unavailableCount++;
    const od = typeof p.outdatedCount === "number" ? p.outdatedCount : 0;
    const vc = typeof p.vulnCount === "number" ? p.vulnCount : 0;
    outdatedCount += od;
    vulnCount += vc;
    if (p.vulnDbAvailable === true) vulnDbAvailable = true;
    // Carry each detected site's vuln-DB freshness so the scope reads honest-stale, never a fresh clean.
    if (status === "detected" && (p.vulnDbStatus === "fresh" || p.vulnDbStatus === "stale" || p.vulnDbStatus === "unavailable")) {
      freshnessRows.push({ freshness: p.vulnDbStatus, asOf: typeof p.vulnDbAsOf === "string" ? new Date(p.vulnDbAsOf) : null });
    }
    rows.push({
      domain: typeof p.domain === "string" ? p.domain : "",
      status,
      cms: p.cms === "wordpress" ? "wordpress" : null,
      coreVersion: typeof p.coreVersion === "string" ? p.coreVersion : null,
      coreLatest: typeof p.coreLatest === "string" ? p.coreLatest : null,
      coreOutdated: p.coreOutdated === true,
      outdated: od,
      vulns: vc,
      partial: p.partial !== false,
    });
  }

  const state: CmsScopeState["state"] =
    detectedCount > 0 ? "live" : unavailableCount === latest.size ? "unavailable" : "not-applicable";
  const agg = aggregateFreshness(freshnessRows);
  const vulnDbStatus: CmsScopeState["vulnDbStatus"] = !vulnDbAvailable ? "none" : agg.status;
  const vulnDbAsOf = vulnDbStatus === "stale" ? agg.asOf : null;
  return { state, sitesScanned: latest.size, detectedCount, outdatedCount, vulnCount, vulnDbAvailable, vulnDbStatus, vulnDbAsOf, sites: rows.sort((a, b) => a.domain.localeCompare(b.domain)) };
}
