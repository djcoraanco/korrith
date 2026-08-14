import { prisma } from "@/lib/prisma";
import type { CmsComponentKind } from "@/lib/agents/cms-scan";

/*
 * WPScan Vulnerability Database provider for cms-scan. It attaches REAL CVEs to the outdated WordPress
 * core / plugin / theme components cms-scan already detects outside-in, by querying the WPScan API for the
 * known vulnerabilities affecting a component version. Behind the existing injectable cms-scan fetchVulns
 * interface (real in prod, stub in tests), config-gated by WPSCAN_API_TOKEN (free tier from wpscan.com).
 *
 * HONEST (load-bearing): with no token this provider is absent, so cms-scan stays outdated-only /
 * honest-partial exactly as it is now, never a fabricated clean; a WPScan outage returns null so no CVE is
 * fabricated. SUBPROCESSOR (light/none): only PUBLIC CMS component identifiers (the slug and version) are
 * sent to WPScan, never a client name, domain or any other client data. Score-discipline: an attached CVE
 * carries its real severity through the existing cms-scan scoring; this provider moves no posture score.
 */

export const WPSCAN_DEFAULT_ENDPOINT = "https://wpscan.com/api/v3";
export const WPSCAN_DEFAULT_TIMEOUT_MS = 12_000;

// The fetchVulns shape cms-scan consumes: the CVE ids affecting a component version, [] when WPScan knows
// the component but reports none for that version, or null when no vuln DB ran (outage / not configured).
export type CmsVulnLookup = (kind: CmsComponentKind | "core", slug: string, version: string | null) => Promise<string[] | null>;

// Compare two dotted versions; true when a < b. Kept local so this module does not import cms-scan at
// runtime (a value cycle); the comparison is the standard numeric-segment one.
function versionLt(a: string, b: string): boolean {
  const pa = a.split(".").map((n) => parseInt(n, 10) || 0);
  const pb = b.split(".").map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const x = pa[i] ?? 0, y = pb[i] ?? 0;
    if (x !== y) return x < y;
  }
  return false;
}

// Normalise a WPScan CVE reference (often the bare "2021-24512") to a canonical "CVE-2021-24512". Returns
// null for anything that is not a CVE id.
function normalizeCve(ref: string): string | null {
  const s = ref.trim().toUpperCase();
  if (/^CVE-\d{4}-\d{4,7}$/.test(s)) return s;
  if (/^\d{4}-\d{4,7}$/.test(s)) return `CVE-${s}`;
  return null;
}

// Parse a WPScan component response into the CVE ids that affect the given component version. A
// vulnerability applies when the component version is below its fixed_in (or fixed_in is null/unfixed); a
// vulnerability with no recoverable version comparison is skipped (never a fabricated match). Returns null
// only when the payload is not parseable.
export function parseWpScanVulns(raw: string, componentVersion: string | null): string[] | null {
  let data: unknown;
  try { data = JSON.parse(raw); } catch { return null; }
  if (!data || typeof data !== "object") return null;
  // The response is keyed by the slug (plugin/theme) or version (core); take the first object value.
  const entry = Object.values(data as Record<string, unknown>).find((v) => v && typeof v === "object") as { vulnerabilities?: unknown[] } | undefined;
  const vulns = Array.isArray(entry?.vulnerabilities) ? entry!.vulnerabilities : [];
  const out = new Set<string>();
  for (const vRaw of vulns) {
    const v = vRaw as { fixed_in?: unknown; references?: { cve?: unknown } };
    if (componentVersion == null) continue; // cannot confirm the version is affected; never guess
    const fixedIn = typeof v.fixed_in === "string" && v.fixed_in.length ? v.fixed_in : null;
    const affected = fixedIn == null ? true : versionLt(componentVersion, fixedIn);
    if (!affected) continue;
    const cves = v.references?.cve;
    if (Array.isArray(cves)) for (const c of cves) { const id = normalizeCve(String(c)); if (id) out.add(id); }
  }
  return [...out];
}

// Build the real WPScan-backed fetchVulns. Only the public slug + version reach WPScan (the token rides
// the Authorization header). A 404 (WPScan does not know the component) is "no known vulns", not an
// outage; any other error or a timeout returns null (honest, no fabricated CVE).
export function makeWpScanVulnLookup(token: string, endpoint: string, timeoutMs: number): CmsVulnLookup {
  return async (kind, slug, version) => {
    if (kind === "core" && !version) return [];
    const path = kind === "core" ? `wordpresses/${(version ?? "").replace(/\./g, "")}` : kind === "plugin" ? `plugins/${encodeURIComponent(slug)}` : `themes/${encodeURIComponent(slug)}`;
    try {
      const res = await fetch(`${endpoint.replace(/\/+$/, "")}/${path}`, { headers: { authorization: `Token token=${token}`, accept: "application/json" }, signal: AbortSignal.timeout(timeoutMs) });
      if (res.status === 404) return []; // WPScan has no record of this component: no known CVE (not an outage)
      // A 429 (free daily quota exhausted) or any other non-ok status is an OUTAGE: return null so the
      // cache layer serves the last-known result honest-stale, never a fabricated empty/clean result.
      if (!res.ok) return null;
      return parseWpScanVulns(await res.text(), version);
    } catch {
      return null; // outage / timeout
    }
  };
}

/*
 * Quota-aware caching layer. The free WPScan tier has a small DAILY cap, and the vuln DB does not change
 * minute to minute, so each (component slug, version) lookup is cached with a daily TTL: repeated sweeps
 * reuse the cached result instead of re-querying, so a one-WordPress-site estate costs about one lookup per
 * component per day, not one per sweep.
 *
 * HONEST-STALE, NEVER A FABRICATED CLEAN (load-bearing): on a 429 (quota exhausted) or any outage the raw
 * lookup returns null; the cache then serves the LAST-KNOWN cached result WITH its as-of timestamp marked
 * "stale", or "unavailable" when there is no cached result. It NEVER returns a fresh empty/clean result on
 * an outage, so a quota-exhausted lookup can never read as "0 known-vulnerable".
 */
export type CmsVulnFreshness = "fresh" | "stale" | "unavailable";

// The rich result the caching layer produces: the CVEs, whether they are a fresh read, a stale cached read
// (served because a refresh failed), or unavailable (an outage with no prior cache), and the as-of time of
// the data. cms-scan surfaces this so an outage never reads as a fresh clean.
export type CmsVulnResult = { cves: string[]; freshness: CmsVulnFreshness; asOf: Date | null };
export type CmsVulnLookupRich = (kind: CmsComponentKind | "core", slug: string, version: string | null) => Promise<CmsVulnResult>;

export type WpScanCacheEntry = { cves: string[]; fetchedAt: Date };
// An injectable cache store (DB-backed in production, in-memory in tests), so the cache survives restarts
// and the daily cap is honoured across process lifetimes, while tests stay hermetic and deterministic.
export type WpScanCacheStore = {
  get: (key: string) => Promise<WpScanCacheEntry | null>;
  set: (key: string, entry: WpScanCacheEntry) => Promise<void>;
};

// A daily refresh is plenty: the WPScan DB does not change minute to minute.
export const WPSCAN_CACHE_TTL_MS = 24 * 3600_000;

export function vulnCacheKey(kind: CmsComponentKind | "core", slug: string, version: string | null): string {
  return `${kind}|${slug.toLowerCase()}|${version ?? ""}`;
}

// The production cache store: a small global (public-data) table keyed by (kind, slug, version). Stores
// only public component identifiers and CVE ids, never any client data.
export function dbWpScanCacheStore(): WpScanCacheStore {
  return {
    get: async (key) => {
      const row = await prisma.wpScanCache.findUnique({ where: { cacheKey: key }, select: { cves: true, fetchedAt: true } });
      return row ? { cves: row.cves, fetchedAt: row.fetchedAt } : null;
    },
    set: async (key, entry) => {
      await prisma.wpScanCache.upsert({
        where: { cacheKey: key },
        create: { cacheKey: key, cves: entry.cves, fetchedAt: entry.fetchedAt },
        update: { cves: entry.cves, fetchedAt: entry.fetchedAt },
      });
    },
  };
}

// An ephemeral in-memory store (for tests and for injected stubs that must not touch the shared cache).
export function inMemoryWpScanCacheStore(): WpScanCacheStore {
  const map = new Map<string, WpScanCacheEntry>();
  return {
    get: async (key) => map.get(key) ?? null,
    set: async (key, entry) => { map.set(key, entry); },
  };
}

// Wrap a raw (string[] | null) lookup with the quota-aware cache. Within the TTL the cached result is
// served and the raw lookup is NOT called. On a refresh, a successful read (including a 404 "known, no
// CVEs" empty array) updates the cache and reads fresh. On a 429/outage (raw returns null) the last-known
// cached result is served STALE with its as-of timestamp, or "unavailable" when there is no cache, never a
// fresh empty/clean result.
export function makeCachedVulnLookup(
  raw: CmsVulnLookup,
  store: WpScanCacheStore,
  opts: { ttlMs?: number; now?: () => Date } = {}
): CmsVulnLookupRich {
  const ttlMs = opts.ttlMs ?? WPSCAN_CACHE_TTL_MS;
  const clock = opts.now ?? (() => new Date());
  return async (kind, slug, version) => {
    const now = clock();
    const key = vulnCacheKey(kind, slug, version);
    const cached = await store.get(key);
    if (cached && now.getTime() - cached.fetchedAt.getTime() < ttlMs) {
      // Within the TTL: serve from cache, no API call (quota preserved).
      return { cves: cached.cves, freshness: "fresh", asOf: cached.fetchedAt };
    }
    const fresh = await raw(kind, slug, version);
    if (fresh != null) {
      await store.set(key, { cves: fresh, fetchedAt: now });
      return { cves: fresh, freshness: "fresh", asOf: now };
    }
    // 429 / outage: serve the last-known cached result honest-stale, or honest-unavailable. NEVER clean.
    if (cached) return { cves: cached.cves, freshness: "stale", asOf: cached.fetchedAt };
    return { cves: [], freshness: "unavailable", asOf: null };
  };
}

// Adapt a raw (string[] | null) lookup to the rich shape WITHOUT a persistent cache. Used for an injected
// test stub so it never touches the shared cache: a non-null read is fresh, a null read is unavailable
// (never a fresh clean), exactly mirroring the cache layer's no-prior-cache outage behaviour.
export function rawToRich(raw: CmsVulnLookup, now: () => Date = () => new Date()): CmsVulnLookupRich {
  return async (kind, slug, version) => {
    const r = await raw(kind, slug, version);
    return r != null ? { cves: r, freshness: "fresh", asOf: now() } : { cves: [], freshness: "unavailable", asOf: null };
  };
}

// Config-gated: enabled only when WPSCAN_API_TOKEN is set at the deploy boundary. When unset this returns
// null, so cms-scan's fetchVulns is absent and the capability stays outdated-only / honest-partial.
export function isWpScanConfigured(): boolean {
  return typeof process.env.WPSCAN_API_TOKEN === "string" && process.env.WPSCAN_API_TOKEN.trim().length > 0;
}
export function wpScanVulnLookupFromEnv(): CmsVulnLookup | null {
  if (!isWpScanConfigured()) return null;
  const token = process.env.WPSCAN_API_TOKEN!.trim();
  const endpoint = process.env.WPSCAN_ENDPOINT?.trim() || WPSCAN_DEFAULT_ENDPOINT;
  const timeoutMs = Number(process.env.WPSCAN_TIMEOUT_MS) > 0 ? Number(process.env.WPSCAN_TIMEOUT_MS) : WPSCAN_DEFAULT_TIMEOUT_MS;
  return makeWpScanVulnLookup(token, endpoint, timeoutMs);
}
