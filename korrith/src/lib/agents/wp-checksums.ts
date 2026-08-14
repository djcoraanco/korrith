/*
 * Host-compromise S1 -- the WordPress core-checksum proxy (server side). The file-integrity agent stays
 * SINGLE-DESTINATION (it only ever talks to Korrith); Korrith fetches the authoritative per-version core
 * checksums from api.wordpress.org on its behalf and caches them, so the agent never makes a direct WP.org
 * call and a whole fleet shares one cached fetch per (version, locale).
 *
 * HONESTY: a WP.org fetch failure, an unknown version, or a non-object / EMPTY checksum map returns
 * { ok: false } -- NEVER an empty checksum map as success. The agent routes an ok:false to UNAVAILABLE; an
 * empty map returned as ok would let the agent hash nothing, match nothing, and falsely report CLEAN.
 */

export type ChecksumResult = { ok: true; checksums: Record<string, string> } | { ok: false; reason: string };

type CacheEntry = { checksums: Record<string, string>; fetchedAt: number };

// Checksums are immutable per (version, locale), so a long TTL is safe; the cache only re-fetches after a
// cold start or expiry. In-memory (no migration): the endpoint is the only server change for S1.
const CHECKSUM_TTL_MS = 24 * 60 * 60 * 1000; // 24h
const moduleCache = new Map<string, CacheEntry>();

// A conservative version/locale shape so a caller cannot smuggle an arbitrary URL into the upstream fetch.
const VERSION_RE = /^[0-9]+(\.[0-9]+){1,3}$/;
const LOCALE_RE = /^[A-Za-z]{2,3}(_[A-Za-z0-9]{2,8})?$/;

export type ChecksumDeps = {
  fetchImpl?: typeof fetch;
  now?: () => number;
  cache?: Map<string, CacheEntry>;
};

// Fetch (and cache) the WordPress core checksums for a version + locale. Returns ok:false on any failure so
// the agent reports unavailable, never a fabricated clean. Pure of side effects beyond the injectable cache.
export async function wordpressCoreChecksums(version: string, locale: string, deps: ChecksumDeps = {}): Promise<ChecksumResult> {
  if (!VERSION_RE.test(version)) return { ok: false, reason: "invalid version" };
  if (!LOCALE_RE.test(locale)) return { ok: false, reason: "invalid locale" };
  const doFetch = deps.fetchImpl ?? fetch;
  const now = deps.now ?? Date.now;
  const cache = deps.cache ?? moduleCache;
  const key = `${version}::${locale}`;

  const hit = cache.get(key);
  if (hit && now() - hit.fetchedAt < CHECKSUM_TTL_MS) return { ok: true, checksums: hit.checksums };

  const url = `https://api.wordpress.org/core/checksums/1.0/?version=${encodeURIComponent(version)}&locale=${encodeURIComponent(locale)}`;
  let raw: unknown;
  try {
    const res = await doFetch(url, { signal: AbortSignal.timeout(8000) });
    if (!res.ok) return { ok: false, reason: `WordPress.org returned status ${res.status}` };
    raw = await res.json();
  } catch (e) {
    return { ok: false, reason: `WordPress.org checksums fetch failed: ${e instanceof Error ? e.message : "unreachable"}` };
  }

  const checksums = parseChecksums(raw, version);
  if (!checksums) return { ok: false, reason: "WordPress.org returned no checksums for this version (unknown version, or a malformed response)" };
  cache.set(key, { checksums, fetchedAt: now() });
  return { ok: true, checksums };
}

// The 1.0 endpoint returns { checksums: { "<path>": "<md5>", ... } }. Defensive: some responses nest the map
// under the version key. Returns null when the map is absent, non-object, or EMPTY (never an empty success).
export function parseChecksums(raw: unknown, version: string): Record<string, string> | null {
  if (!raw || typeof raw !== "object") return null;
  let node = (raw as Record<string, unknown>).checksums;
  if (node && typeof node === "object" && !Array.isArray(node)) {
    const inner = (node as Record<string, unknown>)[version];
    if (inner && typeof inner === "object" && !Array.isArray(inner)) node = inner; // unwrap { checksums: { version: {...} } }
  }
  if (!node || typeof node !== "object" || Array.isArray(node)) return null;
  const out: Record<string, string> = {};
  for (const [path, md5] of Object.entries(node as Record<string, unknown>)) {
    if (typeof path === "string" && typeof md5 === "string" && /^[a-f0-9]{32}$/i.test(md5)) out[path] = md5.toLowerCase();
  }
  return Object.keys(out).length > 0 ? out : null; // an EMPTY map is a failure, never a clean-enabling success
}
