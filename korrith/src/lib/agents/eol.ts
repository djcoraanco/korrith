import { compareVersions } from "@/lib/agents/cms-scan";

/*
 * End-of-life (EOL) and outdated-version detection, sourced from the free, deterministic
 * endoflife.date API. It extends os-patch with a server/runtime lifecycle view:
 *   - estate: the box's own OS release and the Node runtime, checked against EOL;
 *   - client (outside-in): the service versions disclosed in the Server / X-Powered-By
 *     response headers (web server, PHP, framework), checked against EOL.
 *
 * Honesty rules, load-bearing:
 *   - a version that is not disclosed reads "version not disclosed", never a guess;
 *   - the EOL comparison is deterministic against endoflife.date; if that feed is
 *     unreachable the EOL context is unavailable for the sweep (with the real reason) and
 *     the base os-patch result is NOT dropped;
 *   - each product's cycles are fetched ONCE per sweep (cached), never per version;
 *   - the default fetcher is injectable, so tests use fixtures, never the live network.
 */

export type DisclosedVersion = { product: string; version: string | null; source: string; raw: string };

// Map a header product token to its endoflife.date product slug. Only well-known servers
// and runtimes are mapped; an unmapped product is carried with a null slug (unknown).
const PRODUCT_SLUG: Record<string, string> = {
  nginx: "nginx",
  apache: "apache",
  httpd: "apache",
  php: "php",
  "asp.net": "aspnet",
  aspnet: "aspnet",
  iis: "iis",
  openssl: "openssl",
  node: "nodejs",
  nodejs: "nodejs",
  express: "express",
  ubuntu: "ubuntu",
  debian: "debian",
  alpine: "alpine",
  centos: "centos",
  // Exposed-service products (the deepened ftp/mysql/postgres/ssh assessment).
  openssh: "openssh",
  mysql: "mysql",
  mariadb: "mariadb",
  postgresql: "postgresql",
  postgres: "postgresql",
};

export function endoflifeSlug(product: string): string | null {
  return PRODUCT_SLUG[(product || "").toLowerCase()] ?? null;
}

// Parse a server token like "nginx/1.18.0" or "Apache/2.4.41 (Ubuntu)" or "PHP/7.4.3"
// into a product + version. A token with no version (e.g. "nginx", "Microsoft-IIS")
// yields a null version (not disclosed). Pure.
export function parseServerToken(token: string, source: string): DisclosedVersion | null {
  const t = (token || "").trim();
  if (!t) return null;
  const m = /^([A-Za-z][A-Za-z0-9._+-]*?)(?:\/([0-9][0-9.]*[0-9]|[0-9]))?(?:\s|$|\()/.exec(t);
  if (!m) return null;
  const product = m[1].toLowerCase().replace(/-server$/, "");
  return { product, version: m[2] || null, source, raw: t.slice(0, 120) };
}

// Parse the observed response headers (server, x-powered-by, x-aspnet-version) into the
// disclosed service versions. Pure and exported for testing. PII-free: only product names
// and versions, never cookies or other header values.
export function parseServerVersions(observed: Record<string, string> | null | undefined): DisclosedVersion[] {
  const out: DisclosedVersion[] = [];
  const o = observed ?? {};
  const seen = new Set<string>();
  const add = (dv: DisclosedVersion | null) => {
    if (!dv) return;
    const key = `${dv.product}:${dv.version ?? ""}:${dv.source}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push(dv);
  };
  // The Server header may carry multiple tokens ("nginx/1.18.0 (Ubuntu)"); take the lead.
  if (typeof o.server === "string") add(parseServerToken(o.server, "Server header"));
  // X-Powered-By often carries "PHP/7.4.3", "Express", "ASP.NET".
  if (typeof o["x-powered-by"] === "string") {
    for (const part of o["x-powered-by"].split(",")) add(parseServerToken(part, "X-Powered-By header"));
  }
  if (typeof o["x-aspnet-version"] === "string") add({ product: "asp.net", version: o["x-aspnet-version"].trim() || null, source: "X-AspNet-Version header", raw: o["x-aspnet-version"].slice(0, 120) });
  return out;
}

export type EolCycle = { cycle: string; eol: string | boolean; latest: string | null };

// Parse the endoflife.date product JSON (an array of cycles, newest first). Returns null
// when the body is not the expected array (so a bad feed reads unavailable, not empty).
export function parseEolCycles(raw: string): EolCycle[] | null {
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!Array.isArray(data)) return null;
  const out: EolCycle[] = [];
  for (const cRaw of data) {
    if (!cRaw || typeof cRaw !== "object") continue;
    const c = cRaw as Record<string, unknown>;
    const cycle = c.cycle != null ? String(c.cycle) : null;
    if (!cycle) continue;
    const eol = typeof c.eol === "string" || typeof c.eol === "boolean" ? c.eol : false;
    out.push({ cycle, eol, latest: typeof c.latest === "string" ? c.latest : null });
  }
  return out;
}

export type EolStatusKind = "eol" | "outdated" | "current" | "unknown";
export type EolStatus = { kind: EolStatusKind; cycle: string | null; eolDate: string | null; latestCycle: string | null };

// The deterministic EOL status of a version against the product's cycles. The version's
// cycle is the cycle whose string prefixes the version (e.g. "7.4" for "7.4.3"). EOL when
// the cycle's eol is true or a past date; outdated when a newer cycle exists; current
// otherwise; unknown when the version maps to no cycle. Pure and exported for testing.
export function eolStatus(version: string, cycles: EolCycle[], now: Date = new Date()): EolStatus {
  // Find the most specific cycle that prefixes the version.
  const matches = cycles.filter((c) => version === c.cycle || version.startsWith(c.cycle + "."));
  const matched = matches.sort((a, b) => b.cycle.length - a.cycle.length)[0];
  if (!matched) return { kind: "unknown", cycle: null, eolDate: null, latestCycle: cycles[0]?.cycle ?? null };
  const eolDate = typeof matched.eol === "string" ? matched.eol : null;
  const isEol = matched.eol === true || (eolDate != null && new Date(eolDate).getTime() < now.getTime() && !Number.isNaN(new Date(eolDate).getTime()));
  // The latest (newest) cycle is the first in the endoflife.date array.
  const latestCycle = cycles[0]?.cycle ?? matched.cycle;
  const behind = compareVersions(matched.cycle, latestCycle) < 0;
  return { kind: isEol ? "eol" : behind ? "outdated" : "current", cycle: matched.cycle, eolDate, latestCycle };
}

export type EolItem = {
  product: string;
  slug: string | null;
  version: string | null;
  source: string;
  // "not-disclosed" when no version was disclosed; "unknown" when the EOL feed had no
  // cycle for the version (or the product has no endoflife.date slug); otherwise the
  // deterministic status. Never a guess.
  status: "eol" | "outdated" | "current" | "not-disclosed" | "unknown";
  cycle: string | null;
  eolDate: string | null;
  latestCycle: string | null;
};

export type EolResult = {
  available: boolean; // at least one product's EOL cycles were read
  reason: string | null; // the real reason when the feed was unavailable
  items: EolItem[];
};

const FEED_TIMEOUT_MS = 8000;
async function fetchEolDefault(slug: string): Promise<{ raw: string | null; reason: string | null }> {
  const base = process.env.ENDOFLIFE_API_URL || "https://endoflife.date/api";
  try {
    const r = await fetch(`${base}/${encodeURIComponent(slug)}.json`, { headers: { accept: "application/json" }, signal: AbortSignal.timeout(FEED_TIMEOUT_MS) });
    if (!r.ok) return { raw: null, reason: `endoflife.date returned HTTP ${r.status} for ${slug}` };
    return { raw: await r.text(), reason: null };
  } catch (e) {
    return { raw: null, reason: `endoflife.date unreachable: ${e instanceof Error ? e.message.replace(/\s+/g, " ").trim() : "network error"}` };
  }
}

// Enrich a list of disclosed versions with EOL status. Each product's cycles are fetched
// ONCE (cached), never per version. A version with no slug or no disclosed version is
// carried honestly (unknown / not-disclosed) without a feed call. Injectable fetcher.
export async function enrichEol(
  disclosed: DisclosedVersion[],
  opts: { fetchEol?: (slug: string) => Promise<{ raw: string | null; reason: string | null }>; now?: Date } = {}
): Promise<EolResult> {
  const fetchEol = opts.fetchEol ?? fetchEolDefault;
  const now = opts.now ?? new Date();
  // Unique slugs that actually need a feed lookup (a disclosed version + a known slug).
  const slugs = [...new Set(disclosed.map((d) => endoflifeSlug(d.product)).filter((s): s is string => s != null && disclosed.some((d) => endoflifeSlug(d.product) === s && d.version)))];
  const cyclesBySlug = new Map<string, EolCycle[] | null>();
  let anyAvailable = false;
  let reason: string | null = null;
  for (const slug of slugs) {
    const res = await fetchEol(slug);
    const cycles = res.raw != null ? parseEolCycles(res.raw) : null;
    cyclesBySlug.set(slug, cycles);
    if (cycles != null) anyAvailable = true;
    else if (reason == null) reason = res.reason ?? `endoflife.date returned an unexpected body for ${slug}`;
  }

  const items: EolItem[] = disclosed.map((d) => {
    const slug = endoflifeSlug(d.product);
    if (!d.version) return { product: d.product, slug, version: null, source: d.source, status: "not-disclosed", cycle: null, eolDate: null, latestCycle: null };
    if (!slug) return { product: d.product, slug: null, version: d.version, source: d.source, status: "unknown", cycle: null, eolDate: null, latestCycle: null };
    const cycles = cyclesBySlug.get(slug);
    if (cycles == null) return { product: d.product, slug, version: d.version, source: d.source, status: "unknown", cycle: null, eolDate: null, latestCycle: null };
    const st = eolStatus(d.version, cycles, now);
    return { product: d.product, slug, version: d.version, source: d.source, status: st.kind, cycle: st.cycle, eolDate: st.eolDate, latestCycle: st.latestCycle };
  });

  return { available: slugs.length === 0 ? true : anyAvailable, reason: anyAvailable ? null : reason, items };
}
