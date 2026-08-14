import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { isDomainScannable } from "@/lib/domain-verify";
import { emitAlert, type DispatchFn } from "@/lib/alerts";

/*
 * Attack-surface discovery (attack-surface-discovery): continuously discover a client's full external
 * footprint (subdomains and related hosts) BEYOND the domains they declared, from real outside-in
 * signals (certificate-transparency logs, passive DNS, apex-domain DNS), and flag NEW assets over time
 * (shadow IT and attack-surface drift). Outside-in and free.
 *
 * SCOPE DISCIPLINE (load-bearing): a discovered asset Korrith cannot confirm belongs to the client is a
 * CANDIDATE only. Korrith does NOT auto-scan or score it until ownership is verified through the EXISTING
 * domain-verification gate. A candidate surfaces as "discovered, verify ownership to bring into scope,"
 * never silently scanned. A candidate never creates a Site, never creates a finding, never moves the
 * posture score.
 *
 * HONEST STATES (load-bearing): outside-in and PARTIAL (never a complete map). A provider outage reads
 * unavailable and keeps the last-good set (never "no shadow IT"). honest-empty is only after a real query
 * returns nothing. GROUNDING: every discovered asset traces to a real CT/DNS signal; no fabricated host.
 *
 * The query sits behind an INJECTABLE provider (like the News and KEV providers): prod queries the real
 * CT/DNS sources; tests inject a fixed stub.
 */

export const DISCOVERY_AGENT = "attack-surface-discovery";

// One raw discovered asset from a provider: a hostname and the real signal that surfaced it.
export type RawDiscoveredAsset = { hostname: string; source: "ct-log" | "passive-dns" | "apex-dns"; evidence?: Record<string, unknown> };
// The provider is given the client's declared, verified apex domains and returns the related assets it
// can see outside-in. It THROWS on an outage (so the run records honest-unavailable and keeps last-good).
export type DiscoveryProvider = (apexes: string[]) => Promise<RawDiscoveredAsset[]>;

const HOST_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/i;

// A hostname is a candidate asset for an apex only when it is a real subdomain of (or equal to) that
// apex. This is the grounding boundary: a provider hit unrelated to the client's declared apexes is
// discarded, never attributed.
export function isUnderApex(hostname: string, apex: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/\.$/, "");
  const a = apex.trim().toLowerCase().replace(/\.$/, "");
  if (!HOST_RE.test(h) || !a) return false;
  return h === a || h.endsWith(`.${a}`);
}

// crt.sh-style CT-log default provider: queries certificate transparency for each apex and returns the
// SAN hostnames. Throws on a fetch/parse failure so the run reads honest-unavailable. The stub is NEVER
// the default; it is only injected in tests.
export const defaultDiscoveryProvider: DiscoveryProvider = async (apexes) => {
  const out: RawDiscoveredAsset[] = [];
  for (const apex of apexes) {
    const res = await fetch(`https://crt.sh/?q=%25.${encodeURIComponent(apex)}&output=json`, { headers: { accept: "application/json", "user-agent": "korrith-discovery/1.0" }, signal: AbortSignal.timeout(12_000) });
    if (!res.ok) throw new Error(`CT log returned HTTP ${res.status} for ${apex}`);
    const rows = (await res.json()) as { name_value?: string; id?: number }[];
    for (const r of rows) {
      for (const name of String(r.name_value ?? "").split(/\n+/)) {
        const h = name.trim().toLowerCase().replace(/^\*\./, "");
        if (isUnderApex(h, apex)) out.push({ hostname: h, source: "ct-log", evidence: { ctId: r.id ?? null, apex } });
      }
    }
  }
  return out;
};

export type DiscoveryResult = { ok: boolean; status: "ok" | "empty" | "unavailable"; discovered: number; newCount: number; reason: string };

// The verified apex domains a client has declared (the in-scope roots discovery expands from). Only a
// verified, scannable root is an apex: discovery never expands from an unverified domain.
async function clientApexes(orgId: string, clientId: string): Promise<string[]> {
  const sites = await prisma.site.findMany({ where: { orgId, clientId, domain: { isNot: null } }, select: { domain: true } });
  const apexes = new Set<string>();
  for (const s of sites) {
    if (s.domain && s.domain.isRoot && isDomainScannable(s.domain)) apexes.add(s.domain.name.split(":")[0].trim().toLowerCase());
  }
  return [...apexes];
}

// Discover the external surface for one client: query the provider for assets under the client's verified
// apexes, diff against the prior known set, flag NEW assets, and persist them as CANDIDATES (or
// verified-in-scope when the hostname is already a verified domain). Honest on a provider outage: keep the
// last-good set, record an unavailable run, never fabricate. Records an AssetDiscoveryRun every run.
export async function discoverForClient(orgId: string, clientId: string, opts: { provider?: DiscoveryProvider; dispatch?: DispatchFn; now?: Date } = {}): Promise<DiscoveryResult> {
  const now = opts.now ?? new Date();
  const provider = opts.provider ?? defaultDiscoveryProvider;
  const apexes = await clientApexes(orgId, clientId);
  if (apexes.length === 0) {
    await prisma.assetDiscoveryRun.create({ data: { orgId, clientId, status: "empty", discovered: 0, newCount: 0, error: "no verified apex domain to expand from" } });
    return { ok: true, status: "empty", discovered: 0, newCount: 0, reason: "no verified apex domain to expand from" };
  }

  let raw: RawDiscoveredAsset[];
  try {
    raw = await provider(apexes);
  } catch (e) {
    const reason = `the discovery provider was unavailable: ${e instanceof Error ? e.message.slice(0, 200) : "query failed"}`;
    // Honest: keep the last-good set untouched, record an unavailable run. Never "no shadow IT".
    await prisma.assetDiscoveryRun.create({ data: { orgId, clientId, status: "unavailable", discovered: 0, newCount: 0, error: reason } });
    return { ok: false, status: "unavailable", discovered: 0, newCount: 0, reason };
  }

  // Grounded + scope-bound: keep only real hostnames under one of the client's declared apexes, deduped.
  const seen = new Map<string, RawDiscoveredAsset>();
  for (const r of raw) {
    const h = r.hostname.trim().toLowerCase().replace(/\.$/, "");
    if (!HOST_RE.test(h)) continue;
    if (!apexes.some((a) => isUnderApex(h, a))) continue;
    if (!seen.has(h)) seen.set(h, { hostname: h, source: r.source, evidence: r.evidence });
  }

  if (seen.size === 0) {
    await prisma.assetDiscoveryRun.create({ data: { orgId, clientId, status: "empty", discovered: 0, newCount: 0, error: "the discovery query returned no assets under the declared apexes" } });
    return { ok: true, status: "empty", discovered: 0, newCount: 0, reason: "the discovery query returned no assets" };
  }

  // The prior known set for this client, to diff against.
  const prior = new Set((await prisma.discoveredAsset.findMany({ where: { orgId, clientId }, select: { hostname: true } })).map((d) => d.hostname));
  // Hostnames already verified (a real verified Domain): these are verified-in-scope, not candidates.
  const verifiedDomains = new Set((await prisma.domain.findMany({ where: { orgId, site: { clientId }, verificationStatus: "verified" }, select: { name: true } })).map((d) => d.name.split(":")[0].trim().toLowerCase()));

  let newCount = 0;
  for (const a of seen.values()) {
    const isNew = !prior.has(a.hostname);
    if (isNew) newCount++;
    const status = verifiedDomains.has(a.hostname) ? "verified-in-scope" : "candidate";
    await prisma.discoveredAsset.upsert({
      where: { orgId_clientId_hostname: { orgId, clientId, hostname: a.hostname } },
      create: { orgId, clientId, hostname: a.hostname, source: a.source, status, firstSeenAt: now, lastSeenAt: now, evidence: (a.evidence ?? {}) as object },
      update: { lastSeenAt: now, source: a.source, status, evidence: (a.evidence ?? {}) as object },
    });
  }

  await prisma.assetDiscoveryRun.create({ data: { orgId, clientId, status: "ok", discovered: seen.size, newCount, error: `discovered ${seen.size} asset(s), ${newCount} new` } });

  // Alert when a NEW candidate appears (attack-surface drift / possible shadow IT). Deduped per
  // hostname so a recurring asset does not re-alert. Dispatched to the configured delivery channel
  // (honest-unavailable "none" when no channel is set). A candidate never moves the score: it is not
  // scanned or scored until ownership is verified; this is the surfacing signal only.
  if (newCount > 0) {
    const client = await prisma.client.findUnique({ where: { id: clientId }, select: { name: true } });
    const newCandidates = [...seen.values()].filter((a) => !prior.has(a.hostname) && !verifiedDomains.has(a.hostname));
    for (const a of newCandidates) {
      await emitAlert(orgId, {
        scope: "client", clientId, clientName: client?.name ?? null,
        type: "discovered_asset", severity: "low",
        title: `New external asset discovered: ${a.hostname}`,
        detail: `Found outside-in via ${a.source}. This is a CANDIDATE (possible shadow IT). Verify ownership to bring it into scope; it is not scanned or scored until then.`,
        dedupeKey: `discovered_asset:${clientId}:${a.hostname}`,
        payload: { hostname: a.hostname, source: a.source },
      }, { dispatch: opts.dispatch });
    }
  }

  return { ok: true, status: "ok", discovered: seen.size, newCount, reason: `discovered ${seen.size} asset(s), ${newCount} new` };
}

// Run discovery for every active client in the org (continuous, on the sweep cadence). Best effort per
// client; one client's outage never blocks the others.
export async function runAttackSurfaceDiscovery(orgId: string, opts: { provider?: DiscoveryProvider; dispatch?: DispatchFn; clientId?: string; now?: Date } = {}): Promise<void> {
  const clients = opts.clientId
    ? await prisma.client.findMany({ where: { orgId, id: opts.clientId }, select: { id: true } })
    : await prisma.client.findMany({ where: { orgId, status: "active" }, select: { id: true } });
  for (const c of clients) {
    try {
      await discoverForClient(orgId, c.id, { provider: opts.provider, dispatch: opts.dispatch, now: opts.now });
    } catch {
      // never let one client break the discovery pass
    }
  }
}

export type DiscoveredAssetRow = { hostname: string; source: string; status: string; firstSeen: Date; lastSeen: Date; isNew: boolean };

export type DiscoveryScopeState = {
  state: "live" | "available" | "unavailable";
  candidateCount: number;
  verifiedInScopeCount: number;
  newCount: number; // candidates first seen within the recent window (drift)
  lastRunStatus: string | null;
  lastReason: string | null;
  candidates: DiscoveredAssetRow[];
};

const NEW_WINDOW_MS = 14 * 86_400_000; // a candidate first seen within two weeks reads as recent drift

// The scope-aware discovered-assets view (the "shadow IT" panel source). Scope-bound: a client sees only
// its own discovered assets; the estate rolls up the portfolio. Honest state from the last run.
export async function discoveredAssetsForScope(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<DiscoveryScopeState> {
  const now = opts.now ?? new Date();
  const where = scope.kind === "client" ? { orgId, clientId: scope.clientId } : { orgId };
  const [assets, lastRun] = await Promise.all([
    prisma.discoveredAsset.findMany({ where, orderBy: [{ status: "asc" }, { firstSeenAt: "desc" }] }),
    prisma.assetDiscoveryRun.findFirst({ where: scope.kind === "client" ? { orgId, clientId: scope.clientId } : { orgId }, orderBy: { ranAt: "desc" } }),
  ]);
  const candidates = assets.filter((a) => a.status === "candidate");
  const verifiedInScope = assets.filter((a) => a.status === "verified-in-scope");
  const rows: DiscoveredAssetRow[] = candidates.map((a) => ({ hostname: a.hostname, source: a.source, status: a.status, firstSeen: a.firstSeenAt, lastSeen: a.lastSeenAt, isNew: now.getTime() - a.firstSeenAt.getTime() <= NEW_WINDOW_MS }));
  const lastStatus = lastRun?.status ?? null;
  // unavailable only when the latest run failed AND there is no stored set to show; otherwise live with
  // the last-good set (honest, never "no shadow IT" from an outage).
  const state: DiscoveryScopeState["state"] = lastRun == null ? "available" : lastStatus === "unavailable" && assets.length === 0 ? "unavailable" : "live";
  return {
    state,
    candidateCount: candidates.length,
    verifiedInScopeCount: verifiedInScope.length,
    newCount: rows.filter((r) => r.isNew).length,
    lastRunStatus: lastStatus,
    lastReason: lastRun?.error ?? null,
    candidates: rows.slice(0, 50),
  };
}
