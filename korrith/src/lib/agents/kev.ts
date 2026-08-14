import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { isCveId } from "@/lib/agents/kev-epss";

/*
 * CISA Known Exploited Vulnerabilities (KEV) catalog as a first-class sweep input, plus the federal
 * patch-deadline clock. The public CISA KEV catalog lists CVEs confirmed exploited in the wild, each
 * with a federal patch DUE DATE and a known-ransomware-use flag. When a real finding's CVE is on the
 * catalog, it is marked known-exploited and surfaces its due-date and days-to-due / overdue.
 *
 * SCORE DISCIPLINE (load-bearing): a KEV match is a PRIORITY OVERLAY only. It MUST NOT change the
 * posture score or any finding's severity (exactly as businessWeight and the threat-weighting rank
 * without moving the score). GROUNDING: an overlay appears ONLY on a real finding whose CVE genuinely
 * appears in the stored KEV catalog; no CVE or no match means no overlay, never an inferred one.
 * HONEST STATES: on a fetch/parse failure the last-good catalog is kept and the feed reads stale with
 * the real reason; the catalog is never wiped or fabricated. The deadline clock counts only a real
 * CISA due-date.
 *
 * The fetch sits behind an INJECTABLE provider (like the News provider): prod fetches the public CISA
 * JSON feed; tests inject a fixed sample-catalog stub.
 */

const CVE_RE = /CVE-\d{4}-\d{4,7}/i;
export function extractCve(text: string): string | null {
  const m = CVE_RE.exec(text || "");
  return m ? m[0].toUpperCase() : null;
}

// One raw catalog entry, the CISA KEV JSON shape (vulnerabilities[]). References only, never an exploit.
export type RawKevEntry = { cveID?: string; vendorProject?: string; product?: string; vulnerabilityName?: string; dateAdded?: string; dueDate?: string; requiredAction?: string; knownRansomwareCampaignUse?: string };
export type KevFetchProvider = () => Promise<RawKevEntry[]>;

export const KEV_FEED_URL = process.env.KEV_CATALOG_URL || "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

// The default provider: fetch and parse the public CISA KEV JSON feed. Throws on a network or parse
// failure so fetchKevCatalog records an honest stale run and keeps the last-good catalog. The stub is
// NEVER the prod default; it is only injected in tests.
export const defaultKevProvider: KevFetchProvider = async () => {
  const res = await fetch(KEV_FEED_URL, { signal: AbortSignal.timeout(15_000) });
  if (!res.ok) throw new Error(`KEV feed returned HTTP ${res.status}`);
  const data = (await res.json()) as { vulnerabilities?: RawKevEntry[] };
  if (!data || !Array.isArray(data.vulnerabilities)) throw new Error("KEV feed was not the expected { vulnerabilities: [...] } shape");
  return data.vulnerabilities;
};

type CleanKev = { cveId: string; vendorProject: string; product: string; vulnerabilityName: string; dateAdded: Date; dueDate: Date | null; requiredAction: string; knownRansomwareUse: boolean };

function sanitize(raw: RawKevEntry): CleanKev | null {
  const cveId = (raw.cveID ?? "").trim().toUpperCase();
  if (!isCveId(cveId)) return null;
  const dateAdded = raw.dateAdded ? new Date(raw.dateAdded) : null;
  if (!dateAdded || Number.isNaN(dateAdded.getTime())) return null;
  const due = raw.dueDate ? new Date(raw.dueDate) : null;
  const dueDate = due && !Number.isNaN(due.getTime()) ? due : null;
  return {
    cveId,
    vendorProject: (raw.vendorProject ?? "").trim().slice(0, 160) || "unknown",
    product: (raw.product ?? "").trim().slice(0, 160) || "unknown",
    vulnerabilityName: (raw.vulnerabilityName ?? "").trim().slice(0, 300) || cveId,
    dateAdded,
    dueDate,
    requiredAction: (raw.requiredAction ?? "").trim().slice(0, 600),
    knownRansomwareUse: /^known$/i.test((raw.knownRansomwareCampaignUse ?? "").trim()),
  };
}

export type KevFetchResult = { ok: boolean; status: string; stored: number; total: number; reason: string };

// Fetch the KEV catalog, dedupe by cveId, upsert the stored entries, and record an honest KevFetchRun.
// On any failure the last-good catalog is kept and a stale run is recorded; nothing is wiped.
export async function fetchKevCatalog(opts: { provider?: KevFetchProvider; now?: Date } = {}): Promise<KevFetchResult> {
  const now = opts.now ?? new Date();
  const provider = opts.provider ?? defaultKevProvider;
  let raw: RawKevEntry[];
  try {
    raw = await provider();
  } catch (e) {
    const reason = `the KEV feed could not be fetched: ${e instanceof Error ? e.message.slice(0, 240) : "fetch failed"}`;
    await prisma.kevFetchRun.create({ data: { status: "stale", itemCount: 0, error: reason } });
    return { ok: false, status: "stale", stored: 0, total: 0, reason };
  }
  // Dedupe by cveId (the feed should be unique, but never store two of the same).
  const byCve = new Map<string, CleanKev>();
  for (const r of raw) {
    const c = sanitize(r);
    if (c && !byCve.has(c.cveId)) byCve.set(c.cveId, c);
  }
  if (byCve.size === 0) {
    const reason = "the KEV feed returned no parseable entries";
    await prisma.kevFetchRun.create({ data: { status: "empty", itemCount: 0, error: reason } });
    return { ok: true, status: "empty", stored: 0, total: 0, reason };
  }
  let stored = 0;
  for (const c of byCve.values()) {
    await prisma.kevEntry.upsert({
      where: { cveId: c.cveId },
      create: { ...c, fetchedAt: now },
      update: { vendorProject: c.vendorProject, product: c.product, vulnerabilityName: c.vulnerabilityName, dateAdded: c.dateAdded, dueDate: c.dueDate, requiredAction: c.requiredAction, knownRansomwareUse: c.knownRansomwareUse, fetchedAt: now },
    });
    stored++;
  }
  const total = await prisma.kevEntry.count();
  const reason = `captured ${stored} KEV entries (${total} in catalog)`;
  await prisma.kevFetchRun.create({ data: { status: "ok", itemCount: stored, error: reason } });
  return { ok: true, status: "ok", stored, total, reason };
}

export type KevCatalogStatus = { count: number; lastFetchedAt: Date | null; stale: boolean; lastStatus: string | null; lastReason: string | null; configured: boolean };

const STALE_AFTER_MS = 2 * 86_400_000; // KEV updates ~daily; older than two days reads stale.

// The honest KEV catalog status for the operator status line: the catalog size, the last fetch and
// the real stale reason if any. Never fabricated.
export async function kevCatalogStatus(opts: { now?: Date } = {}): Promise<KevCatalogStatus> {
  const now = opts.now ?? new Date();
  const [count, lastRun, lastGood] = await Promise.all([
    prisma.kevEntry.count(),
    prisma.kevFetchRun.findFirst({ orderBy: { ranAt: "desc" } }),
    prisma.kevFetchRun.findFirst({ where: { status: { in: ["ok", "empty"] } }, orderBy: { ranAt: "desc" }, select: { ranAt: true } }),
  ]);
  const lastFetchedAt = lastGood?.ranAt ?? null;
  const ageMs = lastFetchedAt ? now.getTime() - lastFetchedAt.getTime() : Infinity;
  const stale = lastRun == null || lastRun.status === "stale" || lastRun.status === "failed" || ageMs > STALE_AFTER_MS;
  return { count, lastFetchedAt, stale, lastStatus: lastRun?.status ?? null, lastReason: lastRun?.error ?? null, configured: true };
}

// ---- the federal patch-deadline clock (pure) --------------------------------------------------

export type KevDeadline = { daysToDue: number; overdue: boolean } | null;
// Days to the CISA due-date, or overdue. Returns null when there is no real due-date (no fabricated
// countdown). Whole days; due today reads 0 days, not overdue.
export function kevDeadline(dueDate: Date | null, now: Date = new Date()): KevDeadline {
  if (!dueDate) return null;
  const diffMs = dueDate.getTime() - now.getTime();
  const days = Math.ceil(diffMs / 86_400_000);
  return { daysToDue: days, overdue: days < 0 };
}

// ---- matching the catalog to real findings ----------------------------------------------------

export type KevOverlay = {
  findingId: string;
  cveId: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  dateAdded: Date;
  dueDate: Date | null;
  knownRansomwareUse: boolean;
  deadline: KevDeadline;
  derivedFrom: string[]; // [findingId, "kev:<cveId>"] - cites BOTH the finding and the KEV entry
};

type ScopedFinding = { id: string; title: string; recommendation: string | null; severity: Severity; entityType: string; entityId: string };

async function findingsWithCveForScope(orgId: string, scope: ActiveScope): Promise<ScopedFinding[]> {
  const base = { orgId, status: { in: ["open", "acknowledged"] as ("open" | "acknowledged")[] } };
  const rows = scope.kind === "client"
    ? await prisma.insight.findMany({ where: { ...base, OR: [{ entityType: "site", entityId: { in: (await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } })).map((s) => s.id) } }, { entityType: "client", entityId: scope.clientId }] }, select: { id: true, title: true, recommendation: true, severity: true, entityType: true, entityId: true } })
    : await prisma.insight.findMany({ where: base, select: { id: true, title: true, recommendation: true, severity: true, entityType: true, entityId: true } });
  return rows.filter((r) => extractCve(`${r.title} ${r.recommendation ?? ""}`) != null);
}

// Attach the KEV overlay to every real in-scope finding whose CVE is genuinely on the stored KEV
// catalog. Honest-empty when nothing matches (the common state); never inferred or fabricated. This is
// a read-only overlay: it changes no severity and no score.
export async function matchKevToFindings(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<KevOverlay[]> {
  const now = opts.now ?? new Date();
  const findings = await findingsWithCveForScope(orgId, scope);
  if (findings.length === 0) return [];
  const cveByFinding = new Map(findings.map((f) => [f.id, extractCve(`${f.title} ${f.recommendation ?? ""}`)!]));
  const cves = [...new Set([...cveByFinding.values()])];
  const entries = await prisma.kevEntry.findMany({ where: { cveId: { in: cves } } });
  const entryByCve = new Map(entries.map((e) => [e.cveId, e]));

  const out: KevOverlay[] = [];
  for (const f of findings) {
    const cveId = cveByFinding.get(f.id)!;
    const e = entryByCve.get(cveId);
    if (!e) continue; // grounded: only a real catalog match yields an overlay
    out.push({ findingId: f.id, cveId, vendorProject: e.vendorProject, product: e.product, vulnerabilityName: e.vulnerabilityName, dateAdded: e.dateAdded, dueDate: e.dueDate, knownRansomwareUse: e.knownRansomwareUse, deadline: kevDeadline(e.dueDate, now), derivedFrom: [f.id, `kev:${cveId}`] });
  }
  // Most urgent first: overdue (most overdue first), then soonest due, then ransomware-flagged.
  out.sort((a, b) => {
    const ad = a.deadline?.daysToDue ?? Number.POSITIVE_INFINITY;
    const bd = b.deadline?.daysToDue ?? Number.POSITIVE_INFINITY;
    return ad - bd || Number(b.knownRansomwareUse) - Number(a.knownRansomwareUse) || a.cveId.localeCompare(b.cveId);
  });
  return out;
}

// ---- scheduling (composes the existing DB-backed scheduler; no second instance) ----------------

const KEV_CADENCE_MS = 86_400_000; // daily

export function kevFetchDue(lastRanAt: Date | null, now: number): boolean {
  if (lastRanAt == null) return true;
  return lastRanAt.getTime() + KEV_CADENCE_MS <= now;
}

let kevFetchInFlight = false;
// Trigger the daily KEV catalog fetch, driven from the existing scheduler tick (fire-and-forget), so
// there is no second scheduler. Never throws into the tick. The provider is injectable for tests.
export async function triggerScheduledKevFetch(now: number = Date.now(), opts: { provider?: KevFetchProvider } = {}): Promise<{ ran: boolean }> {
  if (kevFetchInFlight) return { ran: false };
  kevFetchInFlight = true;
  try {
    const last = await prisma.kevFetchRun.findFirst({ where: { status: { in: ["ok", "empty"] } }, orderBy: { ranAt: "desc" }, select: { ranAt: true } });
    if (!kevFetchDue(last?.ranAt ?? null, now)) return { ran: false };
    await fetchKevCatalog({ provider: opts.provider, now: new Date(now) });
    return { ran: true };
  } catch {
    return { ran: false };
  } finally {
    kevFetchInFlight = false;
  }
}
