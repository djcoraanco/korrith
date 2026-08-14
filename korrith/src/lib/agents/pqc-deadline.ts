import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import type { QuantumAssetRecord } from "@/lib/agents/crypto-inventory";

/*
 * pqc-deadline: a PQC (post-quantum cryptography) regulatory-DEADLINE overlay and a live migration CLOCK
 * over the crypto-inventory's per-asset quantum-readiness records. It maps each assessed asset's classical
 * crypto to the applicable PUBLISHED, CITED regulatory deadlines and computes the time remaining to each from
 * the REAL current date, sharpening urgency without manufacturing it.
 *
 * GROUNDING (load-bearing): every deadline is a real published date with a cited source (NIST IR 8547,
 * CNSA 2.0, NSA national-security-systems). Nothing here is invented. Where an asset's crypto cannot be
 * assessed, the clock reads not-applicable (honest), never a fabricated countdown.
 *
 * SCORE-DISCIPLINE (load-bearing): this is a REPRIORITIZATION and urgency overlay exactly like exploited-now
 * and the KEV deadline. It is a PURE read: it writes nothing, moves NO posture score and NO severity. Quantum
 * readiness stays the separate dimension it already is. It ranks urgency and surfaces the clock only.
 *
 * The partner-handoff framing is preserved upstream (crypto-inventory.ts PQ_PARTNER): Korrith assesses and
 * documents the deadline exposure; the de-named partner remediates under SOW and E&O; no quantum-resistance
 * claim. The partner is never named here.
 */

// The published, CITED regulatory deadlines. Real dates from real sources, never invented. "by YEAR" maps to
// the end of that year for a conservative countdown; the label states the source so the citation is explicit.
export type PqcDeadlineCitation = {
  id: string;
  source: string; // the published document, cited
  scope: "general" | "national-security-systems";
  label: string;
  date: string; // ISO yyyy-mm-dd
};

export const PQC_DEADLINE_CITATIONS: PqcDeadlineCitation[] = [
  { id: "nist-8547-deprecate", source: "NIST IR 8547", scope: "general", label: "RSA-2048 and ECC (112-bit) deprecated by 2030", date: "2030-12-31" },
  { id: "nist-8547-disallow", source: "NIST IR 8547", scope: "general", label: "RSA-2048 and ECC (112-bit) disallowed by 2035", date: "2035-12-31" },
  { id: "cnsa-2-full", source: "CNSA 2.0 (NSA)", scope: "general", label: "CNSA 2.0 full transition target by 2033", date: "2033-12-31" },
  { id: "nsa-nss-2027", source: "NSA CNSA 2.0 (national security systems)", scope: "national-security-systems", label: "new national-security-system acquisitions quantum-resistant from 2027", date: "2027-01-01" },
];

export type PqcUrgency = "overdue" | "urgent" | "approaching" | "planned" | "not-applicable";

export type PqcAssetClock = {
  domain: string;
  keyAlgorithm: string;
  classical: boolean;
  // The nearest binding GENERAL deadline for this classical asset, with the days remaining computed from the
  // real current date. null / not-applicable for a post-quantum or not-assessed asset (honest, no countdown).
  nearestSource: string | null;
  nearestLabel: string | null;
  deadlineDate: string | null; // ISO
  daysRemaining: number | null;
  urgency: PqcUrgency;
};

export type PqcDeadlineOverlay = {
  assessed: boolean; // at least one classical, assessable asset has a live clock
  now: string; // ISO, the current date the clock was computed from
  citations: PqcDeadlineCitation[]; // the published, cited deadlines (always shown for context)
  assets: PqcAssetClock[]; // the per-asset migration clock, ranked most-urgent first
};

const DAY_MS = 86_400_000;

function daysBetween(fromIso: string, now: Date): number {
  return Math.ceil((Date.parse(fromIso) - now.getTime()) / DAY_MS);
}

function urgencyFor(daysRemaining: number | null): PqcUrgency {
  if (daysRemaining == null) return "not-applicable";
  if (daysRemaining < 0) return "overdue";
  if (daysRemaining < 365) return "urgent"; // inside one year
  if (daysRemaining < 365 * 5) return "approaching"; // inside five years
  return "planned";
}

// Whether an asset's crypto was actually assessed (a readable key algorithm), so a clock is honest. A "not
// assessed / unknown" asset reads not-applicable, never a fabricated countdown.
function isAssessable(keyAlgorithm: string): boolean {
  return !/not assessed|unknown|^\s*$/i.test(keyAlgorithm || "");
}

// The nearest GENERAL (non-NSS) published deadline that is still in the future relative to now; if every
// general deadline is past, the latest one (so an overdue asset reads overdue, never wraps to a future date).
export function nearestGeneralDeadline(now: Date): PqcDeadlineCitation {
  const general = PQC_DEADLINE_CITATIONS.filter((c) => c.scope === "general").sort((a, b) => Date.parse(a.date) - Date.parse(b.date));
  const future = general.find((c) => Date.parse(c.date) >= now.getTime());
  return future ?? general[general.length - 1];
}

// Compute the per-asset migration clock + the cited-deadline overlay over the quantum-readiness records.
// Pure and deterministic given `now`; writes nothing and changes no severity or score (urgency overlay only).
export function pqcDeadlineOverlay(assets: QuantumAssetRecord[], now: Date = new Date()): PqcDeadlineOverlay {
  const nearest = nearestGeneralDeadline(now);
  const rows: PqcAssetClock[] = assets.map((a) => {
    // A post-quantum (migrated) asset, or one whose crypto could not be assessed, has no binding deadline.
    if (!a.classical || !isAssessable(a.keyAlgorithm)) {
      return { domain: a.domain, keyAlgorithm: a.keyAlgorithm, classical: a.classical, nearestSource: null, nearestLabel: null, deadlineDate: null, daysRemaining: null, urgency: "not-applicable" };
    }
    const daysRemaining = daysBetween(nearest.date, now);
    return { domain: a.domain, keyAlgorithm: a.keyAlgorithm, classical: true, nearestSource: nearest.source, nearestLabel: nearest.label, deadlineDate: nearest.date, daysRemaining, urgency: urgencyFor(daysRemaining) };
  });
  // Rank most-urgent first (soonest deadline), then by domain; not-applicable rows sort last.
  const URG: Record<PqcUrgency, number> = { overdue: 0, urgent: 1, approaching: 2, planned: 3, "not-applicable": 4 };
  rows.sort((x, y) => URG[x.urgency] - URG[y.urgency] || (x.daysRemaining ?? Infinity) - (y.daysRemaining ?? Infinity) || x.domain.localeCompare(y.domain));
  return {
    assessed: rows.some((r) => r.daysRemaining != null),
    now: now.toISOString().slice(0, 10),
    citations: PQC_DEADLINE_CITATIONS,
    assets: rows,
  };
}

/*
 * Q1 -- PER-CLIENT PQC REGULATORY-DEADLINE CLOCK. Deepens the general per-asset clock above with a PER-CLIENT
 * APPLICABILITY layer: the general NIST 2030/2035 deadlines apply wherever classical crypto exists, and the
 * sector/jurisdiction frameworks (PCI DSS 4.0, EU NIS, FIPS 140-2, CNSA 2.0, critical-infrastructure) apply
 * ONLY where a real, recorded basis establishes them.
 *
 * THE HONESTY CRUX (anti-FUD, load-bearing): a deadline binds a client only on a REAL basis. Where the basis
 * is unknown (FIPS 140-2 and CNSA 2.0 -- no flag records federal / FIPS / national-security-system status), the
 * framework reads honest-UNKNOWN, rendered as not-applicable-with-reason. NEVER a blanket "you must comply by
 * X" for a client with no established basis, and CNSA is NOT inferred from covered-entity status. Every applied
 * deadline carries its cited source. SCORE-SAFE: a pure read; it moves no posture score.
 */

// Applicability-gated deadline citations. Kept SEPARATE from PQC_DEADLINE_CITATIONS (the general clock the
// report renders) so the general clock and the report are byte-unchanged. Each is a published, cited date.
// (CNSA 2.0's 2027 gate is the SAME date as the existing nsa-nss-2027 general citation -- it is referenced from
// there, not duplicated here.)
export type PqcApplicabilityCitation = { id: string; source: string; label: string; date: string | null };
export const PQC_APPLICABILITY_CITATIONS: PqcApplicabilityCitation[] = [
  { id: "pci-dss-4-crypto-inventory", source: "PCI DSS v4.0 (req 12.3.3)", label: "PCI DSS 4.0 cryptographic-cipher inventory and review requirement", date: "2025-03-31" },
  { id: "eu-nis-transition", source: "EU NIS Directive / national PQC strategy", label: "EU NIS national post-quantum transition milestone", date: "2026-12-31" },
  { id: "fips-140-2-historical", source: "NIST CMVP (FIPS 140-2)", label: "FIPS 140-2 validations moved to the Historical list", date: "2026-09-21" },
];

export type PqcFrameworkStatus = "applicable" | "not-applicable" | "unknown";
export type PqcFrameworkApplicability = { id: string; name: string; source: string; date: string | null; status: PqcFrameworkStatus; basis: string };

// Resolve a citation's source + date from either the general or the applicability list (so an applied deadline
// always carries its published source).
function citeOf(id: string): { source: string; date: string | null } {
  const g = PQC_DEADLINE_CITATIONS.find((c) => c.id === id);
  if (g) return { source: g.source, date: g.date };
  const a = PQC_APPLICABILITY_CITATIONS.find((c) => c.id === id);
  return a ? { source: a.source, date: a.date } : { source: "", date: null };
}

// The per-client applicability of each framework, from the client's EXISTING flags only. The general NIST
// frameworks apply wherever classical crypto exists; the flag-gated frameworks apply on their real basis; the
// no-flag frameworks (FIPS, CNSA) read honest-unknown, never a blanket must-comply.
function frameworksForClient(flags: { commerce: boolean; euMarket: boolean; coveredEntity: boolean | null }, hasClassicalDebt: boolean): PqcFrameworkApplicability[] {
  const generalStatus: PqcFrameworkStatus = hasClassicalDebt ? "applicable" : "not-applicable";
  const generalBasis = hasClassicalDebt ? "classical, quantum-vulnerable crypto is present in the inventory" : "no classical, quantum-vulnerable crypto is present in the inventory";
  return [
    { id: "nist-8547-deprecate", name: "NIST IR 8547 -- RSA-2048 / ECC-112 deprecated", ...citeOf("nist-8547-deprecate"), status: generalStatus, basis: generalBasis },
    { id: "nist-8547-disallow", name: "NIST IR 8547 -- RSA-2048 / ECC-112 disallowed", ...citeOf("nist-8547-disallow"), status: generalStatus, basis: generalBasis },
    { id: "pci-dss-4-crypto-inventory", name: "PCI DSS 4.0 crypto inventory (req 12.3.3)", ...citeOf("pci-dss-4-crypto-inventory"), status: flags.commerce ? "applicable" : "not-applicable", basis: flags.commerce ? "a card-handling client (the commerce flag is set)" : "not a card-handling client (the commerce flag is not set)" },
    { id: "eu-nis-transition", name: "EU NIS national PQC transition", ...citeOf("eu-nis-transition"), status: flags.euMarket ? "applicable" : "not-applicable", basis: flags.euMarket ? "an EU-market client (the euMarket flag is set)" : "not an EU-market client (the euMarket flag is not set)" },
    { id: "critical-infra", name: "Critical-infrastructure (CIRCIA covered entity)", source: "CIRCIA / CISA critical-infrastructure guidance", date: null, status: flags.coveredEntity === true ? "applicable" : flags.coveredEntity === false ? "not-applicable" : "unknown", basis: flags.coveredEntity === true ? "a covered critical-infrastructure entity (the coveredEntity flag is set)" : flags.coveredEntity === false ? "not a covered entity (the coveredEntity flag is set to false)" : "covered-entity status is not set for this client (unknown, not asserted)" },
    { id: "fips-140-2-historical", name: "FIPS 140-2 -> Historical", ...citeOf("fips-140-2-historical"), status: "unknown", basis: "no FIPS-module or federal dependency is recorded for this client, so applicability is UNKNOWN, not asserted (never a blanket must-comply)" },
    { id: "cnsa-2-acquisition", name: "CNSA 2.0 acquisition gate (national-security systems)", ...citeOf("nsa-nss-2027"), status: "unknown", basis: "no federal or national-security-system basis is recorded for this client, so applicability is UNKNOWN, not asserted (NOT inferred from covered-entity status)" },
  ];
}

export type PqcDeadlineClock =
  | { scope: "client"; scopeLabel: string; now: string; overlay: PqcDeadlineOverlay; frameworks: PqcFrameworkApplicability[] }
  | { scope: "estate"; scopeLabel: string; now: string; overlay: PqcDeadlineOverlay; frameworkCounts: { id: string; name: string; source: string; date: string | null; applicable: number; notApplicable: number; unknown: number }[] };

// The per-scope PQC deadline clock: the general per-asset overlay (over the Q2-enriched CBOM) + the per-client
// applicability layer. CLIENT = its own applicable/unknown frameworks; ESTATE = counts per framework across
// active clients (COUNTS ONLY, no single client's flags/detail crossing). Read-only; moves no posture score.
export async function pqcDeadlineClockForScope(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<PqcDeadlineClock> {
  const now = opts.now ?? new Date();
  // Dynamic import: cbom.ts statically imports this module, so buildCbom is loaded lazily to avoid a cycle.
  const { buildCbom, cbomFleet } = await import("@/lib/agents/cbom");
  const cbom = await buildCbom(orgId, scope, { now });
  // The general per-asset clock, now over the Q2-enriched CBOM (source / dependency / config / cloud assets).
  const records: QuantumAssetRecord[] = cbom.assets.map((a) => ({ domain: a.domain ?? "", keyAlgorithm: a.algorithm, signatureAlgorithm: "", classical: a.classical, maturityLevel: 1, exposureScore: 0, rationale: "" }));
  const overlay = pqcDeadlineOverlay(records, now);
  const dateStr = now.toISOString().slice(0, 10);

  if (scope.kind === "client") {
    const c = await prisma.client.findFirst({ where: { orgId, id: scope.clientId }, select: { commerce: true, euMarket: true, coveredEntity: true } });
    const flags = { commerce: c?.commerce ?? false, euMarket: c?.euMarket ?? false, coveredEntity: c?.coveredEntity ?? null };
    return { scope: "client", scopeLabel: scope.clientName, now: dateStr, overlay, frameworks: frameworksForClient(flags, cbom.classicalCount > 0) };
  }

  // Estate: per-framework applicability COUNTS across active clients. Flag counts are cheap reads; the general
  // NIST count uses the fleet debt board (clients with classical crypto). No single client's flags/detail cross.
  const [clients, fleet] = await Promise.all([
    prisma.client.findMany({ where: { orgId, status: "active" }, select: { commerce: true, euMarket: true, coveredEntity: true } }),
    cbomFleet(orgId, { now }),
  ]);
  const total = clients.length;
  const commerceN = clients.filter((c) => c.commerce).length;
  const euN = clients.filter((c) => c.euMarket).length;
  const ceTrue = clients.filter((c) => c.coveredEntity === true).length;
  const ceFalse = clients.filter((c) => c.coveredEntity === false).length;
  const ceNull = clients.filter((c) => c.coveredEntity == null).length;
  const withDebt = fleet.clientsWithDebt;
  const g = (id: string) => citeOf(id);
  const frameworkCounts = [
    { id: "nist-8547-deprecate", name: "NIST IR 8547 -- RSA-2048 / ECC-112 deprecated", ...g("nist-8547-deprecate"), applicable: withDebt, notApplicable: total - withDebt, unknown: 0 },
    { id: "nist-8547-disallow", name: "NIST IR 8547 -- RSA-2048 / ECC-112 disallowed", ...g("nist-8547-disallow"), applicable: withDebt, notApplicable: total - withDebt, unknown: 0 },
    { id: "pci-dss-4-crypto-inventory", name: "PCI DSS 4.0 crypto inventory (req 12.3.3)", ...g("pci-dss-4-crypto-inventory"), applicable: commerceN, notApplicable: total - commerceN, unknown: 0 },
    { id: "eu-nis-transition", name: "EU NIS national PQC transition", ...g("eu-nis-transition"), applicable: euN, notApplicable: total - euN, unknown: 0 },
    { id: "critical-infra", name: "Critical-infrastructure (CIRCIA covered entity)", source: "CIRCIA / CISA critical-infrastructure guidance", date: null, applicable: ceTrue, notApplicable: ceFalse, unknown: ceNull },
    { id: "fips-140-2-historical", name: "FIPS 140-2 -> Historical", ...g("fips-140-2-historical"), applicable: 0, notApplicable: 0, unknown: total },
    { id: "cnsa-2-acquisition", name: "CNSA 2.0 acquisition gate (national-security systems)", ...g("nsa-nss-2027"), applicable: 0, notApplicable: 0, unknown: total },
  ];
  return { scope: "estate", scopeLabel: "estate", now: dateStr, overlay, frameworkCounts };
}
