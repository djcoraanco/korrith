import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { isSecurityFinding } from "@/lib/cyber";
import { insightsForClient } from "@/lib/insights";

/*
 * Business-risk financial-exposure overlay. A BOUNDED estimate of the financial exposure the open,
 * exploitable findings represent, grounded in REAL inputs and a CITED, dated source. It is an OVERLAY
 * exactly like exploited-now, the KEV deadline and the PQC clock: it reprioritizes and contextualizes,
 * and it moves NO locked Layer-1 posture score and NO finding severity.
 *
 * GROUNDED, NOT GUESSED:
 *   - the operator-provided figures (sensitive-record count, annual revenue, asset value) per scope;
 *   - the real findings (severity + proven exploitability) that drive the exposure-likelihood band;
 *   - a CITED, dated industry breach-cost source (IBM Cost of a Data Breach Report 2024, per-record cost).
 *
 * ANTI-FUD (load-bearing): the estimate is a BOUNDED RANGE, never a single false-precision number, and
 * the expected figure sits BELOW the high end (the worst case is never presented as the expected case).
 * The methodology (formula, inputs, cited source) is disclosed in full. HONEST-UNAVAILABLE: when the
 * operator has not supplied any input, the overlay reads not-assessed and conjures NO number.
 */

// The CITED, dated industry source for the per-record breach cost. A published figure, not invented; the
// year is shown so a reader can see how current it is. Swap to a newer report by editing this constant.
export type BreachCostSource = { name: string; year: number; perRecordUsd: number; url: string; note: string };
export const BREACH_COST_SOURCE: BreachCostSource = {
  name: "IBM Cost of a Data Breach Report",
  year: 2024,
  perRecordUsd: 169,
  url: "https://www.ibm.com/reports/data-breach",
  note: "global average cost per compromised record",
};

export function breachCostSourceLabel(s: BreachCostSource = BREACH_COST_SOURCE): string {
  return `${s.name} ${s.year} ($${s.perRecordUsd.toLocaleString()}/record, ${s.note})`;
}

export type FinancialExposureInputs = { sensitiveRecordCount: number | null; annualRevenueUsd: number | null; assetValueUsd: number | null };
export type FinancialExposureBand = "low" | "moderate" | "elevated" | "high";

export type FinancialExposureOverlay = {
  scope: "estate" | "client";
  available: boolean; // false => honest-unavailable (no operator input supplied)
  reason: string; // the basis, or why it is unavailable
  basis: "records" | "revenue" | "asset" | null; // which input anchored the estimate
  band: FinancialExposureBand | null;
  rangeLowUsd: number | null;
  expectedUsd: number | null; // the most-likely figure; ALWAYS below the high end (anti-FUD)
  rangeHighUsd: number | null;
  rangeLabel: string | null; // e.g. "$120K to $1.2M"
  expectedLabel: string | null; // the expected figure, compact (e.g. "$430K")
  inputs: FinancialExposureInputs;
  drivers: { provenExploitable: number; criticalOpen: number; highOpen: number };
  likelihoodLowPct: number; // the low-end fraction of records exposed, as a percent
  likelihoodHighPct: number; // the high-end fraction, reflecting the findings
  methodology: string;
  caveat: string;
  source: BreachCostSource;
  sourceLabel: string;
};

// Round to two significant figures so the estimate reads as a bound, not false precision.
function round2sig(n: number): number {
  if (n <= 0) return 0;
  const mag = Math.pow(10, Math.floor(Math.log10(n)) - 1);
  return Math.round(n / mag) * mag;
}

// Compact USD: $950, $12K, $1.2M, $3.4B. Bounds only, never cents.
function usd(n: number): string {
  if (n >= 1_000_000_000) return `$${(n / 1_000_000_000).toFixed(n < 10_000_000_000 ? 1 : 0).replace(/\.0$/, "")}B`;
  if (n >= 1_000_000) return `$${(n / 1_000_000).toFixed(n < 10_000_000 ? 1 : 0).replace(/\.0$/, "")}M`;
  if (n >= 1_000) return `$${Math.round(n / 1_000)}K`;
  return `$${Math.round(n)}`;
}

const UNAVAILABLE_REASON = "not assessed: provide the sensitive-record count, annual revenue or asset value in the client settings to compute a bounded estimate";
const CAVEAT = "A bounded planning estimate, not a prediction. The actual cost depends on whether an attack succeeds, how much data is exposed, and how fast it is contained. This overlay moves no posture score and no finding severity.";

function unavailable(scope: ActiveScope, inputs: FinancialExposureInputs): FinancialExposureOverlay {
  return {
    scope: scope.kind, available: false, reason: UNAVAILABLE_REASON, basis: null, band: null,
    rangeLowUsd: null, expectedUsd: null, rangeHighUsd: null, rangeLabel: null, expectedLabel: null, inputs,
    drivers: { provenExploitable: 0, criticalOpen: 0, highOpen: 0 }, likelihoodLowPct: 0, likelihoodHighPct: 0,
    methodology: "No operator-provided business-impact input is on record for this scope, so no figure is estimated (honest-unavailable, never a number conjured from nothing).",
    caveat: CAVEAT, source: BREACH_COST_SOURCE, sourceLabel: breachCostSourceLabel(),
  };
}

async function scopeInputs(orgId: string, scope: ActiveScope): Promise<FinancialExposureInputs> {
  if (scope.kind === "client") {
    const c = await prisma.client.findFirst({ where: { id: scope.clientId, orgId }, select: { sensitiveRecordCount: true, annualRevenueUsd: true, assetValueUsd: true } });
    return { sensitiveRecordCount: c?.sensitiveRecordCount ?? null, annualRevenueUsd: c?.annualRevenueUsd ?? null, assetValueUsd: c?.assetValueUsd ?? null };
  }
  // Estate: aggregate the operator-provided figures across clients (the estate's business exposure is the
  // sum of its clients'). A field is null only when NO client supplied it.
  const rows = await prisma.client.findMany({ where: { orgId }, select: { sensitiveRecordCount: true, annualRevenueUsd: true, assetValueUsd: true } });
  const sum = (pick: (r: { sensitiveRecordCount: number | null; annualRevenueUsd: number | null; assetValueUsd: number | null }) => number | null): number | null => {
    const vals = rows.map(pick).filter((v): v is number => typeof v === "number");
    return vals.length ? vals.reduce((a, b) => a + b, 0) : null;
  };
  return { sensitiveRecordCount: sum((r) => r.sensitiveRecordCount), annualRevenueUsd: sum((r) => r.annualRevenueUsd), assetValueUsd: sum((r) => r.assetValueUsd) };
}

async function scopeDrivers(orgId: string, scope: ActiveScope): Promise<{ provenExploitable: number; criticalOpen: number; highOpen: number }> {
  let findings: { severity: string; status: string; sourceAgent: string; title: string; recommendation: string | null; validationStatus: string | null; entityType: string }[];
  if (scope.kind === "client") {
    const sites = await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } });
    const rows = await insightsForClient(orgId, scope.clientId, sites.map((s) => s.id));
    findings = rows.map((f) => ({ severity: f.severity, status: f.status, sourceAgent: f.sourceAgent, title: f.title, recommendation: f.recommendation, validationStatus: f.validationStatus, entityType: f.entityType }));
  } else {
    findings = await prisma.insight.findMany({ where: { orgId, status: { in: ["open", "acknowledged"] } }, select: { severity: true, status: true, sourceAgent: true, title: true, recommendation: true, validationStatus: true, entityType: true } });
  }
  const sec = findings.filter((f) => isSecurityFinding(f));
  return {
    provenExploitable: sec.filter((f) => f.validationStatus === "confirmed_live").length,
    criticalOpen: sec.filter((f) => f.severity === "critical").length,
    highOpen: sec.filter((f) => f.severity === "high").length,
  };
}

// The exposure-likelihood band, as a fraction of the anchor, derived from the REAL findings. The low end
// is a small floor; the high end rises with proven-exploitable and critical/high open findings, capped so
// the high end is never an unbounded worst case. Deterministic.
function likelihoodBand(d: { provenExploitable: number; criticalOpen: number; highOpen: number }): { low: number; high: number } {
  const low = 0.01; // a 1% floor: even with no severe finding, some residual exposure
  let high = 0.04;
  if (d.highOpen > 0) high += 0.04;
  if (d.criticalOpen > 0) high += 0.07;
  if (d.provenExploitable > 0) high += 0.09; // a confirmed-exploitable finding is the strongest driver
  high = Math.min(high, 0.25); // hard cap: the high end never exceeds a quarter of the anchor (anti-FUD)
  return { low, high: Math.max(high, low + 0.01) };
}

function bandOf(expectedUsd: number, revenue: number | null): FinancialExposureBand {
  // Relative to revenue when known (a material share of revenue is high), else absolute thresholds.
  if (revenue && revenue > 0) {
    const share = expectedUsd / revenue;
    if (share < 0.005) return "low";
    if (share < 0.02) return "moderate";
    if (share < 0.08) return "elevated";
    return "high";
  }
  if (expectedUsd < 50_000) return "low";
  if (expectedUsd < 500_000) return "moderate";
  if (expectedUsd < 5_000_000) return "elevated";
  return "high";
}

// Build the bounded financial-exposure overlay for a scope. Honest-unavailable when no operator input is
// supplied. Read-only: it estimates from real inputs and a cited source, persists nothing, and moves no
// posture score. The expected figure is always below the high end (anti-FUD).
export async function financialExposureForScope(orgId: string, scope: ActiveScope): Promise<FinancialExposureOverlay> {
  const inputs = await scopeInputs(orgId, scope);
  const records = inputs.sensitiveRecordCount;
  const revenue = inputs.annualRevenueUsd;
  const asset = inputs.assetValueUsd;
  if (!(records && records > 0) && !(revenue && revenue > 0) && !(asset && asset > 0)) {
    return unavailable(scope, inputs);
  }

  const drivers = await scopeDrivers(orgId, scope);
  const band = likelihoodBand(drivers);

  // The anchor: records (the rigorous, per-record cited basis) when present; otherwise a coarser revenue
  // or asset fallback (clearly labelled). The expected figure is 35% of the way from low to high, so it
  // sits well below the worst case (anti-FUD).
  let anchor: number;
  let basis: "records" | "revenue" | "asset";
  let anchorNote: string;
  if (records && records > 0) {
    anchor = records * BREACH_COST_SOURCE.perRecordUsd;
    basis = "records";
    anchorNote = `${records.toLocaleString()} sensitive records x ${usd(BREACH_COST_SOURCE.perRecordUsd)}/record (${BREACH_COST_SOURCE.name} ${BREACH_COST_SOURCE.year})`;
  } else if (revenue && revenue > 0) {
    anchor = revenue;
    basis = "revenue";
    anchorNote = `${usd(revenue)} annual revenue (a coarse fallback anchor; supply a sensitive-record count for the per-record basis)`;
  } else {
    anchor = asset!;
    basis = "asset";
    anchorNote = `${usd(asset!)} in-scope asset value (a coarse fallback anchor; supply a sensitive-record count for the per-record basis)`;
  }

  const rangeLowUsd = round2sig(anchor * band.low);
  const rangeHighUsd = round2sig(anchor * band.high);
  const expectedUsd = round2sig(anchor * (band.low + (band.high - band.low) * 0.35));
  const rangeLabel = `${usd(rangeLowUsd)} to ${usd(rangeHighUsd)}`;
  const exposureBand = bandOf(expectedUsd, revenue);

  const methodology = `Bounded estimate. Anchor: ${anchorNote}. The exposure-likelihood band is derived from the real findings (low end ${(band.low * 100).toFixed(0)}% of the anchor, high end ${(band.high * 100).toFixed(0)}% reflecting ${drivers.provenExploitable} proven-exploitable, ${drivers.criticalOpen} critical and ${drivers.highOpen} high open finding(s); the high end is hard-capped at 25%). The range is ${rangeLabel}; the expected figure ${usd(expectedUsd)} sits below the high end and is not a worst case. Source: ${breachCostSourceLabel()}.`;

  return {
    scope: scope.kind, available: true,
    reason: `bounded estimate anchored on ${basis === "records" ? "the sensitive-record count and the cited per-record breach cost" : basis === "revenue" ? "annual revenue (coarse fallback)" : "in-scope asset value (coarse fallback)"}`,
    basis, band: exposureBand, rangeLowUsd, expectedUsd, rangeHighUsd, rangeLabel, expectedLabel: usd(expectedUsd), inputs, drivers,
    likelihoodLowPct: Math.round(band.low * 100), likelihoodHighPct: Math.round(band.high * 100),
    methodology, caveat: CAVEAT, source: BREACH_COST_SOURCE, sourceLabel: breachCostSourceLabel(),
  };
}
