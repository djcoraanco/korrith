import type { Severity } from "@prisma/client";

/*
 * Phase 4.5 -- the PROPORTIONATE-EVIDENCE ESCALATION INVARIANT. The single, product-wide rule that a reasoned
 * severity CLAIM may never exceed what its corroborating evidence supports. This generalizes the per-capability
 * amplification-guard (argus/amplification-guard.ts) into one central expression, so anti-overclaim is a
 * structural guarantee rather than a per-rule patch.
 *
 * BEHAVIOR-PRESERVING BY CONSTRUCTION: this module is the source of truth the existing guard now expresses.
 * capSeverity / NON_SEVERE_CAP live here unchanged; the tier caps are chosen to reproduce the guard's EXACT
 * current output (only the "detected" tier caps -- to medium; a corroborated or proven finding keeps its
 * grounded severity, exactly as today). It changes no grounded detection severity and never moves the posture
 * score (which is Layer-1 graded-check-only). Its ONLY new enforcement is a ceiling on REASONING surfaces
 * (e.g. the Argus LLM ranker) so they cannot inflate a finding above the grounded evidence -- a no-op on every
 * output that is already evidence-bounded.
 */

const SEV_ORDER: Severity[] = ["info", "low", "medium", "high", "critical"];
const rank = (s: Severity): number => SEV_ORDER.indexOf(s);

// A single, uncorroborated (detected) signal is capped to this non-severe tier for triage/narrative purposes.
export const NON_SEVERE_CAP: Severity = "medium";

// The proportionality primitive: cap a severity to a ceiling. Unchanged from the original guard.
export function capSeverity(sev: Severity, cap: Severity = NON_SEVERE_CAP): Severity {
  return rank(sev) > rank(cap) ? cap : sev;
}

// The evidence tiers, from weakest to strongest corroboration.
//   detected     - a signal detected but not corroborated (esp. a static-analysis/code guess): a hypothesis.
//   corroborated - a real-world corroboration (reachable + actively-exploited): the exposure is genuine.
//   proven       - a gated Layer-3 validation stands under it (confirmed_live / emulated_benign_proof).
export type EvidenceTier = "detected" | "corroborated" | "proven";

// The MAX severity each tier permits a reasoned claim to assert. CHOSEN TO PRESERVE CURRENT BEHAVIOR: only the
// uncorroborated "detected" tier caps (to the non-severe tier). A corroborated real-world exposure or a proven
// Layer-3 finding keeps its grounded severity up to critical -- a KEV-exploited reachable critical, or a
// validated critical, must remain critical (capping it would understate a real exposure). The tiers differ in
// FRAMING (below), not in whether they cap.
export const TIER_CAP: Record<EvidenceTier, Severity> = { detected: NON_SEVERE_CAP, corroborated: "critical", proven: "critical" };

// Classify the evidence tier from the corroboration signals. This is exactly the guard's escalation logic,
// named centrally: a Layer-3 proof is "proven"; reachability PLUS active exploitation is "corroborated";
// anything less is "detected" (reachability ALONE is a correlation, not exploitation).
export function evidenceTier(s: { validated: boolean; reachable: boolean; activelyExploited: boolean }): EvidenceTier {
  if (s.validated) return "proven";
  if (s.reachable && s.activelyExploited) return "corroborated";
  return "detected";
}

// THE INVARIANT, applied: a claimed severity is bounded by the max its evidence tier supports.
export function boundSeverityToEvidence(claimed: Severity, tier: EvidenceTier): Severity {
  return capSeverity(claimed, TIER_CAP[tier]);
}

// The honest framing each tier licenses (the narrative/confidence label; not the severity number).
export function tierFraming(tier: EvidenceTier): "proven-exploitable" | "corroborated-exploitable" | "detected-not-validated" {
  return tier === "proven" ? "proven-exploitable" : tier === "corroborated" ? "corroborated-exploitable" : "detected-not-validated";
}

// The PRODUCT-WIDE structural check: given reasoned severity claims with their evidence tier, return one
// violation per claim whose asserted severity exceeds the tier cap. Empty when the invariant holds everywhere.
// This is the "before surface" guarantee -- a claim that over-asserts is caught, not silently surfaced.
export type SeverityClaim = { label: string; asserted: Severity; tier: EvidenceTier };
export function amplificationViolations(claims: SeverityClaim[]): string[] {
  const out: string[] = [];
  for (const c of claims) {
    const cap = TIER_CAP[c.tier];
    if (rank(c.asserted) > rank(cap)) out.push(`over-assertion: "${c.label}" asserts ${c.asserted} but its evidence tier "${c.tier}" caps at ${cap}`);
  }
  return out;
}

// ---- The branded EarnedSeverity: over-ceiling severity, UNREPRESENTABLE -------------------------------
//
// This generalizes the invariant from a policy check (boundSeverityToEvidence / amplificationViolations,
// above) into a TYPE-LEVEL guarantee -- the proven-closed pattern applied to severity. An `EarnedSeverity`
// can ONLY be produced by earnSeverity(claimed, tier), which bounds the claim to the tier's ceiling and
// brands it. A surface that consumes EarnedSeverity therefore CANNOT be handed a raw severity that exceeds
// its evidence tier: it is a COMPILE error at that boundary, not a runtime policy check. Zero-migration --
// EarnedSeverity IS a Severity (the Prisma column is unchanged); this is a read-time / effective-severity
// layer. The RAW stored severity stays a fact; the effective severity is what escalation surfaces assert.

declare const EARNED: unique symbol;
export type EarnedSeverity = Severity & { readonly [EARNED]: true };

// THE SOLE CONSTRUCTOR. Bounds the claimed severity to what the evidence tier earns, then brands. There is
// no other way to obtain an EarnedSeverity. A runtime backstop re-checks the bound and THROWS if it were
// ever exceeded (a broken cap upstream, or a hand-forged brand cast back in) -- fail loud, never emit an
// over-ceiling "earned" severity.
export function earnSeverity(claimed: Severity, tier: EvidenceTier): EarnedSeverity {
  const bounded = boundSeverityToEvidence(claimed, tier);
  if (rank(bounded) > rank(TIER_CAP[tier])) {
    throw new Error(`escalation-invariant: earned severity "${bounded}" exceeds the ${tier} ceiling "${TIER_CAP[tier]}" (backstop)`);
  }
  return bounded as EarnedSeverity;
}

// The runtime backstop as a standalone assertion: an EarnedSeverity carried across an untrusted boundary can
// be re-asserted against its known tier. Throws if it exceeds the ceiling; returns it unchanged otherwise.
export function assertEarned(sev: EarnedSeverity, tier: EvidenceTier): EarnedSeverity {
  if (rank(sev) > rank(TIER_CAP[tier])) {
    throw new Error(`escalation-invariant: "${sev}" exceeds the ${tier} ceiling "${TIER_CAP[tier]}" (backstop)`);
  }
  return sev;
}

// The corroboration signals a finding needs to EARN a tier above "detected". They are computed at READ TIME
// (reachable: a real internet-facing path, from exposure-graph correlation; activelyExploited: a KEV /
// exploited-now signal) and are NOT stored on the finding row -- so a surface must SUPPLY them to earn a
// corroborated ceiling. This REQUIRED parameter is itself the enforcement: a severity cannot be capped to
// "detected" without the caller stating the evidence, so the cap can never silently UNDER-REPORT a
// corroborated critical it simply did not look up. (This is why the read-time surfaces that lack
// corroboration -- the priority queue, severity counts, alerting -- are NOT yet routed through this.)
export type Corroboration = { reachable: boolean; activelyExploited: boolean };

const PROVEN_VALIDATION = new Set(["confirmed_live", "emulated_benign_proof"]);

// The evidence tier of a finding: validationStatus (proven, read standalone) plus the supplied corroboration
// (reachable + activelyExploited -> corroborated; else detected). One classifier, composing evidenceTier().
export function evidenceTierOf(finding: { validationStatus: string | null }, corroboration: Corroboration): EvidenceTier {
  const validated = finding.validationStatus != null && PROVEN_VALIDATION.has(finding.validationStatus);
  return evidenceTier({ validated, reachable: corroboration.reachable, activelyExploited: corroboration.activelyExploited });
}

// THE MANDATORY READ-TIME VALUE: the effective (earned) severity an escalation surface may assert. The raw
// finding.severity stays the stored fact; THIS is what ranking / alerting / counts consume so no surface
// asserts a severity beyond the evidence tier. A real validated (proven) or reachable+exploited (corroborated)
// critical STAYS critical -- only an uncorroborated (detected) claim caps to medium. Requires corroboration.
export function effectiveSeverity(finding: { severity: Severity; validationStatus: string | null }, corroboration: Corroboration): EarnedSeverity {
  return earnSeverity(finding.severity, evidenceTierOf(finding, corroboration));
}

// ---- The read-time assessment: corroboration KNOWN vs UNKNOWN ----------------------------------------
//
// The read-time surfaces cap by evidence tier -- but the corroboration signals (reachable, KEV) are computed
// at read time and can be UNAVAILABLE. "We could not look it up" (unknown) must NEVER read as "we looked and
// found neither signal" (detected), because that would cap -- and UNDER-REPORT -- a genuinely corroborated
// critical. EvidenceAssessment carries that distinction; effectiveSeverityRead preserves the RAW severity for
// unknown, through a brand DISTINCT from the tier-cap constructor, so the two can never be confused.

export type UnknownReason = "kev-unavailable" | "reachability-undeterminable" | "exploitation-undeterminable";

export type EvidenceAssessment =
  | { tier: "proven" | "corroborated" | "detected" }
  | { tier: "unknown"; reason: UnknownReason };

// A raw, corroboration-UNKNOWN severity: the stored scanner grade, preserved because the evidence tier could
// not be determined. Branded DISTINCTLY from EarnedSeverity so an un-looked-up "unknown-raw" severity can
// never be mistaken for an "earned" (capped) one at the type level.
declare const RAW_UNKNOWN: unique symbol;
export type RawUnknownSeverity = Severity & { readonly [RAW_UNKNOWN]: true };

// The result of a read-time effective-severity resolution. `.severity` is the comparable value a surface
// ranks/counts by; `.kind` distinguishes earned (capped, with its tier) from raw-unknown (preserved, with
// its reason). A surface that must never emit an un-earned severity can reject the raw-unknown variant.
export type EffectiveSeverity =
  | { kind: "earned"; tier: "proven" | "corroborated" | "detected"; severity: EarnedSeverity }
  | { kind: "raw-unknown"; reason: UnknownReason; severity: RawUnknownSeverity };

// THE read-time value. proven/corroborated/detected route through the SOLE tier-cap constructor
// (earnSeverity); unknown PRESERVES the raw stored severity via the DISTINCT raw-unknown brand -- never the
// tier cap -- so a finding whose corroboration could not be determined is never silently capped to detected.
export function effectiveSeverityRead(finding: { severity: Severity }, assessment: EvidenceAssessment): EffectiveSeverity {
  if (assessment.tier === "unknown") {
    return { kind: "raw-unknown", reason: assessment.reason, severity: finding.severity as RawUnknownSeverity };
  }
  return { kind: "earned", tier: assessment.tier, severity: earnSeverity(finding.severity, assessment.tier) };
}

// The comparable severity value a surface ranks / counts by (earned-capped, or raw-unknown-preserved).
export function readSeverity(eff: EffectiveSeverity): Severity {
  return eff.severity;
}
