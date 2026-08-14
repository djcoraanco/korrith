import type { Severity } from "@prisma/client";

import type { EffectiveSeverity } from "@/lib/argus/evidence-invariant";

/*
 * The severity-provenance line: WHY a finding's effective severity reads as it does. Surface-only, pure, and
 * honest. It reads the Stage-1 EffectiveSeverity (it changes nothing) and returns one factual line, or null
 * when there is nothing to tell.
 *
 * Honesty rules, enforced here:
 *  - The RAW scanner severity is named in EVERY variant (it is the scanner's real report, honest evidence).
 *  - A cap is never rendered as "safe" -- it only bounds the ESCALATION claim; the finding is still open/real.
 *  - UNKNOWN is honest-unavailable, NEVER a determination (it does not claim the finding is more or less
 *    severe than the raw grade).
 *  - No FOMO / urgency / "upgrade to see" language -- factual only.
 *  - A detected finding that its tier does not cap (effective == raw, a non-severe grade) emits NO line.
 */

const REASON_TEXT: Record<"kev-unavailable" | "reachability-undeterminable" | "exploitation-undeterminable", string> = {
  "kev-unavailable": "the KEV catalog is unavailable",
  "reachability-undeterminable": "reachability is undeterminable",
  "exploitation-undeterminable": "no CVE to check active exploitation against",
};

export function severityProvenance(raw: Severity, eff: EffectiveSeverity, opts: { full?: boolean; hasAdvisory?: boolean } = {}): string | null {
  const full = opts.full ?? false;

  // 2. UNKNOWN CORROBORATION: raw preserved, uncapped, honest-unavailable (never a determination).
  if (eff.kind === "raw-unknown") {
    // Finding-detail polish (#2): a finding that HAS an advisory (a vuln with a GHSA-only id) still
    // hits exploitation-undeterminable because KEV/EPSS are CVE-keyed; the generic "no CVE" text
    // then wrongly reads as "no advisory". Acknowledge the advisory without claiming corroboration.
    // Default (hasAdvisory false) keeps the text byte-identical for every genuinely-no-advisory finding.
    const reasonText = opts.hasAdvisory && eff.reason === "exploitation-undeterminable"
      ? "the advisory has no CVE id to check active exploitation (KEV / EPSS) against"
      : REASON_TEXT[eff.reason];
    return `corroboration unknown (${reasonText}) -- showing the scanner's ${raw} grade, uncapped${full ? " (honest-unavailable, not a determination that it is uncorroborated)" : ""}`;
  }

  // 3. EARNED AT FULL: the tier earns the severity -- show the EARNING, not a downgrade.
  if (eff.tier === "proven") {
    return full
      ? `${raw} -- validated: a gated Layer-3 test proved it exploitable, so this severity is earned.`
      : `${raw} -- validated (Layer-3 proven)`;
  }
  if (eff.tier === "corroborated") {
    return full
      ? `${raw} -- corroborated: on a real reachable path and actively exploited (KEV / exploited-now), so this severity is earned.`
      : `${raw} -- corroborated (reachable + actively exploited)`;
  }

  // tier === "detected".
  if (eff.severity === raw) return null; // not capped -- a non-severe grade its tier does not lower; say nothing.

  // 1. CAPPED (effective < raw): explain the downgrade + the honest path forward. Never "safe".
  return full
    ? `scanner reported ${raw}; evidence tier detected -> shown ${eff.severity}. Earn corroboration (a reachable path + an active-exploitation signal) or a Layer-3 validation to escalate. The finding is still open; only its escalation is bounded.`
    : `scanner reported ${raw}; detected (uncorroborated) -> shown ${eff.severity}`;
}
