import type { Severity } from "@prisma/client";

import { capabilityOfSource } from "@/lib/cyber";
import { capSeverity, NON_SEVERE_CAP, evidenceTier, earnSeverity, tierFraming } from "@/lib/argus/evidence-invariant";

/*
 * Amplification guard (proportionality). A single, unvalidated code signal (for example ONE SAST finding)
 * must not, on its own, escalate into a SEVERE "remote code execution" or portfolio-level narrative. The
 * exposure graph already correlates a code finding with an internet-facing entry ONLY where one really
 * co-exists, and the exploitability triage already keeps "proven exploitable" gated behind Layer 3. This
 * guard extends the SAME honesty to the TRIAGE SEVERITY and the GENERATED NARRATIVE so a lone signal stays
 * "detected, not validated" at a capped, non-severe tier unless it is genuinely corroborated.
 *
 * Phase 4.5: this guard is now an EXPRESSION of the single product-wide proportionate-evidence invariant
 * (argus/evidence-invariant.ts). The tier logic (evidenceTier) and the caps (TIER_CAP) live there; this file
 * is the code-signal-shaped view of the same rule. The output is BYTE-IDENTICAL to before (only the "detected"
 * tier caps, to medium; a corroborated or proven finding keeps its grounded severity).
 *
 * Corroboration to escalate = reachability (a real internet-reachable path) PLUS an active-exploitation
 * signal (KEV / exploited-now), or a Layer 3 validation that PROVES it live. Reachability ALONE is a
 * correlation, not exploitation, so it does not, by itself, license a severe RCE/portfolio claim.
 *
 * PURE and SCORE-SAFE: this governs the priority TIER and the narrative LANGUAGE only. It changes no
 * stored finding severity and never moves the deterministic posture score.
 */

// Re-exported from the central invariant so existing consumers (exposure-graph, dossier, report) keep
// importing capSeverity / NON_SEVERE_CAP from here unchanged.
export { capSeverity, NON_SEVERE_CAP };

// The code-security capabilities whose findings are the estate's own code/infra (SAST, SCA/vuln-scan,
// secret-scan, config-posture/IaC). A finding from one of these is the "code signal" this guard governs.
const CODE_CAPS = new Set(["sast", "vuln-scan", "secret-scan", "config-posture"]);
export function isCodeSignal(sourceAgent: string): boolean {
  return CODE_CAPS.has(capabilityOfSource(sourceAgent));
}

export type CodeSignal = {
  sourceAgent: string;
  severity: Severity; // the finding's own (unchanged) severity
  reachable: boolean; // a real internet-facing entry co-exists in scope (exposure-graph correlation)
  activelyExploited: boolean; // a real active-exploitation signal (KEV / exploited-now)
  validated: boolean; // a gated Layer 3 validation proved it live (confirmed_live / emulated_benign_proof)
};

export type AmplificationGuard = {
  isCode: boolean;
  corroborated: boolean; // reachability PLUS an active-exploitation signal, or Layer 3 proof
  cappedSeverity: Severity; // the severity after the guard (capped to non-severe when uncorroborated)
  capped: boolean; // was the severity lowered by the guard
  allowsSevereNarrative: boolean; // may the narrative assert a severe RCE / portfolio-level impact
  framing: "proven-exploitable" | "corroborated-exploitable" | "detected-not-validated";
  note: string; // an honest one-liner for the narrative; never an RCE/portfolio claim when uncorroborated
};

// The proportionate guard verdict for one code signal, expressed via the central invariant. Non-code findings
// are outside this guard (a runtime/external exposure is governed by its own grounded severity and the
// exposure graph). BYTE-IDENTICAL to the pre-4.5 output: only the "detected" tier caps (to medium); a proven
// or corroborated code signal keeps its full severity.
export function guardCodeAmplification(s: CodeSignal): AmplificationGuard {
  if (!isCodeSignal(s.sourceAgent)) {
    return { isCode: false, corroborated: true, cappedSeverity: s.severity, capped: false, allowsSevereNarrative: true, framing: "detected-not-validated", note: "" };
  }
  const tier = evidenceTier(s); // proven / corroborated / detected -- the single central classifier
  // Express the cap through the SOLE constructor so this escalation surface (the one that HAS the
  // corroboration signals) is routed through the branded invariant. Byte-identical value: earnSeverity bounds
  // to TIER_CAP[tier] exactly as capSeverity(s.severity, TIER_CAP[tier]) did.
  const cappedSeverity: Severity = earnSeverity(s.severity, tier);
  const corroborated = tier !== "detected";
  const note =
    tier === "proven"
      ? "proven exploitable by a gated Layer 3 validation"
      : tier === "corroborated"
        ? "on a real internet-reachable path and actively exploited (KEV / exploited-now), so it escalates"
        : "detected by static analysis, not validated as exploitable; triaged as an unproven, non-severe signal (no proven code execution, no portfolio-level claim) until a gated Layer 3 validation confirms it";
  return {
    isCode: true,
    corroborated,
    cappedSeverity,
    capped: cappedSeverity !== s.severity,
    allowsSevereNarrative: corroborated,
    framing: tierFraming(tier),
    note,
  };
}
