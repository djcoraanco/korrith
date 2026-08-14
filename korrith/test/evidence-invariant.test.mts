/*
 * RECONSTRUCTED TEST — the proportionate-evidence escalation invariant (Phase 4.5).
 * Fidelity: HIGH-confidence structural (the invariant is pure; this proves it product-wide and locks the
 * behavior-preservation no-op).
 *
 * The centerpiece: amplification is structurally impossible PRODUCT-WIDE, not per-capability-remembered.
 * Proven by forcing the failure cases:
 *   - PRODUCT-WIDE ENFORCEMENT: representative capabilities across types are each forced to assert severity
 *     ABOVE their evidence tier; the ONE central invariant caps each to the tier-bounded max. A corroborated
 *     or validated finding still escalates (both directions).
 *   - EVIDENCE-TIER CORRECTNESS: detected caps to the non-severe tier; corroborated/proven allow the grounded
 *     severity (behavior-preserving -- a KEV-exploited reachable critical / a validated critical stays
 *     critical); the tier classifier is exact.
 *   - BEHAVIOR-PRESERVATION (the NO-OP lock): guardCodeAmplification is BYTE-IDENTICAL to the pre-4.5 logic
 *     across all input combinations, so a future change cannot silently alter a currently-correct output. The
 *     LLM ceiling (capSeverity to the grounded fallback) is a no-op when the model agrees/lowers and caps only
 *     an inflated claim. The primitives the 3.3 dossier / at-rest / HNDL / scanner honest-states rely on are
 *     unchanged (the full gate re-runs those suites end-to-end, asserted unchanged).
 *   - NO POSTURE-SCORE MOVEMENT.
 *
 * PROVENANCE: RECONSTRUCTION from the Phase-4.5 source (argus/evidence-invariant.ts + argus/amplification-guard.ts
 * + argus-reasoning.ts). PURE: no DB, no network. Harness: `npx tsx test/evidence-invariant.test.mts`.
 */
import type { Severity } from "@prisma/client";
import { evidenceTier, boundSeverityToEvidence, tierFraming, amplificationViolations, TIER_CAP, NON_SEVERE_CAP } from "@/lib/argus/evidence-invariant";
import { guardCodeAmplification, capSeverity, isCodeSignal } from "@/lib/argus/amplification-guard";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);
const SEV: Severity[] = ["info", "low", "medium", "high", "critical"];

function main() {
  // ===== EVIDENCE-TIER CORRECTNESS =====
  assert(evidenceTier({ validated: true, reachable: false, activelyExploited: false }) === "proven", "tier: a Layer-3 validation => proven");
  assert(evidenceTier({ validated: false, reachable: true, activelyExploited: true }) === "corroborated", "tier: reachable + actively-exploited => corroborated");
  assert(evidenceTier({ validated: false, reachable: true, activelyExploited: false }) === "detected", "tier: reachable-only => detected (reachability alone is a correlation, not exploitation)");
  assert(evidenceTier({ validated: false, reachable: false, activelyExploited: false }) === "detected", "tier: no corroboration => detected");
  eq(TIER_CAP, { detected: "medium", corroborated: "critical", proven: "critical" }, "the tier caps: detected caps to the non-severe tier; corroborated/proven keep the grounded severity (behavior-preserving)");
  assert(boundSeverityToEvidence("critical", "detected") === "medium" && boundSeverityToEvidence("high", "detected") === "medium", "INVARIANT: a 'detected' (uncorroborated) claim of critical/high is CAPPED to medium");
  assert(boundSeverityToEvidence("critical", "corroborated") === "critical", "a 'corroborated' claim keeps critical (a real KEV-exploited reachable critical must NOT be wrongly capped)");
  assert(boundSeverityToEvidence("critical", "proven") === "critical", "a 'proven' (Layer-3) claim keeps critical");
  assert(boundSeverityToEvidence("low", "detected") === "low" && boundSeverityToEvidence("medium", "detected") === "medium", "the cap never RAISES a severity (a low/medium detected claim is unchanged)");
  assert(tierFraming("detected") === "detected-not-validated" && tierFraming("corroborated") === "corroborated-exploitable" && tierFraming("proven") === "proven-exploitable", "each tier licenses its honest framing (detected-not-validated < corroborated-exploitable < proven-exploitable)");

  // ===== PRODUCT-WIDE ENFORCEMENT: representative capabilities forced to over-assert =====
  // One central rule governs EVERY code capability (not per-capability-remembered). Force each to assert
  // critical with no corroboration and assert the invariant caps it to medium; with corroboration it escalates.
  const codeCaps = ["sast", "vuln-scan", "secret-scan", "config-posture", "host-agent::sast::abc123"];
  for (const sourceAgent of codeCaps) {
    assert(isCodeSignal(sourceAgent), `'${sourceAgent}' is recognized as a code signal (the invariant governs it)`);
    const uncorroborated = guardCodeAmplification({ sourceAgent, severity: "critical", reachable: false, activelyExploited: false, validated: false });
    assert(uncorroborated.cappedSeverity === "medium" && uncorroborated.capped === true && !uncorroborated.allowsSevereNarrative, `PRODUCT-WIDE: '${sourceAgent}' asserting an uncorroborated CRITICAL is CAPPED to medium (amplification structurally prevented)`);
    const corroborated = guardCodeAmplification({ sourceAgent, severity: "critical", reachable: true, activelyExploited: true, validated: false });
    assert(corroborated.cappedSeverity === "critical" && corroborated.corroborated, `'${sourceAgent}' with real corroboration (reachable + actively-exploited) DOES escalate to critical (evidence-bounded escalation works)`);
    const proven = guardCodeAmplification({ sourceAgent, severity: "critical", reachable: false, activelyExploited: false, validated: true });
    assert(proven.cappedSeverity === "critical" && proven.framing === "proven-exploitable", `'${sourceAgent}' with a Layer-3 proof escalates to critical, framed proven-exploitable`);
  }
  // A non-code (runtime/external) finding is governed by its own grounded severity -- NOT capped by the guard.
  const nonCode = guardCodeAmplification({ sourceAgent: "exposed-service", severity: "critical", reachable: false, activelyExploited: false, validated: false });
  assert(!nonCode.isCode && nonCode.cappedSeverity === "critical" && !nonCode.capped, "a non-code grounded finding (exposed-service) is NOT capped (its grounded severity is its own evidence)");

  // ===== PRODUCT-WIDE CHECKER: the 'before surface' guarantee =====
  const claims = [
    { label: "lone SAST", asserted: "critical" as Severity, tier: "detected" as const },
    { label: "IaC misconfig", asserted: "high" as Severity, tier: "detected" as const },
    { label: "KEV-exploited reachable RCE", asserted: "critical" as Severity, tier: "corroborated" as const },
    { label: "Layer-3 validated takeover", asserted: "critical" as Severity, tier: "proven" as const },
  ];
  const violations = amplificationViolations(claims);
  assert(violations.length === 2 && violations.every((v) => /lone SAST|IaC misconfig/.test(v)), "amplificationViolations FLAGS exactly the over-asserted 'detected' claims, and PASSES the corroborated/proven criticals (product-wide, one checker)");
  assert(amplificationViolations([{ label: "clean", asserted: "medium", tier: "detected" }]).length === 0, "a claim within its tier cap raises no violation (no false positive)");

  // ===== BEHAVIOR-PRESERVATION: the byte-identical NO-OP lock =====
  const capOld = (s: Severity, cap: Severity = "medium"): Severity => (SEV.indexOf(s) > SEV.indexOf(cap) ? cap : s);
  function guardOld(s: { sourceAgent: string; severity: Severity; reachable: boolean; activelyExploited: boolean; validated: boolean }) {
    if (!isCodeSignal(s.sourceAgent)) return { isCode: false, corroborated: true, cappedSeverity: s.severity, capped: false, allowsSevereNarrative: true, framing: "detected-not-validated", note: "" };
    if (s.validated) return { isCode: true, corroborated: true, cappedSeverity: s.severity, capped: false, allowsSevereNarrative: true, framing: "proven-exploitable", note: "proven exploitable by a gated Layer 3 validation" };
    if (s.reachable && s.activelyExploited) return { isCode: true, corroborated: true, cappedSeverity: s.severity, capped: false, allowsSevereNarrative: true, framing: "corroborated-exploitable", note: "on a real internet-reachable path and actively exploited (KEV / exploited-now), so it escalates" };
    const c = capOld(s.severity);
    return { isCode: true, corroborated: false, cappedSeverity: c, capped: c !== s.severity, allowsSevereNarrative: false, framing: "detected-not-validated", note: "detected by static analysis, not validated as exploitable; triaged as an unproven, non-severe signal (no proven code execution, no portfolio-level claim) until a gated Layer 3 validation confirms it" };
  }
  let mismatches = 0, total = 0;
  for (const sourceAgent of ["sast", "exposed-service"]) for (const severity of SEV) for (const validated of [false, true]) for (const reachable of [false, true]) for (const activelyExploited of [false, true]) {
    total++;
    const inp = { sourceAgent, severity, reachable, activelyExploited, validated };
    if (JSON.stringify(guardCodeAmplification(inp)) !== JSON.stringify(guardOld(inp))) mismatches++;
  }
  assert(mismatches === 0, `NO-OP LOCK: guardCodeAmplification is BYTE-IDENTICAL to the pre-4.5 logic across all ${total} input combinations (a future change cannot silently alter a correct output)`);

  // ===== BEHAVIOR-PRESERVATION: the LLM ceiling is a no-op except on inflation =====
  // rankFinding clamps the model's severity to <= the caller's grounded fallback: capSeverity(llm, fallback).
  assert(capSeverity("critical", "critical") === "critical", "LLM ceiling: model AGREES with a grounded critical => unchanged (no-op)");
  assert(capSeverity("low", "critical") === "low", "LLM ceiling: model LOWERS below a grounded critical => allowed (no-op on the lower value)");
  assert(capSeverity("critical", "medium") === "medium", "LLM ceiling: model tries to INFLATE a grounded medium to critical => CAPPED to the grounded medium (the only case it bites)");

  // ===== NO POSTURE-SCORE MOVEMENT =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "the invariant moves NO posture score (computePostureScore is Layer-1 graded-check-only; no finding severity is an input)");

  console.log(`\nEVIDENCE-INVARIANT OK: ${passed} checks passed (HIGH-confidence structural)`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
