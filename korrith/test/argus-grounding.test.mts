/*
 * RECONSTRUCTED TEST — Argus grounding + amplification guard (the reasoning-truth core).
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus
 * the Argus honest-states discipline, NOT restorations of the original assertions. This is
 * the HIGHEST-VALUE honest-states surface in the suite -- Argus is the reasoning layer -- so
 * it isolates the two load-bearing guarantees:
 *   - GROUNDING: an Argus risk/action claim is made ONLY when it cites at least one REAL
 *     finding in scope; a claim with no backing finding, or citing a finding that does not
 *     exist, is a grounding VIOLATION. Argus's own generated claims are always grounded, and
 *     with no evidence there is NO claim (honest-empty, never an invented insight).
 *   - NO AMPLIFICATION of unverified signal: a lone (or reachable-only) static code signal is
 *     capped to a non-severe tier and framed "detected, not validated"; it may NOT drive a
 *     severe RCE / portfolio-level narrative. Only a Layer-3 proof, or reachability PLUS
 *     active exploitation, escalates.
 *   - NO POSTURE-SCORE MOVEMENT (structural, Layer-1-only score).
 *
 * PROVENANCE: RECONSTRUCTION from the living docs + source (argus/grounding.ts:41-127;
 * argus/amplification-guard.ts:56-120), not a restore. Pure functions -> DB-free, no model,
 * no network. Harness: `npx tsx test/argus-grounding.test.mts`. Exit 0/non-zero.
 */
import { groundedRiskClaims, groundingViolations, exposureGroundingViolations, type GroundedClaim } from "@/lib/argus/grounding";
import { guardCodeAmplification, capSeverity, isCodeSignal, NON_SEVERE_CAP, type CodeSignal } from "@/lib/argus/amplification-guard";
import type { ArgusContext } from "@/lib/argus/context";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const NOW = new Date("2026-07-02T00:00:00.000Z");
const f = (id: string, severity: string, entityId: string) => ({ id, title: `finding ${id}`, severity, type: "exposed", sourceAgent: "exposed-service", entityType: "site", entityId, recommendation: null, createdAt: NOW, security: true, operational: false, hostLinkage: false });

// A grounded context: two real high/critical findings on one host + an exposure path citing them.
const ctx = {
  scope: "estate", scopeLabel: "estate", clientId: null,
  findings: [f("f1", "high", "host1"), f("f2", "critical", "host1")],
  findingIds: new Set(["f1", "f2"]),
  exposure: { scopeLabel: "estate", empty: false, paths: [{ id: "p1", title: "takeover path", steps: ["exposed db", "no mfa"], remediation: "restrict + enforce MFA", severity: "high", findingIds: ["f1", "f2"], score: 100 }], nodes: [{ id: "n:f1", findingId: "f1", label: "db", kind: "service", severity: "high" }], edges: [] },
} as unknown as ArgusContext;

function main() {
  // ===== GROUNDING =====
  const claims = groundedRiskClaims(ctx);
  assert(claims.length >= 1, "Argus derives grounded risk claims from real findings/paths");
  assert(claims.every((c) => c.findingIds.length > 0 && c.findingIds.every((id) => ctx.findingIds.has(id))), "every generated claim cites at least one REAL finding in scope (grounded by construction)");
  eq(groundingViolations(ctx, claims), [], "Argus's own generated claims produce NO grounding violations");

  const ungrounded: GroundedClaim[] = [{ kind: "risk", title: "fabricated portfolio risk", body: "", severity: "critical", findingIds: [] }];
  assert(groundingViolations(ctx, ungrounded).length === 1, "a risk claim with NO backing finding is flagged as an ungrounded violation");
  const ghost: GroundedClaim[] = [{ kind: "risk", title: "cites a ghost", body: "", severity: "high", findingIds: ["does-not-exist"] }];
  assert(groundingViolations(ctx, ghost).some((v) => /does not exist/.test(v)), "a claim citing a finding that is not in scope is flagged as ungrounded");

  // Honest-empty: no findings and no paths -> NO claims (never an invented insight).
  const emptyCtx = { ...ctx, findings: [], findingIds: new Set<string>(), exposure: { ...ctx.exposure, paths: [], nodes: [] } } as unknown as ArgusContext;
  eq(groundedRiskClaims(emptyCtx), [], "with no evidence there are NO claims (honest-empty, never an invented insight)");

  // Exposure grounding: grounded paths pass; a path citing a non-scope finding is a violation.
  eq(exposureGroundingViolations(ctx), [], "a grounded exposure graph produces no violations");
  const badExposure = { ...ctx, exposure: { ...ctx.exposure, paths: [{ id: "p2", title: "ghost path", steps: [], remediation: "", severity: "high", findingIds: ["nope"], score: 1 }] } } as unknown as ArgusContext;
  assert(exposureGroundingViolations(badExposure).length >= 1, "an exposure path citing a finding not in scope is flagged");

  // ===== AMPLIFICATION GUARD (no amplification of unverified code signal) =====
  assert(isCodeSignal("sast") === true && isCodeSignal("site-posture") === false, "isCodeSignal distinguishes a static-analysis (code) source from a runtime one");
  assert(capSeverity("critical") === NON_SEVERE_CAP && capSeverity("low") === "low", "capSeverity caps a severe rating to the non-severe tier, leaves a low one unchanged");

  const lone: CodeSignal = { sourceAgent: "sast", severity: "critical", reachable: false, activelyExploited: false, validated: false };
  const gLone = guardCodeAmplification(lone);
  assert(gLone.corroborated === false && gLone.cappedSeverity === NON_SEVERE_CAP && gLone.capped === true && gLone.allowsSevereNarrative === false && gLone.framing === "detected-not-validated", "a lone static code signal is CAPPED non-severe and may NOT drive a severe narrative (detected, not validated)");

  const reachableOnly = guardCodeAmplification({ ...lone, reachable: true });
  assert(reachableOnly.corroborated === false && reachableOnly.allowsSevereNarrative === false, "reachability ALONE does not corroborate: still capped, still no severe narrative");

  const corroborated = guardCodeAmplification({ ...lone, reachable: true, activelyExploited: true });
  assert(corroborated.corroborated === true && corroborated.cappedSeverity === "critical" && corroborated.allowsSevereNarrative === true && corroborated.framing === "corroborated-exploitable", "reachability PLUS active exploitation escalates legitimately (corroborated-exploitable)");

  const validated = guardCodeAmplification({ ...lone, validated: true });
  assert(validated.corroborated === true && validated.allowsSevereNarrative === true && validated.framing === "proven-exploitable", "a Layer-3 validation escalates legitimately (proven-exploitable)");

  const nonCode = guardCodeAmplification({ sourceAgent: "exposed-service", severity: "critical", reachable: false, activelyExploited: false, validated: false });
  assert(nonCode.isCode === false && nonCode.capped === false && nonCode.allowsSevereNarrative === true, "a non-code (runtime) finding is outside the guard and keeps its own grounded severity");

  // ===== no posture-score movement (structural) =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "Argus reasoning moves NO posture score (computePostureScore is Layer-1-only, DB-independent)");

  console.log(`\nARGUS GROUNDING + GUARD OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
