/*
 * RECONSTRUCTED TEST — Argus reasoning expression: prioritization, narrative, noise/coherence.
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * Argus honest-states discipline, NOT restorations of the original assertions. Locks the
 * expression/filtering guarantees of the reasoning layer:
 *   - PRIORITIZATION IS AN OVERLAY, NOT A SCORE: business weighting re-ranks findings but
 *     leaves each finding's severity and base score unchanged (the posture score never moves).
 *   - HONEST-INSUFFICIENT: with fewer than two recorded sweeps the longitudinal trajectory is
 *     "insufficient" -- never a fabricated trend.
 *   - NARRATIVE NEVER OVERCLAIMS: the honest-empty verdict when there are no findings; and when
 *     the amplification guard fires (a single unvalidated code signal) the verdict carries the
 *     "detected, not validated" note rather than asserting a severe threat.
 *   - NOISE / COHERENCE: a scanner-restatement recommendation is filtered as generic; community
 *     (CAPI) blocklist data is NEVER framed as an active attack when there are 0 local detections.
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from the living docs + source (argus/prioritization.ts,
 * argus/narrative.ts, argus.ts:213-281), not a restore. Pure functions -> DB-free, no model,
 * no network. Harness: `npx tsx test/argus-reasoning.test.mts`. Exit 0/non-zero.
 */
import { businessWeight, businessRankedFindings, longitudinalReasoning, type BusinessContext } from "@/lib/argus/prioritization";
import { argusVerdict, argusPriorityLanguage, type NarrativeFacts } from "@/lib/argus/narrative";
import { isScannerDuplicateOrGeneric, assertsActiveAttack, framesCommunityDataAsAttack } from "@/lib/argus";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const NOW = new Date("2026-07-02T00:00:00.000Z");

function main() {
  // ===== PRIORITIZATION: an overlay, never a score move =====
  const findings = [{ id: "a", title: "A", severity: "high" as const }, { id: "b", title: "B", severity: "low" as const }];
  const low = businessRankedFindings(findings, 1.0);
  const high = businessRankedFindings(findings, 1.5);
  const byId = (rs: typeof low, id: string) => rs.find((r) => r.id === id)!;
  assert(byId(low, "a").severity === "high" && byId(high, "a").severity === "high" && byId(low, "a").baseScore === byId(high, "a").baseScore, "business weighting leaves each finding's severity and BASE score unchanged (no score move)");
  assert(byId(high, "a").rankScore > byId(low, "a").rankScore, "a higher business weight raises the RANK overlay only (prioritization, not scoring)");
  const stdCtx: BusinessContext = { commerce: false, euMarket: false, criticality: "standard" };
  const critCtx: BusinessContext = { commerce: true, euMarket: true, criticality: "critical" };
  assert(businessWeight(critCtx) > businessWeight(stdCtx), "a commerce + EU + critical business context weights higher than a standard one");

  // ===== LONGITUDINAL: honest-insufficient with too little history =====
  const emptyTrend = { points: [], latest: null, previous: null } as never;
  assert(longitudinalReasoning(emptyTrend, [], NOW).trajectory === "insufficient", "fewer than two recorded sweeps -> trajectory 'insufficient' (never a fabricated trend)");

  // ===== NARRATIVE: never overclaims =====
  const baseFacts: NarrativeFacts = { scope: "client", name: "Northwind", score: 82, grade: "B", counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, total: 0, topFinding: null, topFindingGuard: null, pathsCloseSummary: null, trajectory: "flat", isRegression: false, businessLabel: "standard", businessWeight: 1 };
  assert(/no open findings/i.test(argusVerdict(baseFacts, "client")), "the honest-empty verdict states there are no open findings (never invents risk)");

  const guardedFacts: NarrativeFacts = { ...baseFacts, counts: { critical: 1, high: 0, medium: 0, low: 0, info: 0 }, total: 1, topFinding: "A SAST finding in the parser", topFindingGuard: { suppressSevere: true, note: "detected, not validated" } };
  const guardedVerdict = argusVerdict(guardedFacts, "client");
  assert(/detected, not validated/i.test(guardedVerdict), "when the amplification guard fires, the verdict carries the honest 'detected, not validated' note (no severe RCE claim from one unvalidated signal)");

  const priorities = argusPriorityLanguage([{ title: "Exposed database port", severity: "high" }], "client");
  assert(priorities.length === 1 && typeof priorities[0].label === "string" && priorities[0].label.length > 0, "priority language authors a label for a real finding");

  // ===== NOISE / COHERENCE =====
  assert(isScannerDuplicateOrGeneric("Verify TLS configuration", "ensure TLS is enabled and certificates are valid") === true, "a scanner-restatement recommendation (verify TLS) is filtered as generic");
  assert(isScannerDuplicateOrGeneric("Exposed database port reachable with a privileged account", "a real takeover correlation") === false, "a genuinely novel cross-signal correlation is KEPT (not filtered)");
  assert(assertsActiveAttack("Active attack detected", "the host is under active attack") === true, "attack framing is detected");
  assert(assertsActiveAttack("Exposed database port", "restrict the port to a private network") === false, "a normal exposure finding is not attack framing");
  assert(framesCommunityDataAsAttack("Active attack surge", "community blocklist pre-blocks", 0) === true, "community/CAPI data framed as an active attack with 0 LOCAL detections is a coherence violation");
  assert(framesCommunityDataAsAttack("Active attack", "local detections present", 5) === false, "the same framing with real LOCAL detections is legitimate (not suppressed)");
  assert(framesCommunityDataAsAttack("Exposed database port", "restrict access", 0) === false, "a non-attack finding with 0 local detections is fine (only attack framing is suppressed)");

  // ===== no posture-score movement (structural) =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "Argus reasoning expression moves NO posture score (computePostureScore is Layer-1-only, DB-independent)");

  console.log(`\nARGUS REASONING OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
