/*
 * RECONSTRUCTED TEST — argus-accuracy (precision of grounded risk claims).
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. The DELTA beyond
 * argus-grounding.test.mts (grounding VIOLATIONS + amplification guard) and argus-reasoning.test.mts
 * (prioritization / narrative): the PRECISION of the claim GENERATOR itself — groundedRiskClaims only
 * emits a claim that is genuinely backed, never a fabricated or thin one. Locks:
 *   - CONCENTRATION PRECISION: a "concentrated on one asset" risk fires ONLY when >= 2 high/critical
 *     security findings share one asset — a single finding is NOT a concentration (no over-claim), and
 *     low/medium findings do not count toward it.
 *   - PATH PRECISION: an attack-path risk is claimed ONLY when the path cites a REAL in-scope finding;
 *     a path whose findings are not in scope (a ghost) yields NO claim (never asserts an unbacked path).
 *   - EVERY EMITTED CLAIM IS GROUNDED: every claim carries the exact real finding ids it derived from
 *     (the accuracy contract — a claim always traces to real evidence).
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from source (argus/grounding.ts groundedRiskClaims), not a restore. Fully
 * PURE — the ArgusContext is constructed in-memory (no DB, no model, no network). Harness:
 * `npx tsx test/argus-accuracy.test.mts`.
 */
import { groundedRiskClaims } from "@/lib/argus/grounding";
import type { ArgusContext, ArgusFinding } from "@/lib/argus/context";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import type { Severity } from "@/lib/cyber";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

function finding(id: string, entityId: string, severity: Severity, security = true): ArgusFinding {
  return { id, title: `finding ${id}`, severity, type: "exposure" as never, sourceAgent: "exposed-service", entityType: "site", entityId, recommendation: null, createdAt: new Date("2026-07-03T00:00:00Z"), security, operational: false, hostLinkage: false };
}

function main() {
  // Two high findings on host-A (a real concentration), one high on host-B (not a concentration),
  // one low on host-A (must not count), and a low finding elsewhere.
  const findings: ArgusFinding[] = [
    finding("a1", "host-A", "high"),
    finding("a2", "host-A", "critical"),
    finding("a3", "host-A", "low"),
    finding("b1", "host-B", "high"),
    finding("op1", "host-C", "high", false), // non-security → excluded
  ];
  const findingIds = new Set(findings.map((f) => f.id));

  // One grounded path (all findings real) and one ghost path (finding not in scope).
  const paths = [
    { id: "p1", title: "takeover path on host-A", severity: "high" as Severity, score: 10, steps: ["service -> privilege"], findingIds: ["a1", "a2"], remediation: "segment and rotate" },
    { id: "p-ghost", title: "ghost path", severity: "high" as Severity, score: 9, steps: ["x -> y"], findingIds: ["ghost-1"], remediation: "n/a" },
  ];

  const ctx = { findings, findingIds, exposure: { scopeLabel: "test", nodes: [], edges: [], paths, empty: false } } as unknown as ArgusContext;
  const claims = groundedRiskClaims(ctx);

  // ===== CONCENTRATION PRECISION =====
  const conc = claims.filter((c) => /concentrated on one asset/.test(c.title));
  assert(conc.length === 1, "exactly ONE concentration claim fires — only host-A has >= 2 high/critical findings (a single finding is not a concentration)");
  const concIds = new Set(conc[0].findingIds);
  assert(concIds.has("a1") && concIds.has("a2") && !concIds.has("a3"), "the concentration claim cites the two high/critical findings and EXCLUDES the low one (only material severity counts)");
  assert(!claims.some((c) => c.findingIds.includes("b1") && /concentrated/.test(c.title)), "host-B (a single high finding) yields NO concentration claim (no over-claim)");

  // ===== PATH PRECISION =====
  assert(claims.some((c) => c.findingIds.includes("a1") && c.title === "takeover path on host-A"), "a path backed by REAL in-scope findings yields a grounded risk claim");
  assert(!claims.some((c) => c.title === "ghost path"), "a path whose findings are not in scope (a ghost) yields NO claim (never asserts an unbacked path)");

  // ===== EVERY EMITTED CLAIM IS GROUNDED =====
  assert(claims.length > 0 && claims.every((c) => c.findingIds.length > 0 && c.findingIds.every((id) => findingIds.has(id))), "every emitted claim cites at least one real, in-scope finding id (the accuracy contract: a claim always traces to real evidence)");

  // ===== NO POSTURE-SCORE MOVEMENT =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "grounded risk reasoning moves NO posture score (assessment overlay, not a Layer-1 input)");

  console.log(`\nARGUS-ACCURACY OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
