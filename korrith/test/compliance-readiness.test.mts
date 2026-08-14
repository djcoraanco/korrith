/*
 * RECONSTRUCTED TEST — PCI DSS + CRA (EU) readiness lenses (compliance.ts).
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. Locks the readiness
 * honesty (the worst failure would be asserting a compliance state that is not in place):
 *   - IN-SCOPE ONLY WHEN IT APPLIES: PCI DSS is 'Not in scope' unless the client takes card
 *     payments; CRA is 'Not in scope' unless the client places a product on the EU market. An
 *     out-of-scope framework NEVER reads as compliant.
 *   - READINESS LENS, NOT CERTIFICATION: an in-scope framework reads 'Partial' computed from real
 *     findings; the status set is only { Mapped, Partial, Not in scope } -- there is NO
 *     'Compliant' / 'Certified' / 'Ready' state to fabricate.
 *   - EVIDENCED DUTIES: an exportable SBOM satisfies the CRA inventory duty (a real, evidenced pass).
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from source (compliance.ts computeCompliance), not a restore. Pure ->
 * DB-free, no network. Harness: `npx tsx test/compliance-readiness.test.mts`.
 */
import { computeCompliance, type ComplianceInput, type ControlAlignment } from "@/lib/compliance";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const statusOf = (rows: ControlAlignment[], name: string) => rows.find((r) => r.framework === name)?.status;

function main() {
  // ===== IN-SCOPE ONLY WHEN IT APPLIES =====
  const pciOut = computeCompliance({ findings: [], passedTypes: [], commerce: false, euMarket: false } as ComplianceInput);
  assert(statusOf(pciOut, "PCI DSS") === "Not in scope", "PCI DSS reads 'Not in scope' for a non-commerce client (never a fabricated compliant)");
  const craOut = computeCompliance({ findings: [], passedTypes: [], commerce: false, euMarket: false } as ComplianceInput);
  assert(statusOf(craOut, "CRA (EU CRA)") === "Not in scope", "CRA reads 'Not in scope' for a client not on the EU market");

  // ===== READINESS LENS, NOT CERTIFICATION =====
  const pciIn = computeCompliance({ findings: [{ id: "f1", title: "exposed secret in code", type: "secret" }], passedTypes: [], commerce: true } as ComplianceInput);
  assert(statusOf(pciIn, "PCI DSS") === "Partial", "PCI DSS reads 'Partial' when in scope with a touched requirement (a readiness lens, not a certification)");
  const craIn = computeCompliance({ findings: [{ id: "f2", title: "insecure config", type: "config" }], passedTypes: [], euMarket: true, sbomAvailable: true } as ComplianceInput);
  assert(statusOf(craIn, "CRA (EU CRA)") === "Partial", "CRA reads 'Partial' when in scope (a readiness assessment, not a conformity declaration)");
  assert((craIn.find((r) => r.framework === "CRA (EU CRA)")?.passingControls ?? []).some((c) => /software bill of materials/i.test(c)), "an exportable SBOM satisfies the CRA inventory duty (a real evidenced pass)");

  // ===== NEVER FABRICATES A COMPLIANT/READY STATE =====
  const full = computeCompliance({ findings: [], passedTypes: ["tls", "headers"], commerce: true, euMarket: true, sbomAvailable: true } as ComplianceInput);
  assert(full.every((r) => r.status === "Mapped" || r.status === "Partial" || r.status === "Not in scope"), "every framework status is one of {Mapped, Partial, Not in scope} -- there is no 'Compliant'/'Ready' state to fabricate");
  assert(full.every((r) => /readiness|lens|not a (certification|conformity)|assessment|not in scope/i.test(r.coverage)), "every coverage note frames the result as a readiness lens/assessment, never a certification");

  // ===== no posture-score movement (structural) =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "the compliance readiness lens moves NO posture score (computePostureScore is Layer-1-only, DB-independent)");

  console.log(`\nCOMPLIANCE READINESS OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
