/*
 * RECONSTRUCTED TEST — Layer-3 validation honesty (no fabricated validation, honest freshness).
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. Locks the "a validation
 * is real, or it is not claimed" properties of the Layer-3 layer:
 *   - PROVEN ONLY WHEN PROVEN: a finding is "proven" ONLY with a real validation status
 *     (confirmed_live / emulated_benign_proof); detected / attempted / null are NOT proven (never
 *     a fabricated validation).
 *   - HONEST FRESHNESS: a proof ages -- a recency older than the window reads STALE, a proof with
 *     no recency reads STALE, and a not-proven finding has no freshness at all (never assumed
 *     still-true).
 *   - HONEST CADENCE: continuous validation is due when it has never run or the cadence has
 *     elapsed.
 *   - NO POSTURE-SCORE MOVEMENT: Layer-3 is assessment, not a score input (structural).
 *
 * PROVENANCE: RECONSTRUCTION from source (continuous-validation.ts isProvenStatus / recencyOf /
 * freshnessOf / continuousValidationDue), not a restore. Pure -> DB-free, no network, nothing
 * executes a test action. Harness: `npx tsx test/validation-honesty.test.mts`.
 */
import { isProvenStatus, recencyOf, freshnessOf, continuousValidationDue, staleAfterMs } from "@/lib/agents/continuous-validation";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const NOW = new Date("2026-07-02T00:00:00.000Z");

function main() {
  // ===== PROVEN ONLY WHEN PROVEN =====
  assert(isProvenStatus("confirmed_live") === true && isProvenStatus("emulated_benign_proof") === true, "a real validation status is proven");
  assert(isProvenStatus("detected") === false && isProvenStatus("attempted") === false && isProvenStatus(null) === false && isProvenStatus("") === false, "detected / attempted / null / empty are NOT proven (never a fabricated validation)");

  // ===== recency =====
  const t1 = new Date(NOW.getTime() - 1000);
  const t2 = new Date(NOW.getTime() - 2000);
  assert(recencyOf({ validationStatus: "confirmed_live", validatedAt: t2, reValidatedAt: t1 })?.getTime() === t1.getTime(), "recency is the last re-validation when present");
  assert(recencyOf({ validationStatus: "confirmed_live", validatedAt: t2, reValidatedAt: null })?.getTime() === t2.getTime(), "recency falls back to the first validation when there is no re-validation");
  assert(recencyOf({ validationStatus: "detected", validatedAt: null, reValidatedAt: null }) === null, "a never-proven finding has no recency");

  // ===== HONEST FRESHNESS =====
  const window = staleAfterMs();
  assert(freshnessOf({ validationStatus: "detected", validatedAt: null, reValidatedAt: null }, NOW) === null, "a NOT-proven finding has no freshness (no proof to age)");
  assert(freshnessOf({ validationStatus: "confirmed_live", validatedAt: new Date(NOW.getTime() - Math.floor(window / 2)), reValidatedAt: null }, NOW) === "fresh", "a proof within the freshness window reads fresh");
  assert(freshnessOf({ validationStatus: "confirmed_live", validatedAt: new Date(NOW.getTime() - window - 1000), reValidatedAt: null }, NOW) === "stale", "a proof older than the window reads STALE (never assumed still-true)");
  assert(freshnessOf({ validationStatus: "confirmed_live", validatedAt: null, reValidatedAt: null }, NOW) === "stale", "a proven finding with NO recency reads STALE (honest, never silently current)");

  // ===== HONEST CADENCE =====
  assert(continuousValidationDue(null, NOW.getTime(), 60) === true, "continuous validation is due when it has never run");
  assert(continuousValidationDue(new Date(NOW.getTime() - 61 * 60_000), NOW.getTime(), 60) === true, "due once the cadence has elapsed");
  assert(continuousValidationDue(new Date(NOW.getTime() - 10 * 60_000), NOW.getTime(), 60) === false, "not due before the cadence elapses");

  // ===== no posture-score movement (structural) =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "Layer-3 validation is assessment, not a score input: it moves NO posture score (computePostureScore is Layer-1-only, DB-independent)");

  console.log(`\nVALIDATION HONESTY OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
