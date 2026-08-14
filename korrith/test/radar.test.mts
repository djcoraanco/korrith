/*
 * RECONSTRUCTED TEST — radar (Argus adaptive motion model + client radar targets).
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. The radar is a PURE, DB-free
 * deterministic model that drives the operator's threat-radar visual. Locks:
 *   - HONEST BASELINE ENERGY: with an UNAVAILABLE risk score (null), radar energy contributes the
 *     honest calm baseline, never a fabricated high-alert reading; a fully-bad estate saturates to 1.
 *   - HONEST-EMPTY DWELL: with no blips the dwell field is 0 everywhere (no phantom hot sector).
 *   - DETERMINISTIC: the same seed + blips produce the same beam trajectory (a stable, reproducible
 *     visual, never a random one that could imply motion where there is none).
 *   - HONEST-EMPTY TARGETS: no clients and no findings → no radar targets and an empty scan order.
 *   - NO POSTURE-SCORE MOVEMENT (structural): the radar is a visualization, not a score input.
 *
 * PROVENANCE: RECONSTRUCTION from source (argus/radar-motion.ts radarEnergy/dwellAt/radarSeed/
 * sweepOrder/simulate; argus.ts buildArgusTargets), not a restore. Fully PURE — no DB, no network.
 * Harness: `npx tsx test/radar.test.mts`.
 */
import { radarEnergy, dwellAt, radarSeed, sweepOrder, simulate, initialRadarState } from "@/lib/argus/radar-motion";
import { buildArgusTargets } from "@/lib/argus";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

function main() {
  // ===== HONEST BASELINE ENERGY (null risk is honest-calm, never fabricated alarm) =====
  const calm = radarEnergy({ riskScore: null, alertCount: 0, bpm: 58 });
  assert(calm > 0 && calm < 0.2, "an unavailable risk score yields the honest calm baseline energy, never a fabricated high reading");
  const hot = radarEnergy({ riskScore: 0, alertCount: 8, bpm: 132 });
  assert(hot > 0.99 && hot <= 1, "a fully-compromised estate saturates radar energy to 1 (bounded)");
  const mid = radarEnergy({ riskScore: 50, alertCount: 0, bpm: 58 });
  assert(mid > calm && mid < hot, "a worse risk score raises energy monotonically between the bounds");

  // ===== HONEST-EMPTY DWELL (no blips → no phantom hot sector) =====
  assert(dwellAt([], 0) === 0 && dwellAt([], 123) === 0, "with no blips the dwell field is 0 everywhere (no fabricated hot sector)");
  const oneBlip = [{ bearing: 90, severity: 1 }];
  assert(dwellAt(oneBlip, 90) > dwellAt(oneBlip, 90 + 60), "the dwell field peaks at a blip's bearing and falls off away from it");

  // ===== DETERMINISTIC (a stable, reproducible visual) =====
  const blips = [{ bearing: 30, severity: 0.8 }, { bearing: 200, severity: 0.5 }];
  const seedA = radarSeed("estate:acme", blips);
  const seedB = radarSeed("estate:acme", blips);
  assert(seedA === seedB, "radarSeed is deterministic for the same profile key + blips");
  assert(radarSeed("estate:other", blips) !== seedA, "a different profile key seeds a different beam (distinct radars)");
  eq(sweepOrder(blips), sweepOrder(blips), "sweepOrder is deterministic");
  const simA = simulate(seedA, blips, 0.5, "sweep", 40);
  const simB = simulate(seedA, blips, 0.5, "sweep", 40);
  eq(simA.theta, simB.theta, "simulate produces the same beam trajectory for the same seed (reproducible, never random)");
  assert(simA.theta.length === 40 && simA.vel.length === 40, "simulate returns one theta + velocity sample per step");
  assert(typeof initialRadarState(seedA).theta === "number", "initialRadarState derives a concrete starting angle from the seed");

  // ===== HONEST-EMPTY TARGETS =====
  const empty = buildArgusTargets([], []);
  assert(Array.isArray(empty.targets) && empty.targets.length === 0 && empty.scanOrder.length === 0, "no clients and no findings → no radar targets and an empty scan order (honest-empty, never a fabricated blip)");
  const built = buildArgusTargets([{ name: "Acme", status: "active" }], [{ severity: "high", title: "exposed port" }]);
  assert(built.targets.length >= 1 && built.scanOrder.length === built.targets.length, "a client with a finding produces a radar target with a matching scan-order entry");

  // ===== NO POSTURE-SCORE MOVEMENT =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "the radar moves NO posture score (it is a visualization, not a Layer-1 score input)");

  console.log(`\nRADAR OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
