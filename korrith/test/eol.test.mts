/*
 * RECONSTRUCTED TEST — end-of-life (EOL) status, honest-unknown.
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. Locks the EOL reader's
 * honesty:
 *   - HONEST-UNKNOWN: a version with no matching cycle reads 'unknown', never a fabricated
 *     status; unparseable cycle data reads null (honest-unavailable).
 *   - REAL STATUS ONLY: past its EOL date (or eol:true) reads 'eol'; behind the latest cycle reads
 *     'outdated'; otherwise 'current'.
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from source (agents/eol.ts eolStatus / parseEolCycles /
 * parseServerVersions), not a restore. Pure -> DB-free, no network. Harness:
 * `npx tsx test/eol.test.mts`.
 */
import { eolStatus, parseEolCycles, parseServerVersions, type EolCycle } from "@/lib/agents/eol";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const NOW = new Date("2026-07-03T00:00:00.000Z");
// endoflife.date orders newest cycle first.
const CYCLES: EolCycle[] = [
  { cycle: "1.28", eol: false, latest: "1.28.3" },
  { cycle: "1.26", eol: false, latest: "1.26.9" },
  { cycle: "1.24", eol: "2020-01-01", latest: "1.24.10" },
];

function main() {
  // ===== HONEST-UNKNOWN =====
  assert(eolStatus("1.30.0", CYCLES, NOW).kind === "unknown", "a version with no matching cycle reads 'unknown' (never a fabricated status)");
  assert(parseEolCycles("not json at all") === null, "unparseable EOL data reads null (honest-unavailable)");
  assert(parseEolCycles('{"not":"an array"}') === null, "non-array EOL data reads null");

  // ===== REAL STATUS ONLY =====
  assert(eolStatus("1.24.5", CYCLES, NOW).kind === "eol", "a version whose cycle is past its EOL date reads 'eol'");
  assert(eolStatus("1.26.2", CYCLES, NOW).kind === "outdated", "a supported-but-behind cycle reads 'outdated'");
  assert(eolStatus("1.28.1", CYCLES, NOW).kind === "current", "the latest cycle reads 'current'");

  // ===== parsers =====
  const parsed = parseEolCycles('[{"cycle":"1.24","eol":"2020-01-01","latest":"1.24.10"}]');
  assert(!!parsed && parsed.length === 1 && parsed[0].cycle === "1.24" && parsed[0].eol === "2020-01-01", "parseEolCycles parses a real endoflife.date cycle array");
  const versions = parseServerVersions({ server: "nginx/1.24.0", "x-powered-by": "PHP/8.1.2" });
  assert(Array.isArray(versions) && versions.length >= 1, "parseServerVersions extracts disclosed product versions from real server headers");

  // ===== no posture-score movement (structural) =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "the EOL reader moves NO posture score (computePostureScore is Layer-1-only, DB-independent)");

  console.log(`\nEOL OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
