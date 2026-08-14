/*
 * TASK 2 test (runs under tsx; no DB, no browser).
 *
 * The overall letter grade uses the conventional scale (90+ A, 80+ B, 70+ C, 60+
 * D, under 60 F), so a 67 reads as D, not C. Deterministic and transparent (the
 * score-integrity rule). Pins representative scores so a wrong threshold cannot
 * regress.
 */
import assert from "node:assert/strict";

import { scoreGrade } from "@/lib/posture-score";

const cases: [number, string][] = [
  [100, "A"], [95, "A"], [90, "A"],
  [89, "B"], [80, "B"],
  [79, "C"], [73, "C"], [70, "C"],
  [69, "D"], [67, "D"], [60, "D"],
  [59, "F"], [40, "F"], [0, "F"],
];

const problems: string[] = [];
for (const [score, want] of cases) {
  const got = scoreGrade(score);
  if (got !== want) problems.push(`scoreGrade(${score}) should be ${want}, got ${got}`);
}
// The exact regression from the report: 67 must read D, never C.
if (scoreGrade(67) === "C") problems.push("67 still reads as C (the off-by-band bug)");

if (problems.length) {
  console.error(`SCORE GRADE FAILED (${problems.length}):`);
  for (const p of problems) console.error("  - " + p);
  process.exit(1);
}
assert.ok(true);
console.log("Score grade OK: the conventional scale (90 A, 80 B, 70 C, 60 D, under 60 F) holds; 67 reads as D.");
