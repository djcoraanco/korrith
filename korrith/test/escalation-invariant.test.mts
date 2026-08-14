/*
 * The escalation invariant -- honesty locks (Stage 3) for the Stage-1 core (200fa65). Each case FORCES a
 * failure mode; if the guarantee breaks, the test goes red. The red-test rule is absolute: a red here means
 * fix the CODE, never weaken the assertion.
 *
 * Mostly PURE (the branded invariant functions); cases 5, 8, 10 add STRUCTURAL source asserts (grep-locks)
 * so a future change that (5) opens a second EarnedSeverity origin, (8) makes corroboration optional, or (10)
 * silently caps a deferred read-time surface, fails this test.
 * Harness: `npx tsx test/escalation-invariant.test.mts`.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import type { Severity } from "@prisma/client";

import {
  earnSeverity,
  assertEarned,
  evidenceTierOf,
  effectiveSeverity,
  capSeverity,
  TIER_CAP,
  type EarnedSeverity,
  type EvidenceTier,
} from "@/lib/argus/evidence-invariant";
import { guardCodeAmplification } from "@/lib/argus/amplification-guard";
import { severityCounts } from "@/lib/cyber";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const src = (p: string) => readFileSync(join(process.cwd(), p), "utf8");
const INVARIANT = "src/lib/argus/evidence-invariant.ts";

const SEVS: Severity[] = ["info", "low", "medium", "high", "critical"];
const TIERS: EvidenceTier[] = ["detected", "corroborated", "proven"];

function main() {
  // ===== 1. DETECTED CANNOT ESCALATE =====
  assert(earnSeverity("critical", "detected") === "medium", "1a: earnSeverity(critical, detected) -> medium (an uncorroborated scanner claim cannot assert critical)");
  assert(earnSeverity("high", "detected") === "medium", "1b: earnSeverity(high, detected) -> medium (uncorroborated cannot assert high)");
  assert(earnSeverity("medium", "detected") === "medium" && earnSeverity("low", "detected") === "low", "1c: at/below the cap is unchanged (detected medium stays medium, low stays low)");

  // ===== 2. CORROBORATED CAN LIFT THE CEILING =====
  assert(earnSeverity("critical", "corroborated") === "critical", "2a: earnSeverity(critical, corroborated) -> critical (real corroboration lifts the cap -- not a blanket downgrade)");
  assert(earnSeverity("high", "corroborated") === "high", "2b: earnSeverity(high, corroborated) -> high (kept)");

  // ===== 3. PROVEN STAYS -- EARNED SEVERITY NEVER SUPPRESSED (anti-under-report) =====
  assert(earnSeverity("critical", "proven") === "critical", "3: earnSeverity(critical, proven) -> critical (a VALIDATED critical is NOT suppressed -- the guard against the invariant becoming the OPPOSITE dishonesty)");

  // ===== 4. OVER-CEILING IS UNREPRESENTABLE (the backstop bites) =====
  const forged = "critical" as unknown as EarnedSeverity; // a hand-forged brand
  let threw = false;
  try { assertEarned(forged, "detected"); } catch { threw = true; }
  assert(threw, "4a: assertEarned THROWS on a forged over-ceiling brand (critical vs detected ceiling medium) -- over-ceiling cannot survive even a hand-forged brand");
  assert(assertEarned("critical" as unknown as EarnedSeverity, "proven") === "critical", "4b: an at-ceiling brand passes assertEarned unchanged (the backstop only bites over-ceiling)");

  // ===== 5. THE SOLE CONSTRUCTOR IS THE ONLY ORIGIN =====
  // Structural lock: exactly ONE `as EarnedSeverity` brand cast exists in the module, and it lives inside
  // earnSeverity -- so earnSeverity is the only path that produces an EarnedSeverity.
  const inv = src(INVARIANT);
  const casts = [...inv.matchAll(/as EarnedSeverity/g)];
  assert(casts.length === 1, `5a: exactly ONE 'as EarnedSeverity' brand cast in the module (found ${casts.length}) -- no second origin`);
  const earnStart = inv.indexOf("export function earnSeverity");
  const nextExport = inv.indexOf("export function assertEarned");
  const earnBody = inv.slice(earnStart, nextExport);
  assert(earnStart >= 0 && earnBody.includes("as EarnedSeverity"), "5b: the sole brand cast lives INSIDE earnSeverity (the sole constructor); nothing else brands a raw Severity");

  // ===== 6. evidenceTierOf MAPS CORRECTLY =====
  assert(evidenceTierOf({ validationStatus: "confirmed_live" }, { reachable: false, activelyExploited: false }) === "proven", "6a: confirmed_live -> proven (from validationStatus, standalone)");
  assert(evidenceTierOf({ validationStatus: "emulated_benign_proof" }, { reachable: false, activelyExploited: false }) === "proven", "6b: emulated_benign_proof -> proven");
  assert(evidenceTierOf({ validationStatus: null }, { reachable: true, activelyExploited: true }) === "corroborated", "6c: null + reachable+exploited -> corroborated");
  assert(evidenceTierOf({ validationStatus: null }, { reachable: false, activelyExploited: false }) === "detected", "6d: null + no corroboration -> detected");

  // ===== 7. A SINGLE SIGNAL CANNOT LIFT THE CEILING (the N-of-M guard) =====
  assert(evidenceTierOf({ validationStatus: null }, { reachable: true, activelyExploited: false }) === "detected", "7a: reachable ALONE is a correlation, not corroboration -> detected");
  assert(evidenceTierOf({ validationStatus: null }, { reachable: false, activelyExploited: true }) === "detected", "7b: an active-exploitation signal ALONE (no reachable path) -> detected");
  assert(effectiveSeverity({ severity: "critical", validationStatus: null }, { reachable: true, activelyExploited: false }) === "medium", "7c: a single unvalidated signal cannot buy a critical ceiling -> capped to medium");

  // ===== 8. CORROBORATION IS REQUIRED (anti-silent-under-report) =====
  // Structural + type lock: corroboration is a REQUIRED param (no optional `?`, no default), so a surface
  // cannot cap a finding to "detected" without stating the evidence. Omitting it is a COMPILE error, which the
  // gate's tsc enforces (this test file itself would not build if a call omitted corroboration).
  assert(/evidenceTierOf\(finding:[^)]*,\s*corroboration:\s*Corroboration\)/.test(inv), "8a: evidenceTierOf requires a Corroboration argument (non-optional, no default)");
  assert(/effectiveSeverity\(finding:[^)]*,\s*corroboration:\s*Corroboration\)/.test(inv), "8b: effectiveSeverity requires a Corroboration argument (non-optional, no default)");
  assert(!/corroboration\?\s*:/.test(inv) && !/corroboration:\s*Corroboration\s*=/.test(inv), "8c: corroboration is NEVER optional or defaulted -- a cap can never silently under-report a corroborated critical it did not look up");

  // ===== 9. ROUTED SURFACES PRESERVED (behavior-preserving) =====
  for (const sev of SEVS) {
    for (const tier of TIERS) {
      assert(earnSeverity(sev, tier) === capSeverity(sev, TIER_CAP[tier]), `9a: earnSeverity(${sev}, ${tier}) is byte-identical to the prior capSeverity(${sev}, TIER_CAP.${tier})`);
    }
  }
  const gDetected = guardCodeAmplification({ sourceAgent: "sast", severity: "critical", reachable: false, activelyExploited: false, validated: false });
  assert(gDetected.cappedSeverity === "medium", "9b: guardCodeAmplification caps a DETECTED code critical to medium (byte-identical to before)");
  const gCorroborated = guardCodeAmplification({ sourceAgent: "sast", severity: "critical", reachable: true, activelyExploited: true, validated: false });
  assert(gCorroborated.cappedSeverity === "critical", "9c: a CORROBORATED code critical keeps critical (the guard is not a blanket downgrade)");
  for (const sev of SEVS) {
    assert(earnSeverity(sev, "proven") === sev, `9d: earnSeverity(${sev}, "proven") is a no-op -- the L3 wraps NEVER downgrade a validated finding`);
  }

  // ===== 10. ROUTED vs DEFERRED (case 10 SPLIT after read-time threading; NOT weakened) =====
  // severityCounts itself stays a PURE bucketer over whatever severity it is handed; the effective/raw
  // decision happens at the CALLERS (below).
  const counts = severityCounts([{ severity: "critical" }, { severity: "high" }, { severity: "critical" }]);
  assert(counts.critical === 2 && counts.high === 1, "10a: severityCounts stays a pure bucketer (counts what it is handed)");
  // 10b -- ROUTED: the two read-time surfaces NOW cap by effective severity (they route through the invariant).
  for (const f of ["src/components/cyber/client-cyber.tsx", "src/components/cyber/estate-cyber.tsx"]) {
    assert(/effectiveSeverityRead/.test(src(f)), `10b: routed surface ${f} DOES cap by effective severity (routes through effectiveSeverityRead)`);
  }
  // 10c -- DEFERRED (grown from one surface to FOUR): these do NOT route and read RAW -- corroboration is
  // unavailable / would break parity there, so a blind cap would UNDER-REPORT a corroborated critical (the
  // DELIBERATE honest deferral). A silent future cap at ANY of the four fails this test and forces a decision.
  for (const f of ["src/lib/alerts.ts", "src/lib/insights.ts", "src/components/cyber/prioritization-panel.tsx", "src/lib/report/model.ts"]) {
    assert(!/earnSeverity|effectiveSeverity/.test(src(f)), `10c: deferred surface ${f} does NOT cap via the invariant (honest deferral). A silent future cap fails this test.`);
  }

  console.log(`\nESCALATION INVARIANT OK: ${passed} checks passed (10 forced honesty cases)`);
  process.exit(0);
}

try {
  main();
} catch (e) {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  process.exit(1);
}
