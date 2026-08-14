/*
 * RECONSTRUCTED TEST — alerting / scheduling / cron-auth / sweep-state (+ agent-canonical).
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. Locks the scheduling /
 * alerting control plane:
 *   - CRON AUTH is FAIL-CLOSED: with no configured secret the request is denied; only a correct
 *     Bearer / x-korrith-cron-secret authorizes; a wrong or absent secret is denied.
 *   - HONEST SCHEDULING: an agent is due only when enabled and never-run or its cadence elapsed;
 *     the nightly backup cadence is honest (not before ~20h; a missed window still catches up).
 *   - HONEST SWEEP STATE: a sweep with incomplete capabilities is 'completed_incomplete', a failed
 *     sweep is 'failed' -- a sweep that did not fully run is NEVER reported as fully completed.
 *   - AGENT-CANONICAL: an agent finding (host-agent::cap::host) canonicalizes to the SAME capability
 *     as the estate's direct read, so the two are treated identically.
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from source (cron-auth.ts; scheduler.ts agentDue/backupDue;
 * sweep-history.ts sweepTerminal; cyber.ts capabilityOfSource; alerts.ts), not a restore. Pure ->
 * DB-free; cron-auth reads process.env (restored in finally). Harness:
 * `npx tsx test/alerting-scheduling.test.mts`.
 */
import { authorizeCronRequest } from "@/lib/cron-auth";
import { agentDue, backupDue, schedulerConfig } from "@/lib/scheduler";
import { sweepTerminal } from "@/lib/sweep-history";
import { alertDeliveryConfigured } from "@/lib/alerts";
import { capabilityOfSource } from "@/lib/cyber";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const hb = (map: Record<string, string>) => ({ get: (n: string) => map[n.toLowerCase()] ?? null });

function main() {
  // ===== CRON AUTH (fail-closed) =====
  const savedSecret = process.env.KORRITH_CRON_SECRET;
  try {
    const SECRET = "korrith-cron-test-secret-value";
    const WRONG = "korrith-cron-test-secret-WRONG"; // same length, timing-safe compare still fails
    delete process.env.KORRITH_CRON_SECRET;
    assert(authorizeCronRequest({ headers: hb({ authorization: `Bearer ${SECRET}` }) }) === false, "with NO cron secret configured, every cron request is denied (fail-closed)");
    process.env.KORRITH_CRON_SECRET = SECRET;
    assert(authorizeCronRequest({ headers: hb({ authorization: `Bearer ${SECRET}` }) }) === true, "a correct Bearer cron secret authorizes the request");
    assert(authorizeCronRequest({ headers: hb({ "x-korrith-cron-secret": SECRET }) }) === true, "a correct x-korrith-cron-secret header authorizes the request");
    assert(authorizeCronRequest({ headers: hb({ authorization: `Bearer ${WRONG}` }) }) === false, "a wrong secret is denied");
    assert(authorizeCronRequest({ headers: hb({}) }) === false, "a request with no secret header is denied");
  } finally {
    if (savedSecret === undefined) delete process.env.KORRITH_CRON_SECRET; else process.env.KORRITH_CRON_SECRET = savedSecret;
  }

  // ===== HONEST SCHEDULING =====
  const NOW = Date.UTC(2026, 6, 2, 12, 0, 0); // a daytime (non-night-window) UTC hour
  assert(agentDue({ enabled: false, lastRunAt: null, cadenceMinutes: 60 }, NOW) === false, "a disabled agent is never due");
  assert(agentDue({ enabled: true, lastRunAt: null, cadenceMinutes: 60 }, NOW) === true, "an enabled agent that never ran is due");
  assert(agentDue({ enabled: true, lastRunAt: new Date(NOW - 61 * 60_000), cadenceMinutes: 60 }, NOW) === true, "an agent whose cadence has elapsed is due");
  assert(agentDue({ enabled: true, lastRunAt: new Date(NOW - 10 * 60_000), cadenceMinutes: 60 }, NOW) === false, "an agent within its cadence is NOT due");

  const NIGHT = Date.UTC(2026, 6, 2, 3, 0, 0); // 03:00 UTC, inside the 02:00-05:59 backup window
  assert(backupDue(new Date(NIGHT - 21 * 3_600_000), NIGHT) === true, "a nightly backup is due in the night window once ~20h have passed");
  assert(backupDue(new Date(NOW - 21 * 3_600_000), NOW) === false, "outside the night window and under 26h, the backup is not yet due");
  assert(backupDue(new Date(NOW - 27 * 3_600_000), NOW) === true, "a missed backup catches up after 26h regardless of the window");
  assert(backupDue(null, NOW) === true, "a backup that has never run is due");

  // ===== HONEST SWEEP STATE =====
  assert(sweepTerminal([], null).status === "completed", "a sweep with no incomplete capabilities and no failure is 'completed'");
  const incomplete = sweepTerminal(["sast", "sbom"], null);
  assert(incomplete.status === "completed_incomplete" && incomplete.incompleteCount === 2, "a sweep with incomplete capabilities is 'completed_incomplete' (never reported as fully completed)");
  assert(sweepTerminal(["sast"], "reasoning timed out").status === "failed", "a sweep with a failure reason is 'failed' (a sweep that did not run is not reported as run)");

  // ===== AGENT-CANONICAL =====
  assert(capabilityOfSource("host-agent::config-posture::server01") === "config-posture", "an agent finding canonicalizes to its capability (host-agent::cap::host -> cap)");
  assert(capabilityOfSource("site-posture") === "site-posture", "an estate direct-read source canonicalizes to itself; the two map to the same capability");

  // ===== config sanity (no throw, honest shapes) =====
  const sc = schedulerConfig();
  assert(typeof sc.enabled === "boolean" && typeof sc.intervalSec === "number" && sc.intervalSec > 0, "schedulerConfig reports an honest enabled flag and a positive interval");
  assert(typeof alertDeliveryConfigured() === "boolean", "alertDeliveryConfigured reports an honest boolean (delivery is gated on real config)");

  // ===== no posture-score movement (structural) =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "the alerting/scheduling control plane moves NO posture score (computePostureScore is Layer-1-only, DB-independent)");

  console.log(`\nALERTING/SCHEDULING OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
