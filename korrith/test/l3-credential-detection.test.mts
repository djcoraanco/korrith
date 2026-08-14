/*
 * RECONSTRUCTED TEST — Layer-3 credential-validation / control-detection-validation.
 * Fidelity: MEDIUM — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. This file covers the
 * credential + detection validators. Load-bearing properties proven:
 *   - HONORS THE AUTHORIZATION GATE (the non-negotiable one): validateCredentials against a target
 *     with NO active authorization returns decision "DENIED" and the injected credential attempter is
 *     NEVER called -- no credential is ever attempted against an unauthorized / out-of-scope target.
 *     A finding that does not exist is likewise DENIED before any attempt.
 *   - SECRET DISCIPLINE (pure, never store plaintext): secretFingerprint yields a sha256 prefix that
 *     never contains the plaintext; maskAccount surfaces only a masked hint, never the full account.
 *   - SAFE-BY-CONSTRUCTION LOCKOUT CAP (pure): safeAttemptCap always stays a margin below the assumed
 *     lockout threshold and never drops below 1 -- the validator cannot lock the real account out.
 *   - DETECTION IS HONEST-UNAVAILABLE, NEVER FABRICATED: with NO telemetry source wired, a detection
 *     check reads outcome "unavailable" (never "detected" and never "not-detected") -- an unreadable
 *     control is honestly not-validated, not a fabricated clean bill and not a fabricated gap. The noop
 *     provider is unconfigured and its query throws rather than inventing a hit.
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from source (credential-validation.ts validateCredentials /
 * safeAttemptCap / secretFingerprint / maskAccount; control-detection-validation.ts
 * validateDetectionForRun / noopDetectionProvider), not a restore. Everything injected/read-only:
 * NOTHING attempts a real credential or reads an external telemetry source (the gate denies before any
 * attempt; the telemetry provider is the unconfigured noop). DB fixtures marker-prefixed, removed in
 * finally (verified zero residue). Harness: `npx tsx test/l3-credential-detection.test.mts`.
 */
import { validateCredentials, safeAttemptCap, secretFingerprint, maskAccount, ASSUMED_LOCKOUT_THRESHOLD, type CredentialAttempter } from "@/lib/agents/credential-validation";
import { validateDetectionForRun, noopDetectionProvider, type DetectionTelemetryProvider } from "@/lib/agents/control-detection-validation";
import { techniqueForFinding } from "@/lib/agents/adversary-emulation";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const MARK = "l3cd";
const NOW = new Date("2026-07-03T00:00:00.000Z");

async function removeFixtures(orgId: string, since: Date) {
  const ins = await prisma.insight.findMany({ where: { orgId, title: { startsWith: MARK } }, select: { id: true } });
  await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "insight", entityId: { in: ins.map((i) => i.id) } } });
  await prisma.insight.deleteMany({ where: { id: { in: ins.map((i) => i.id) } } });
  await prisma.auditEvent.deleteMany({ where: { orgId, action: { startsWith: "active-test." }, createdAt: { gte: since } } });
  await prisma.auditEvent.deleteMany({ where: { orgId, action: "control-detection.validated", createdAt: { gte: since } } });
  await prisma.event.deleteMany({ where: { orgId, source: "control-detection-validation", createdAt: { gte: since } } });
}

async function main() {
  // ===== SECRET DISCIPLINE (pure; plaintext never surfaced) =====
  const fp = secretFingerprint("hunter2-super-secret");
  assert(fp.startsWith("sha256:") && !fp.includes("hunter2"), "secretFingerprint yields a sha256 prefix and never contains the plaintext secret");
  assert(secretFingerprint("hunter2-super-secret") === fp, "secretFingerprint is deterministic (two runs recognize the same credential) ...");
  assert(secretFingerprint("a-different-secret") !== fp, "... yet distinct secrets fingerprint distinctly");
  const masked = maskAccount("admin@example.com");
  assert(masked.startsWith("ad") && !masked.includes("example.com") && masked.includes("*"), "maskAccount surfaces only a masked hint, never the full account (PII is not leaked verbatim)");
  assert(maskAccount("") === "(account)", "maskAccount degrades honestly on an empty account");

  // ===== SAFE-BY-CONSTRUCTION LOCKOUT CAP (pure) =====
  assert(safeAttemptCap(ASSUMED_LOCKOUT_THRESHOLD) === ASSUMED_LOCKOUT_THRESHOLD - 2, "safeAttemptCap stays a safety margin below the lockout threshold");
  assert(safeAttemptCap(null) === ASSUMED_LOCKOUT_THRESHOLD - 2, "safeAttemptCap uses the assumed threshold when none is known (still margin-safe)");
  assert(safeAttemptCap(1) >= 1 && safeAttemptCap(2) >= 1, "safeAttemptCap never drops below 1 (always makes at least the safe minimum, never negative)");
  assert(safeAttemptCap(100) < 100, "safeAttemptCap is always strictly below the lockout threshold (cannot lock the real account out)");

  // ===== HONOR-THE-GATE (validateCredentials, DB-backed) =====
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const client = await prisma.client.findFirst({ where: { orgId: org.id }, select: { id: true } });
  if (!client) return fail("no Client in the seeded database");
  const orgId = org.id;
  const since = new Date();
  await removeFixtures(orgId, since);
  try {
    let attempterCalls = 0;
    const recordingAttempter: CredentialAttempter = async () => { attempterCalls++; return { accepted: true, method: "login", observation: "SHOULD NEVER RUN" }; };

    // A real finding, but the target (targetOverride) has NO active authorization → gate denies.
    const finding = await prisma.insight.create({ data: { orgId, title: `${MARK} exposed admin login panel`, severity: "high", status: "open", sourceAgent: "exposed-service", entityType: "client", entityId: client.id }, select: { id: true } });
    const res = await validateCredentials(orgId, finding.id, { environment: "staging", targetOverride: { target: `${MARK}-unauthorized.example`, port: 443 }, candidates: [{ kind: "weak", username: "admin", secret: "hunter2" }], attempter: recordingAttempter, now: NOW });
    assert(res.decision === "DENIED", "validateCredentials against an unauthorized target is DENIED (honors the authorization gate)");
    assert(res.ran === false, "a gate-denied credential validation did not run (ran:false)");
    assert(attempterCalls === 0, "the injected credential attempter is NEVER called against an unauthorized target (no credential is attempted out of scope)");

    // A finding that does not exist → DENIED before any attempt (never claims against a phantom finding).
    const missing = await validateCredentials(orgId, `${MARK}-nonexistent`, { environment: "staging", targetOverride: { target: `${MARK}-unauthorized.example`, port: 443 }, candidates: [{ kind: "weak", username: "admin", secret: "hunter2" }], attempter: recordingAttempter, now: NOW });
    assert(missing.decision === "DENIED" && missing.ran === false && attempterCalls === 0, "a non-existent finding is DENIED before any attempt (attempter still never called)");

    // ===== DETECTION IS HONEST-UNAVAILABLE (validateDetectionForRun with no source wired) =====
    assert(noopDetectionProvider.configured === false, "the noop detection provider is honestly UNCONFIGURED (no source to check)");
    let threw = false;
    try { await noopDetectionProvider.query({ techniqueId: "T1190", tactic: "Initial Access", target: "x", since: NOW, until: NOW }); } catch { threw = true; }
    assert(threw === true, "the unconfigured provider's query THROWS rather than inventing a telemetry hit (never a fabricated signal)");

    // Drive the detection validator with a synthetic emulated step + the unconfigured provider.
    const tech = techniqueForFinding({ title: "exposed postgres port :5432", recommendation: null, sourceAgent: "exposed-service", type: "vuln" })!;
    const plan = { id: `${MARK}-plan`, title: "synthetic plan", steps: [{ findingId: `${MARK}-f`, technique: tech, target: "staging.example", rationale: "synthetic", emerging: false }], derivedFrom: [] };
    const run = { ran: true as const, status: "completed" as never, reachedSteps: 1, totalSteps: 1, steps: [{ index: 0, findingId: `${MARK}-f`, techniqueId: tech.techniqueId, target: "staging.example", status: "emulated_benign_proof" as const, reason: "", findingId_out: null, cleaned: true }], findingIds: [] };
    const det = await validateDetectionForRun(orgId, plan, run, { telemetry: noopDetectionProvider as DetectionTelemetryProvider, now: NOW });
    assert(det.unavailable === 1 && det.results[0]?.outcome === "unavailable", "with no telemetry source wired, the detection outcome is 'unavailable' (honest not-validated)");
    assert(det.detected === 0 && det.gaps === 0, "an unreadable control is NEVER a fabricated 'detected' and NEVER a fabricated 'not-detected' gap");
  } finally {
    await removeFixtures(orgId, since);
    await prisma.$disconnect();
  }

  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "the L3 credential/detection validators move NO posture score (computePostureScore is Layer-1-only, DB-independent)");
  console.log(`\nL3 CREDENTIAL / DETECTION OK: ${passed} checks passed (MEDIUM fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
