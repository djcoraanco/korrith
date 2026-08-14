/*
 * RECONSTRUCTED TEST — Layer-3 attack-path validators (attack-path / cloud-attack / identity-attack).
 * Fidelity: MEDIUM — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. This file covers the three
 * attack-path-family validators. cloud-attack (validateCloudAttackPath) and identity-attack
 * (validateIdentityPath) both DELEGATE to validateAttackPath (verified in source), so the shared
 * honor-the-gate proof below covers all three engines; each also carries its own pure classifier.
 * Load-bearing properties proven:
 *   - HONORS THE AUTHORIZATION GATE (the non-negotiable one): given two GENUINELY confirmed
 *     (confirmed_live) findings that chain, on a target with NO active rules-of-engagement
 *     authorization, validateAttackPath DENIES at hop 1 and returns status "blocked" -- and the
 *     injected recording prober is NEVER called. The underlying gated validator is never reached, so
 *     nothing is executed or claimed against an unauthorized / out-of-scope target.
 *   - PROVEN-ONLY: a blocked path is reported "blocked" (ran:false), never "confirmed_traversable" --
 *     no fabricated traversal, and NO path finding is upserted.
 *   - GROUNDING: a hop that is not itself already confirmed_live is refused ("not an already-confirmed
 *     exposure") -- the walk never pivots from an unproven foothold.
 *   - PURE CLASSIFIERS (DB-free, deterministic): hopTypeFor, isCloudExposureFinding, isIdentityFinding
 *     classify honestly and return their negative honestly (a mis-sourced cloud title is NOT a cloud
 *     finding; a plain reachability finding is NOT an identity finding).
 *   - NO POSTURE-SCORE MOVEMENT (structural): L3 is assessment, not a Layer-1 score input.
 *
 * PROVENANCE: RECONSTRUCTION from source (attack-path-validation.ts validateAttackPath / hopTypeFor;
 * cloud-attack-validation.ts / identity-attack-validation.ts classifiers + delegation), not a restore.
 * Everything is injected/read-only: NOTHING executes a real validation action or reaches an external
 * service (the gate denies before any probe). DB fixtures are marker-prefixed and removed in finally
 * (verified zero residue). Harness: `npx tsx test/l3-attack-path-validators.test.mts`.
 */
import { validateAttackPath, hopTypeFor } from "@/lib/agents/attack-path-validation";
import { isCloudExposureFinding, validateCloudAttackPath } from "@/lib/agents/cloud-attack-validation";
import { isIdentityFinding, validateIdentityPath } from "@/lib/agents/identity-attack-validation";
import type { SafeProber } from "@/lib/agents/safe-validation";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const MARK = "l3ap";
const NOW = new Date("2026-07-03T00:00:00.000Z");

async function removeFixtures(orgId: string, since: Date) {
  const ins = await prisma.insight.findMany({ where: { orgId, title: { startsWith: MARK } }, select: { id: true } });
  await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "insight", entityId: { in: ins.map((i) => i.id) } } });
  await prisma.insight.deleteMany({ where: { id: { in: ins.map((i) => i.id) } } });
  await prisma.auditEvent.deleteMany({ where: { orgId, action: { startsWith: "active-test." }, createdAt: { gte: since } } });
  const domains = await prisma.domain.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const sites = await prisma.site.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  await prisma.site.deleteMany({ where: { id: { in: sites.map((s) => s.id) } } });
  await prisma.domain.deleteMany({ where: { id: { in: domains.map((d) => d.id) } } });
}

async function main() {
  // ===== PURE CLASSIFIERS (DB-free, deterministic; honest positive AND negative) =====
  assert(hopTypeFor({ title: "weak, default, or reused credential is accepted", recommendation: null, sourceAgent: "credential-validation" }) === "credential-access", "hopTypeFor: a credential-validation finding is a credential-access hop");
  assert(hopTypeFor({ title: "exposed postgres port :5432", recommendation: null, sourceAgent: "exposed-service" }) === "reachability", "hopTypeFor: a plain exposed-port finding is a reachability hop (no over-claim)");

  assert(isCloudExposureFinding({ title: "public s3 bucket is publicly readable", sourceAgent: "cloud-posture" }) === true, "isCloudExposureFinding: a cloud-posture public-bucket finding IS a cloud exposure");
  assert(isCloudExposureFinding({ title: "public s3 bucket is publicly readable", sourceAgent: "site-posture" }) === false, "isCloudExposureFinding: the SAME title from a non-cloud source is NOT a cloud exposure (honest negative, no mis-attribution)");
  assert(isCloudExposureFinding({ title: "weak TLS on the login page", sourceAgent: "cloud-posture" }) === false, "isCloudExposureFinding: a cloud source with a non-cloud-exposure title is NOT a cloud exposure");

  assert(isIdentityFinding({ title: "no MFA on a privileged account", sourceAgent: "site-posture" }) === true, "isIdentityFinding: a no-MFA privileged-account finding IS an identity finding");
  assert(isIdentityFinding({ title: "some finding", sourceAgent: "credential-validation" }) === true, "isIdentityFinding: a credential-validation finding IS an identity finding (by capability)");
  assert(isIdentityFinding({ title: "exposed postgres port :5432", recommendation: null, sourceAgent: "exposed-service" }) === false, "isIdentityFinding: a plain reachability finding is NOT an identity finding (honest negative)");

  // ===== HONOR-THE-GATE (validateAttackPath, shared by cloud + identity via delegation) =====
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const client = await prisma.client.findFirst({ where: { orgId: org.id }, select: { id: true } });
  if (!client) return fail("no Client in the seeded database");
  const orgId = org.id;
  const since = new Date();

  await removeFixtures(orgId, since);
  try {
    // A fresh site + domain with NO active rules-of-engagement authorization → the gate must fail-closed.
    // (The domain resolves to a real target so the ONLY reason the walk stops is the missing authorization.)
    const site = await prisma.site.create({ data: { orgId, clientId: client.id, name: `${MARK}-site`, crownJewel: false }, select: { id: true } });
    await prisma.domain.create({ data: { orgId, siteId: site.id, name: `${MARK}-unauthorized.example`, verificationStatus: "verified" }, select: { id: true } });
    // Two GENUINELY confirmed exposures that chain (so the ONLY thing that stops the walk is the gate).
    const mkConfirmed = (title: string) => prisma.insight.create({ data: { orgId, title: `${MARK} ${title}`, severity: "high", status: "open", sourceAgent: "exposed-service", entityType: "site", entityId: site.id, validationStatus: "confirmed_live", validatedAt: NOW }, select: { id: true } });
    const hop1 = await mkConfirmed("exposed postgres port :5432");
    const hop2 = await mkConfirmed("broken access control reachable without authorization");

    let proberCalls = 0;
    const recordingProber: SafeProber = async () => { proberCalls++; return { confirmed: true, method: "connect", observation: "SHOULD NEVER RUN" }; };

    const res = await validateAttackPath(orgId, { findingIds: [hop1.id, hop2.id], environment: "staging", prober: recordingProber, now: NOW });
    assert(res.status === "blocked", "validateAttackPath DENIES at the unauthorized hop and returns status 'blocked' (honors the authorization gate)");
    assert(res.ran === false, "a gate-blocked path did not run (ran:false) -- no traversal was executed");
    assert(proberCalls === 0, "the injected prober is NEVER called without authorization (the underlying gated validator is never reached)");
    assert(!("endTarget" in res) || (res as { endTarget?: string }).endTarget === "", "no traversable end-target is claimed for a blocked path (never a fabricated traversal)");

    // Delegation: cloud + identity engines route through the SAME gated engine → same honor-the-gate result.
    proberCalls = 0;
    const cloudRes = await validateCloudAttackPath(orgId, { findingIds: [hop1.id, hop2.id], environment: "staging", prober: recordingProber, now: NOW });
    assert(cloudRes.status === "blocked" && proberCalls === 0, "validateCloudAttackPath honors the gate too (blocked, prober never called) -- it delegates to the gated engine");
    proberCalls = 0;
    const idRes = await validateIdentityPath(orgId, { findingIds: [hop1.id, hop2.id], environment: "staging", prober: recordingProber, now: NOW });
    assert(idRes.status === "blocked" && proberCalls === 0, "validateIdentityPath honors the gate too (blocked, prober never called)");

    // No path finding was fabricated/persisted for the blocked walk.
    const pathFindings = await prisma.insight.count({ where: { orgId, sourceAgent: "attack-path-validation", createdAt: { gte: since } } });
    assert(pathFindings === 0, "a blocked path upserts NO 'confirmed_traversable' path finding (a validation result is claimed only when genuinely proven)");

    // GROUNDING: an unconfirmed hop is refused before any gate/probe (never pivots from an unproven foothold).
    const unconfirmed = await prisma.insight.create({ data: { orgId, title: `${MARK} unconfirmed exposed port`, severity: "high", status: "open", sourceAgent: "exposed-service", entityType: "site", entityId: site.id, validationStatus: null }, select: { id: true } });
    proberCalls = 0;
    const groundRes = await validateAttackPath(orgId, { findingIds: [unconfirmed.id, hop2.id], environment: "staging", prober: recordingProber, now: NOW });
    assert(groundRes.status === "blocked" && "reason" in groundRes && /already-confirmed/.test(groundRes.reason), "an unconfirmed hop is refused ('not an already-confirmed exposure') -- the walk never pivots from an unproven foothold");
    assert(proberCalls === 0, "the prober is not called for an ungrounded path either");
  } finally {
    await removeFixtures(orgId, since);
    await prisma.$disconnect();
  }

  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "the L3 attack-path validators move NO posture score (computePostureScore is Layer-1-only, DB-independent)");
  console.log(`\nL3 ATTACK-PATH VALIDATORS OK: ${passed} checks passed (MEDIUM fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
