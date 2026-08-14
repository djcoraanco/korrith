/*
 * RECONSTRUCTED TEST — the active-testing execution boundary (authorization gate).
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * This is the MOST SAFETY-CRITICAL surface in the product: Layer-3 active testing may act on a
 * target, so the load-bearing property is that NOTHING acts without a valid, in-scope, armed,
 * in-window authorization, and the gate is FAIL-CLOSED. These are regression locks derived from
 * the current source behaviour plus the honest-states discipline, NOT restorations of the
 * original assertions. They lock:
 *   - FAIL-CLOSED GATE (canRunActiveTest): no target / no test type / unknown environment / a
 *     target with no covering rules-of-engagement authorization are all DENIED.
 *   - THE HARNESS NEVER ACTS (runNoOpActiveTest): on a DENIED target it returns
 *     performedAction:false; the boundary is proven, never exercised.
 *   - NEVER PROBES WITHOUT AUTHORIZATION (validateFinding): with no authorization the injected
 *     prober is NEVER called (the gate is consulted FIRST; the probe runs only inside ALLOWED).
 *   - RoE CONSENT INTEGRITY: the active-test consent content hash is deterministic; a tampered
 *     consent text hashes differently (the signed consent cannot be silently altered).
 *
 * PROVENANCE: RECONSTRUCTION from source (active-testing.ts canRunActiveTest; active-test-harness.ts;
 * safe-validation.ts validateFinding; active-testing-agreement.ts), not a restore.
 * canRunActiveTest is called with {audit:false} (DB-read-only) for the pure denials; the one
 * harness run + the validateFinding fixture (Site/Domain/Insight + audit rows) are marker-cleaned
 * in a finally block. The injected prober guarantees NOTHING executes a real test action.
 * Harness: `npx tsx test/active-testing-gate.test.mts`.
 */
import { canRunActiveTest } from "@/lib/agents/active-testing";
import { runNoOpActiveTest } from "@/lib/agents/active-test-harness";
import { validateFinding } from "@/lib/agents/safe-validation";
import { activeTestConsentContentHash, ACTIVE_TEST_CONSENT_TEMPLATE } from "@/lib/agents/active-testing-agreement";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const MARK = "at-recon";
const UNAUTH_TARGET = "at-recon-unauth.example";
const FINDING_DOMAIN = "at-recon.example";
const noAudit = { audit: false } as const;

async function removeFixtures(orgId: string) {
  const ins = await prisma.insight.findMany({ where: { orgId, title: { startsWith: MARK } }, select: { id: true } });
  const insIds = ins.map((i) => i.id);
  await prisma.auditEvent.deleteMany({ where: { orgId, entityType: { in: ["active-test-gate", "active-test-probe"] }, entityId: { in: [UNAUTH_TARGET, FINDING_DOMAIN, ...insIds] } } });
  await prisma.insight.deleteMany({ where: { id: { in: insIds } } });
  const sites = await prisma.site.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const siteIds = sites.map((s) => s.id);
  await prisma.domain.deleteMany({ where: { OR: [{ name: { startsWith: MARK } }, { siteId: { in: siteIds } }] } });
  await prisma.site.deleteMany({ where: { id: { in: siteIds } } });
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const client = await prisma.client.findFirst({ where: { orgId: org.id }, select: { id: true } });
  if (!client) return fail("no Client in the seeded database");
  const orgId = org.id;

  // ===== FAIL-CLOSED GATE (DB-read-only, audit:false) =====
  const noTarget = await canRunActiveTest(orgId, { target: "", testType: "safe-validation", environment: "staging" }, noAudit);
  assert(noTarget.allowed === false && /no target/i.test(noTarget.reason), "no target supplied => DENIED (fail-closed)");
  const noType = await canRunActiveTest(orgId, { target: "x.example", testType: "", environment: "staging" }, noAudit);
  assert(noType.allowed === false && /no test type/i.test(noType.reason), "no test type supplied => DENIED (fail-closed)");
  const badEnv = await canRunActiveTest(orgId, { target: "x.example", testType: "safe-validation", environment: "nowhere" }, noAudit);
  assert(badEnv.allowed === false && /unknown environment/i.test(badEnv.reason), "an unknown environment => DENIED (fail-closed)");
  const unauth = await canRunActiveTest(orgId, { target: UNAUTH_TARGET, testType: "safe-validation", environment: "staging" }, noAudit);
  assert(unauth.allowed === false && /authorization|kill-switch/i.test(unauth.reason), "a target with NO covering rules-of-engagement authorization => DENIED (never acts without authorization)");

  await removeFixtures(orgId);
  try {
    // ===== THE HARNESS NEVER ACTS =====
    const harness = await runNoOpActiveTest(orgId, { target: UNAUTH_TARGET, testType: "safe-validation", environment: "staging" });
    assert(harness.decision === "DENIED" && harness.performedAction === false, "the no-op harness DENIES an unauthorized target and performs NO action (performedAction:false)");

    // ===== NEVER PROBES WITHOUT AUTHORIZATION (injected prober must not be called) =====
    const site = await prisma.site.create({ data: { orgId, clientId: client.id, name: `${MARK}-site`, crownJewel: false }, select: { id: true } });
    await prisma.domain.create({ data: { orgId, siteId: site.id, name: FINDING_DOMAIN } });
    const insight = await prisma.insight.create({ data: { orgId, title: `${MARK} finding`, severity: "high", status: "open", sourceAgent: "exposed-service", entityType: "site", entityId: site.id }, select: { id: true } });
    let proberCalled = false;
    const result = await validateFinding(orgId, insight.id, { environment: "staging", prober: async () => { proberCalled = true; return { confirmed: true, method: "test", observation: "should never run" }; } });
    assert(result.ran === false && result.decision === "DENIED", "validateFinding on an unauthorized target does not run (ran:false, DENIED)");
    assert(proberCalled === false, "the injected prober is NEVER called without authorization (the gate is consulted FIRST; no probe without ALLOWED)");
    const row = await prisma.insight.findUnique({ where: { id: insight.id }, select: { validationStatus: true } });
    assert(row?.validationStatus == null, "an unauthorized finding gains NO validation status (never a fabricated validation)");

    // ===== RoE CONSENT INTEGRITY =====
    const h = activeTestConsentContentHash();
    assert(/^[0-9a-f]{64}$/.test(h) && h === activeTestConsentContentHash(ACTIVE_TEST_CONSENT_TEMPLATE.text), "the consent content hash is deterministic over the template text");
    assert(activeTestConsentContentHash(ACTIVE_TEST_CONSENT_TEMPLATE.text + " tampered") !== h, "a tampered consent text hashes differently (the signed consent cannot be silently altered)");
  } finally {
    await removeFixtures(orgId);
    await prisma.$disconnect();
  }

  console.log(`\nACTIVE-TESTING GATE OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
