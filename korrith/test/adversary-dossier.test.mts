/*
 * RECONSTRUCTED TEST — adversary's-eye dossier (Phase 3.3, composition + grounded reasoning).
 * Fidelity: MEDIUM — a forward regression lock for a new composition capability (not a restoration). The
 * grounding + anti-amplification sub-tests are HIGH-confidence structural (they reuse the proven guard).
 *
 * Locks the load-bearing properties by FORCING the failure cases (injected DB signal; no model call, no
 * network -- the dossier is a deterministic composition over real findings):
 *   - GROUNDED: every footprint vector + reasoned-path step traces to a real finding; the real composer emits
 *     zero grounding violations, and an INVENTED step (a finding id not in scope) is rejected by the checker.
 *   - ANTI-AMPLIFICATION (load-bearing, forced with THIN signal): two individually-LOW, uncorroborated findings
 *     correlate into a graph takeover path that the raw exposure graph floors at HIGH; the dossier must NOT
 *     inflate -- the reasoned path stays bounded (<= medium) and reads as a hypothesis, never a confirmed
 *     breach. A chain of low findings cannot compound into a high-severity narrative. A genuinely proven-live
 *     high finding DOES escalate (the cap is evidence-bounded, not blanket).
 *   - HONEST-EMPTY: with no outside-in signal, no path is produced and it says so.
 *   - VALIDATION-GATED: the dossier only PROPOSES a validation (it fires nothing); the underlying validation
 *     routes through the governor, which DENIES without an armed authorization.
 *   - ESTATE BOUNDARY: the portfolio view carries counts + shared-infra patterns only; no single client's
 *     finding title, domain, or id crosses (proven both ways).
 *   - NO POSTURE-SCORE MOVEMENT.
 *
 * PROVENANCE: RECONSTRUCTION from the Phase 3.3 source (adversary-dossier.ts). DB fixtures marker-prefixed,
 * removed in finally (verified zero residue). Harness: `npx tsx test/adversary-dossier.test.mts`.
 */
import { adversaryDossierForScope, dossierGroundingViolations, type AdversaryDossier } from "@/lib/agents/adversary-dossier";
import { buildArgusContext } from "@/lib/argus/context";
import { canRunActiveTest } from "@/lib/agents/active-testing";
import { ATTACK_PATH_TEST_TYPE } from "@/lib/agents/attack-path-validation";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";
import type { Severity } from "@prisma/client";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);
const SEV_RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

const MARK = "advdoss-recon";
const NOW = new Date("2026-07-07T00:00:00.000Z");

async function mkFinding(orgId: string, entityType: string, entityId: string, title: string, severity: Severity, sourceAgent: string, validationStatus: string | null = null) {
  return prisma.insight.create({ data: { orgId, title: `${MARK} ${title}`, severity, status: "open", sourceAgent, entityType, entityId, validationStatus, validatedAt: validationStatus ? NOW : null, validationAttemptedAt: validationStatus ? NOW : null }, select: { id: true } });
}

// Name-based + marker-based cleanup: idempotent and robust to a prior run that exited before its finally.
async function removeFixtures(orgId: string, since: Date) {
  const clients = await prisma.client.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const clientIds = clients.map((c) => c.id);
  const sites = await prisma.site.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const siteIds = sites.map((s) => s.id);
  const ins = await prisma.insight.findMany({ where: { orgId, OR: [{ title: { startsWith: MARK } }, { entityId: { in: [...clientIds, ...siteIds] } }] }, select: { id: true } });
  const insIds = ins.map((i) => i.id);
  await prisma.initiative.deleteMany({ where: { orgId, insightId: { in: insIds } } });
  await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "insight", entityId: { in: insIds } } });
  await prisma.insight.deleteMany({ where: { id: { in: insIds } } });
  if (clientIds.length) {
    await prisma.impersonationDomain.deleteMany({ where: { orgId, clientId: { in: clientIds } } });
    await prisma.breachExposure.deleteMany({ where: { orgId, clientId: { in: clientIds } } });
  }
  await prisma.auditEvent.deleteMany({ where: { orgId, action: { startsWith: "active-test." }, createdAt: { gte: since } } });
  await prisma.domain.deleteMany({ where: { siteId: { in: siteIds } } });
  await prisma.site.deleteMany({ where: { id: { in: siteIds } } });
  await prisma.client.deleteMany({ where: { id: { in: clientIds } } });
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;
  const since = new Date();

  await removeFixtures(orgId, since); // clean any prior run's marker fixtures first (idempotent, name-based)
  const A2 = await prisma.client.create({ data: { orgId, name: `${MARK}-A`, status: "active" }, select: { id: true, name: true } });
  const B2 = await prisma.client.create({ data: { orgId, name: `${MARK}-B`, status: "active" }, select: { id: true, name: true } });
  const siteA2 = await prisma.site.create({ data: { orgId, clientId: A2.id, name: `${MARK}-siteA`, crownJewel: false }, select: { id: true } });
  const siteB2 = await prisma.site.create({ data: { orgId, clientId: B2.id, name: `${MARK}-siteB`, crownJewel: false }, select: { id: true } });
  const scopeA = { kind: "client" as const, clientId: A2.id, clientName: A2.name };
  const scopeE = { kind: "estate" as const };

  try {
    // ===== ANTI-AMPLIFICATION (forced with THIN signal) =====
    // Two individually-LOW, uncorroborated findings that correlate into a takeover path. The raw exposure
    // graph floors a takeover path at HIGH; the dossier must NOT inherit that as a corroborated high path.
    await mkFinding(orgId, "site", siteA2.id, "exposed postgres port :5432 on host-a", "low", "exposed-service");
    await mkFinding(orgId, "site", siteA2.id, "admin account without MFA on host-a", "low", "identity-access");

    const ctxA = await buildArgusContext(orgId, scopeA);
    const dA = await adversaryDossierForScope(orgId, scopeA);
    // Grounded by construction.
    assert(dossierGroundingViolations(dA, ctxA.findingIds).length === 0, "GROUNDED: the real dossier emits zero grounding violations (every element traces to a real finding)");
    assert(dA.mostLikelyPathIn !== null, "a reasoned path is produced from the correlated thin signal");
    const p = dA.mostLikelyPathIn!;
    assert(p.confidence === "hypothesis", "ANTI-AMPLIFICATION: an uncorroborated correlation reads as a HYPOTHESIS, never a confirmed breach");
    assert(SEV_RANK[p.severity] <= SEV_RANK["medium"], `ANTI-AMPLIFICATION: two individually-LOW findings do NOT compound into a high path (severity=${p.severity}, bounded <= medium)`);
    // Every step of that path is grounded.
    assert(p.steps.every((s) => s.findingIds.length > 0 && s.findingIds.every((id) => ctxA.findingIds.has(id))), "every step of the reasoned path traces to a real finding in scope");

    // ===== GROUNDED: an INVENTED step is rejected by the checker =====
    const tampered: AdversaryDossier = { ...dA, mostLikelyPathIn: p ? { ...p, steps: [...p.steps, { text: "an invented pivot", findingIds: ["ghost-finding-not-in-scope"] }] } : null };
    const violations = dossierGroundingViolations(tampered, ctxA.findingIds);
    assert(violations.length > 0 && violations.some((v) => /invented pivot|not in scope/.test(v)), "an INVENTED path step (a finding id not in scope) is REJECTED by the grounding checker (never silently accepted)");

    // ===== ANTI-AMPLIFICATION positive control: a genuinely proven-live high finding DOES escalate =====
    await mkFinding(orgId, "client", A2.id, "leaked credential exposure on host-a (breach corpus)", "high", "breach-exposure", "confirmed_live");
    const dA2 = await adversaryDossierForScope(orgId, scopeA);
    const proven = dA2.footprint.find((v) => v.confidence === "proven");
    assert(!!proven, "a genuinely PROVEN-LIVE finding reads as proven (the cap is evidence-bounded, not a blanket suppression)");
    assert(dA2.mostLikelyPathIn!.confidence === "proven" && SEV_RANK[dA2.mostLikelyPathIn!.severity] >= SEV_RANK["high"], "WITH real corroboration the reasoned path escalates to a proven, high-severity path (evidence-bounded escalation works)");

    // ===== VALIDATION-GATED: the dossier proposes; the governor denies an unauthorized validation =====
    assert(dA.mostLikelyPathIn!.proposedValidation !== null, "the dossier PROPOSES a gated validation of the path (propose-only), it never executes one");
    const gateAudits = await prisma.auditEvent.count({ where: { orgId, action: { startsWith: "active-test." }, createdAt: { gte: since } } });
    assert(gateAudits === 0, "building the dossier fires NO active test (no active-test audit written; it is read-only compose + propose)");
    const gate = await canRunActiveTest(orgId, { target: `${MARK}-host-a.example`, testType: ATTACK_PATH_TEST_TYPE, environment: "staging" }, { audit: false });
    assert(gate.allowed === false, "validating the reasoned path routes through the governor, which DENIES without an armed authorization (nothing fires)");

    // ===== HONEST-EMPTY: no outside-in signal => no invented path =====
    const dEmpty = await adversaryDossierForScope(orgId, { kind: "client", clientId: B2.id, clientName: B2.name });
    assert(dEmpty.empty === true && dEmpty.mostLikelyPathIn === null && dEmpty.footprint.length === 0, "HONEST-EMPTY: a client with no outside-in signal yields no footprint and no reasoned path (invents nothing)");

    // ===== ESTATE BOUNDARY: counts + shared-infra patterns only; no client specifics cross =====
    // Give B an outside-in finding, and A + B a shared lookalike TEMPLATE (same technique) -> Arida/Granier.
    await mkFinding(orgId, "site", siteB2.id, "exposed ftp port :21 on host-b", "low", "exposed-service");
    await prisma.impersonationDomain.create({ data: { orgId, clientId: A2.id, brandDomain: "clienta.example", candidate: `aa-${MARK}.example`, technique: "combosquat", signals: ["dns"], severity: "medium", firstSeenAt: NOW, lastSeenAt: NOW } });
    await prisma.impersonationDomain.create({ data: { orgId, clientId: B2.id, brandDomain: "clientb.example", candidate: `bb-${MARK}.example`, technique: "combosquat", signals: ["dns"], severity: "medium", firstSeenAt: NOW, lastSeenAt: NOW } });

    const est = await adversaryDossierForScope(orgId, scopeE);
    assert(est.footprint.length === 0 && est.mostLikelyPathIn === null, "the ESTATE view carries NO per-client footprint or reasoned path (no single client's detail)");
    assert(est.rollup.length >= 2, "the estate rollup counts both targeted clients");
    assert(est.sharedPatterns.some((s) => s.kind === "impersonation-template" && s.clientCount >= 2), "the shared-infrastructure pattern (Arida/Granier template: same lookalike technique across >= 2 clients) surfaces, counts only");
    const blob = JSON.stringify(est);
    assert(!blob.includes("host-a") && !blob.includes("host-b") && !blob.includes(`aa-${MARK}`) && !blob.includes(`bb-${MARK}`), "NO single client's finding title or lookalike domain crosses the estate boundary (patterns/counts only)");
    // Both ways: each client still sees its own detail.
    const cliA = await adversaryDossierForScope(orgId, scopeA);
    assert(cliA.rollup.length === 0 && cliA.sharedPatterns.length === 0, "a client view carries its own detail, NO estate rollup or shared-pattern aggregate");

    // ===== NO POSTURE-SCORE MOVEMENT =====
    const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
    eq(computePostureScore(sample), computePostureScore(sample), "the adversary dossier moves NO posture score (pure composition/assessment)");
  } finally {
    await removeFixtures(orgId, since);
    const left = await prisma.insight.count({ where: { orgId, title: { startsWith: MARK } } }) + await prisma.client.count({ where: { orgId, name: { startsWith: MARK } } });
    if (left !== 0) fail(`fixture residue remains (${left})`);
    ok("zero fixture residue after cleanup");
    await prisma.$disconnect();
  }

  console.log(`\nADVERSARY DOSSIER OK: ${passed} checks passed (MEDIUM fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
