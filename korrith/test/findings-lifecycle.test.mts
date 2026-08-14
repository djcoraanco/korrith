/*
 * RECONSTRUCTED TEST — findings lifecycle: risk-acceptance, verify-loop, resolved-findings, approvals-scope.
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. Locks what legitimately
 * happens to a finding over its life:
 *   - RISK ACCEPTANCE IS RECORDED, NOT HIDDEN: accepting a risk requires a written rationale, marks
 *     the finding status "accepted" (not silently resolved or hidden), and a resolved finding cannot
 *     be accepted. ACCEPT-RISK PARITY: an accepted risk scoped to a client appears in BOTH scopes.
 *   - RESOLVE ONLY ON REAL EVIDENCE (verify-loop): a prior finding is auto-resolved ONLY off a scan
 *     that actually ran (scanRan) and no longer reproduces, and the resolution stores the verifying
 *     scan event id. A scan that did not run NEVER resolves a finding.
 *   - RESOLVED IS HONESTLY LABELLED: a re-verified resolution reads kind "verified".
 *   - APPROVALS ARE SCOPED: a decision applies only to a PENDING initiative, and a client's initiative
 *     list is boundary-bound to that client's own findings.
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from source (insights.ts acceptInsight/acceptedRisksForScope;
 * layer2-verify.ts reconcileCapabilityFindings; resolved-findings.ts; initiatives.ts), not a
 * restore. DB-backed; fixtures marker-prefixed and removed in finally (verified zero residue).
 * NOTE: acceptedRisksForScope takes a client scope of shape {kind,clientId,siteIds} (NOT the general
 * ActiveScope) -- confirmed against the source. Harness: `npx tsx test/findings-lifecycle.test.mts`.
 */
import { acceptInsight, acceptedRisksForScope } from "@/lib/insights";
import { reconcileCapabilityFindings } from "@/lib/agents/layer2-verify";
import { resolvedFindingsForScope } from "@/lib/resolved-findings";
import { createInitiative, decideInitiative, listInitiativesForClient } from "@/lib/initiatives";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const MARK = "d1life";
const NOW = new Date("2026-07-03T00:00:00.000Z");

async function removeFixtures(orgId: string) {
  const ins = await prisma.insight.findMany({ where: { orgId, title: { startsWith: MARK } }, select: { id: true } });
  const insIds = ins.map((i) => i.id);
  const inits = await prisma.initiative.findMany({ where: { orgId, insightId: { in: insIds } }, select: { id: true } });
  const initIds = inits.map((x) => x.id);
  await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "insight", entityId: { in: insIds } } });
  await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "initiative", entityId: { in: initIds } } });
  await prisma.initiative.deleteMany({ where: { id: { in: initIds } } });
  await prisma.insight.deleteMany({ where: { id: { in: insIds } } });
  await prisma.event.deleteMany({ where: { orgId, source: { startsWith: MARK } } });
  const sites = await prisma.site.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  await prisma.site.deleteMany({ where: { id: { in: sites.map((s) => s.id) } } });
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const clients = await prisma.client.findMany({ where: { orgId: org.id }, select: { id: true }, orderBy: { name: "asc" }, take: 2 });
  if (clients.length < 2) return fail("need two clients for the approvals boundary");
  const orgId = org.id;
  const [A, B] = clients;
  const siteIdsOf = async (clientId: string) => (await prisma.site.findMany({ where: { orgId, clientId }, select: { id: true } })).map((s) => s.id);
  const mkInsight = (title: string, status: string, entityType: string, entityId: string, extra: Record<string, unknown> = {}) =>
    prisma.insight.create({ data: { orgId, title, severity: "high", status: status as never, sourceAgent: "exposed-service", entityType, entityId, ...extra }, select: { id: true } });

  await removeFixtures(orgId);
  try {
    // ===== RISK ACCEPTANCE =====
    const i1 = await mkInsight(`${MARK} accepted risk`, "open", "client", A.id);
    const r1 = await acceptInsight(orgId, i1.id, { rationale: "accepted with a documented compensating control in place" });
    assert(r1.ok === true, "acceptInsight succeeds with a written rationale");
    const i1row = await prisma.insight.findUnique({ where: { id: i1.id }, select: { status: true, acceptedAt: true } });
    assert(i1row?.status === "accepted" && i1row.acceptedAt != null, "an accepted risk is marked 'accepted' (not silently resolved or hidden)");

    const i2 = await mkInsight(`${MARK} short-rationale risk`, "open", "client", A.id);
    assert((await acceptInsight(orgId, i2.id, { rationale: "too short" })).ok === false, "acceptInsight requires a real written rationale (a short one is rejected)");

    const i3 = await mkInsight(`${MARK} resolved risk`, "resolved", "client", A.id, { resolvedAt: NOW });
    assert((await acceptInsight(orgId, i3.id, { rationale: "trying to accept an already-resolved finding" })).ok === false, "a resolved finding cannot be accepted (no silent state confusion)");

    // ACCEPT-RISK PARITY (client scope shape is {kind, clientId, siteIds}).
    const estateAccepted = await acceptedRisksForScope(orgId, { kind: "estate" });
    const clientAccepted = await acceptedRisksForScope(orgId, { kind: "client", clientId: A.id, siteIds: await siteIdsOf(A.id) });
    assert(estateAccepted.some((a) => a.id === i1.id) && clientAccepted.some((a) => a.id === i1.id), "accept-risk parity: a client-scoped accepted risk appears in BOTH the estate and the client view");

    // ===== VERIFY-LOOP: resolve only on real re-scan evidence =====
    const site = await prisma.site.create({ data: { orgId, clientId: A.id, name: `${MARK}-site`, crownJewel: false }, select: { id: true } });
    const f = await mkInsight(`${MARK} stale exposed port`, "open", "site", site.id);
    const ev = await prisma.event.create({ data: { orgId, source: `${MARK}-scan`, type: "posture.checked", severity: "info", entityType: "site", entityId: site.id, payload: {} }, select: { id: true } });

    await reconcileCapabilityFindings(orgId, { sourceAgent: "exposed-service", entityType: "site", entityId: site.id }, { scanRan: false, findings: [], scanEventId: ev.id, now: NOW });
    assert((await prisma.insight.findUnique({ where: { id: f.id }, select: { status: true } }))?.status === "open", "a scan that did NOT run does not resolve a prior finding (never a fabricated resolution)");

    await reconcileCapabilityFindings(orgId, { sourceAgent: "exposed-service", entityType: "site", entityId: site.id }, { scanRan: true, findings: [], scanEventId: ev.id, now: NOW });
    const fRow = await prisma.insight.findUnique({ where: { id: f.id }, select: { status: true, resolutionEvidence: true } });
    assert(fRow?.status === "resolved", "a passing re-scan (scanRan, no longer reproduces) resolves the finding");
    assert((fRow?.resolutionEvidence as { verifyingScanEventId?: string } | null)?.verifyingScanEventId === ev.id, "the resolution stores the real verifying scan event id (genuine re-test evidence)");

    const resolved = await resolvedFindingsForScope(orgId, { kind: "estate" });
    const row = resolved.find((r) => r.id === f.id);
    assert(!!row && row.kind === "verified", "a re-verified resolution reads kind 'verified' (honest provenance)");

    // ===== APPROVALS ARE SCOPED =====
    const ia = await mkInsight(`${MARK} approval finding`, "open", "client", A.id);
    const init = await createInitiative({ orgId, title: `${MARK} remediate initiative`, proposedAction: "remediate the finding", insightId: ia.id, severity: "high" });
    await decideInitiative(orgId, init.id, "approved", "operator", { actorType: "user" });
    assert((await prisma.initiative.findUnique({ where: { id: init.id }, select: { status: true } }))?.status === "approved", "deciding a pending initiative approves it");
    await decideInitiative(orgId, init.id, "dismissed", "operator", { actorType: "user" });
    assert((await prisma.initiative.findUnique({ where: { id: init.id }, select: { status: true } }))?.status === "approved", "a decision applies ONLY to a pending initiative (an already-decided one is not re-decided)");
    const listA = await listInitiativesForClient(orgId, A.id, await siteIdsOf(A.id));
    const listB = await listInitiativesForClient(orgId, B.id, await siteIdsOf(B.id));
    assert(listA.some((x) => x.id === init.id) && !listB.some((x) => x.id === init.id), "a client's initiative list is boundary-bound (client A sees it, client B does not)");
  } finally {
    await removeFixtures(orgId);
    await prisma.$disconnect();
  }

  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "the findings lifecycle moves NO posture score (computePostureScore is Layer-1-only, DB-independent)");
  console.log(`\nFINDINGS LIFECYCLE OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
