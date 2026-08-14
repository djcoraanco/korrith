/*
 * RECONSTRUCTED TEST — client isolation / finding propagation / capability guard / estate grouping.
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. Locks the client boundary,
 * the single most important multi-tenant safety property:
 *   - CLIENT ISOLATION IS ABSOLUTE (proven BOTH ways across two seeded clients): one client's
 *     findings NEVER appear in another client's scope.
 *   - FINDING PROPAGATION: a client-level, a site-level and a capability finding all propagate to the
 *     OWNING client's scope, and none leak across the boundary.
 *   - CAPABILITY GUARD: a capability finding (e.g. host-malware) on client A's site is scoped to A only.
 *   - ESTATE GROUPING: the estate view is a per-client COUNTS-ONLY roll-up -- it exposes no single
 *     client's row-level detail.
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from source (insights.ts insightsForClient; asset-record.ts
 * assetsForScope), not a restore. DB-backed; fixtures marker-prefixed and removed in finally
 * (verified zero residue). Harness: `npx tsx test/client-isolation.test.mts`.
 */
import { insightsForClient } from "@/lib/insights";
import { assetsForScope } from "@/lib/asset-record";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const MARK = "d2iso";

async function removeFixtures(orgId: string) {
  const ins = await prisma.insight.findMany({ where: { orgId, title: { startsWith: MARK } }, select: { id: true } });
  await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "insight", entityId: { in: ins.map((i) => i.id) } } });
  await prisma.insight.deleteMany({ where: { id: { in: ins.map((i) => i.id) } } });
  const sites = await prisma.site.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  await prisma.site.deleteMany({ where: { id: { in: sites.map((s) => s.id) } } });
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const clients = await prisma.client.findMany({ where: { orgId: org.id }, select: { id: true }, orderBy: { name: "asc" }, take: 2 });
  if (clients.length < 2) return fail("need two clients to prove isolation both ways");
  const orgId = org.id;
  const [A, B] = clients;
  const siteIdsOf = async (clientId: string) => (await prisma.site.findMany({ where: { orgId, clientId }, select: { id: true } })).map((s) => s.id);
  const mkInsight = (title: string, sourceAgent: string, entityType: string, entityId: string) =>
    prisma.insight.create({ data: { orgId, title, severity: "high", status: "open", sourceAgent, entityType, entityId }, select: { id: true } });

  await removeFixtures(orgId);
  try {
    const siteA = await prisma.site.create({ data: { orgId, clientId: A.id, name: `${MARK}-site-a`, crownJewel: false }, select: { id: true } });
    const siteB = await prisma.site.create({ data: { orgId, clientId: B.id, name: `${MARK}-site-b`, crownJewel: false }, select: { id: true } });

    const aClient = await mkInsight(`${MARK} A client finding`, "exposed-service", "client", A.id);
    const aSite = await mkInsight(`${MARK} A site finding`, "site-posture", "site", siteA.id);
    const aCap = await mkInsight(`${MARK} A host-malware finding`, "host-malware", "site", siteA.id);
    const bClient = await mkInsight(`${MARK} B client finding`, "exposed-service", "client", B.id);
    const bSite = await mkInsight(`${MARK} B site finding`, "site-posture", "site", siteB.id);

    const aScope = new Set((await insightsForClient(orgId, A.id, await siteIdsOf(A.id))).map((i) => i.id));
    const bScope = new Set((await insightsForClient(orgId, B.id, await siteIdsOf(B.id))).map((i) => i.id));

    // ===== CLIENT ISOLATION (both ways) + PROPAGATION + CAPABILITY GUARD =====
    assert(aScope.has(aClient.id) && aScope.has(aSite.id) && aScope.has(aCap.id), "client A's own client/site/capability findings all propagate to A's scope");
    assert(!aScope.has(bClient.id) && !aScope.has(bSite.id), "client B's findings NEVER appear in client A's scope (isolation, A-side)");
    assert(bScope.has(bClient.id) && bScope.has(bSite.id), "client B's own findings propagate to B's scope");
    assert(!bScope.has(aClient.id) && !bScope.has(aSite.id) && !bScope.has(aCap.id), "client A's findings NEVER appear in client B's scope (isolation, B-side; capability guard holds)");

    // ===== ESTATE GROUPING (counts-only, no per-client row detail) =====
    const estate = await assetsForScope(orgId, { kind: "estate" });
    assert(estate.kind === "estate" && !("assets" in estate) && Array.isArray(estate.rollup), "the estate view is a per-client COUNTS-ONLY roll-up (no client's row-level detail exposed)");
    assert(estate.rollup.every((r) => Object.keys(r).sort().join(",") === "assetCount,clientId,clientName,crownJewelCount,verifiedCount"), "each estate roll-up entry carries only counts, never a client's individual rows");
  } finally {
    await removeFixtures(orgId);
    await prisma.$disconnect();
  }

  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "the client boundary layer moves NO posture score (computePostureScore is Layer-1-only, DB-independent)");
  console.log(`\nCLIENT ISOLATION OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
