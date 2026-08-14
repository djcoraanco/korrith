/*
 * RECONSTRUCTED TEST — Phase C2b: blast-radius & attack-path compose over grounded asset edges.
 * Fidelity: HIGH — directly verifiable against the recovered Phase-D code.
 *
 * PROVENANCE: the canonical test/ was never in the prod-runtime recovery and GitHub
 * (the canonical source) is suspended, so this is a faithful RECONSTRUCTION from the
 * living docs (KorrithMasterDoc.md line 719, Korrith-Layer-1-3-Backlog.md), not a
 * restore. It is verifiable, not a mere regression lock: the property is provable
 * from the recovered source itself (blast-radius.ts:153-162, assetExtensionsBehindSites
 * and attackPathAssetExtensions in exposure-graph.ts:472-539).
 *
 * THE C2b PROPERTY this proves:
 *   1. GROUNDED-EDGE-ONLY: a non-website asset enters a blast radius or an attack path
 *      ONLY along a real AssetEdge to a Site that is in the blast / on the path. An
 *      isolated asset (no edge) and an asset edged behind a DIFFERENT (out-of-blast)
 *      Site both appear NOT AT ALL (isolated = absent; no fabricated reachability).
 *   2. HONEST GRADE: an operator-declared edge is CANDIDATE, an evidence-observed edge
 *      is OBSERVED (stronger), never inflated.
 *   3. ZERO REGRESSION: the blast-radius "website" reasoning (every field except the
 *      additive assetExtensions) and the underlying exposure graph are byte-identical
 *      whether or not any asset edge exists.
 *   4. NO SCORE: the posture score reads ONLY Layer-1 graded checks
 *      (computePostureScore is a pure, DB-independent function of GradedCheck[]), so the
 *      asset overlay cannot move it (score-discipline by construction); blast-radius is
 *      an assessment (assessment:true), never a proven score input.
 *
 * Harness: run by `npx tsx test/attack-path-validation.test.mts` (gate step 2).
 * DB-backed via .env.test. Read-only against the app (blast-radius/attack-path persist
 * nothing); all fixtures are name-prefixed and removed in a finally block, so the
 * seeded DB is left exactly as found. Exit 0/non-zero.
 */
import { blastRadiusForNode } from "@/lib/agents/blast-radius";
import { buildExposureGraph, attackPathAssetExtensions } from "@/lib/exposure-graph";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) =>
  assert(JSON.stringify(a) === JSON.stringify(b), m);

const MARK = "c2b-recon";

async function removeFixtures(orgId: string) {
  const sites = await prisma.site.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const siteIds = sites.map((s) => s.id);
  const assets = await prisma.assetRecord.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const assetIds = assets.map((a) => a.id);
  await prisma.assetEdge.deleteMany({ where: { orgId, OR: [{ fromAssetId: { in: assetIds } }, { toAssetId: { in: assetIds } }, { toSiteId: { in: siteIds } }] } });
  if (assetIds.length) await prisma.assetRecord.deleteMany({ where: { id: { in: assetIds } } });
  if (siteIds.length) {
    await prisma.insight.deleteMany({ where: { orgId, entityType: "site", entityId: { in: siteIds } } });
    await prisma.site.deleteMany({ where: { id: { in: siteIds } } });
  }
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const client = await prisma.client.findFirst({ where: { orgId: org.id }, select: { id: true } });
  if (!client) return fail("no Client in the seeded database");
  const orgId = org.id;
  const scope: ActiveScope = { kind: "estate" };
  const sampleChecks: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];

  await removeFixtures(orgId);

  try {
    // Graph fixtures: one Site with a service + privilege finding => a graph-classified
    // takeover path (exercises both blast-radius and attack-path). A second Site is the
    // out-of-blast target for the negative case.
    const mkSite = (suffix: string) => prisma.site.create({ data: { orgId, clientId: client.id, name: `${MARK}-site-${suffix}`, crownJewel: false }, select: { id: true } });
    const S = await mkSite("main");
    const S2 = await mkSite("other");
    const mkFinding = (title: string, sourceAgent: string, siteId: string) =>
      prisma.insight.create({ data: { orgId, title, severity: "high", status: "open", sourceAgent, entityType: "site", entityId: siteId }, select: { id: true } });
    const fSvc = await mkFinding("exposed postgres port :5432", "exposed-service", S.id);
    const fPriv = await mkFinding("privileged account without MFA", "identity-access", S.id);

    // Baseline (no asset overlay): the blast, the exposure graph, the attack-path map, and the score.
    const scoreBefore = computePostureScore(sampleChecks);
    const graph0 = await buildExposureGraph(orgId, scope);
    const blast0 = await blastRadiusForNode(orgId, scope, fSvc.id, { graph: graph0 });
    const pathExt0 = await attackPathAssetExtensions(orgId, scope, graph0);
    assert(blast0.inGraph === true, "sanity: the service finding is a real node in the exposure graph");
    assert(blast0.assetExtensions.length === 0, "baseline: no asset overlay exists, so the blast carries no asset extensions");

    // Add the asset overlay: two assets grounded-edged behind S (candidate + observed), one isolated
    // asset (no edge), and one asset edged behind the OUT-OF-BLAST Site S2.
    const mkAsset = (suffix: string) => prisma.assetRecord.create({ data: { orgId, clientId: client.id, type: "database", name: `${MARK}-${suffix}`, crownJewel: false }, select: { id: true } });
    const aCand = await mkAsset("cand");
    const aObs = await mkAsset("obs");
    const aIso = await mkAsset("iso");
    const aOther = await mkAsset("other");
    await prisma.assetEdge.create({ data: { orgId, clientId: client.id, fromAssetId: aCand.id, toSiteId: S.id, relation: "reads from", source: "operator_declared" } });
    await prisma.assetEdge.create({ data: { orgId, clientId: client.id, fromAssetId: aObs.id, toSiteId: S.id, relation: "reads from", source: "evidence_observed" } });
    await prisma.assetEdge.create({ data: { orgId, clientId: client.id, fromAssetId: aOther.id, toSiteId: S2.id, relation: "reads from", source: "operator_declared" } });

    const graph1 = await buildExposureGraph(orgId, scope);
    const blast1 = await blastRadiusForNode(orgId, scope, fSvc.id, { graph: graph1 });
    const pathExt1 = await attackPathAssetExtensions(orgId, scope, graph1);
    const scoreAfter = computePostureScore(sampleChecks);

    // ---- (1) GROUNDED-EDGE-ONLY + (2) HONEST GRADE (blast-radius) ----
    const bx = new Map(blast1.assetExtensions.map((e) => [e.assetId, e]));
    assert(bx.has(aCand.id) && bx.has(aObs.id), "assets grounded-edged behind the compromised Site enter the blast radius");
    assert(!bx.has(aIso.id), "an isolated asset (no edge) does NOT enter the blast radius (isolated = absent)");
    assert(!bx.has(aOther.id), "an asset edged behind a DIFFERENT (out-of-blast) Site does NOT enter this blast radius");
    assert(bx.get(aCand.id)?.edgeGrade === "candidate" && bx.get(aCand.id)?.edgeSource === "operator_declared", "the operator-declared edge is graded CANDIDATE (never inflated)");
    assert(bx.get(aObs.id)?.edgeGrade === "observed" && bx.get(aObs.id)?.edgeSource === "evidence_observed", "the evidence-observed edge is graded OBSERVED (stronger)");

    // ---- (1) GROUNDED-EDGE-ONLY (attack-path) ----
    const pathAssetIds0 = new Set(Object.values(pathExt0).flat().map((e) => e.assetId));
    const pathAssetIds1 = new Set(Object.values(pathExt1).flat().map((e) => e.assetId));
    assert(!pathAssetIds0.has(aCand.id) && !pathAssetIds0.has(aObs.id), "baseline: the attack path carries no asset extensions before any edge exists");
    assert(pathAssetIds1.has(aCand.id) && pathAssetIds1.has(aObs.id), "the grounded assets extend the attack path that touches their Site");
    assert(!pathAssetIds1.has(aIso.id) && !pathAssetIds1.has(aOther.id), "no isolated or out-of-path asset extends the attack path (grounded-edge-only)");

    // ---- (3) ZERO REGRESSION (website reasoning + the graph, byte-identical) ----
    const stripExt = (b: typeof blast1) => { const { assetExtensions, ...rest } = b; return rest; };
    eq(stripExt(blast0), stripExt(blast1), "the blast-radius website reasoning (every field but assetExtensions) is byte-identical with the asset overlay present");
    eq(graph0, graph1, "the exposure graph is byte-identical with the asset overlay present (asset-agnostic builder)");

    // ---- (4) NO SCORE ----
    eq(scoreBefore, scoreAfter, "the posture score is unchanged by the asset overlay (computePostureScore reads only Layer-1 graded checks; DB-independent, so no AssetRecord/AssetEdge can move it)");
    assert(scoreBefore.score !== null, "sanity: the sample posture score is a real number");
    assert(blast1.assessment === true, "blast-radius is an assessment (assessment:true), never a proven score input");

    // ---- Round-trip: removing the overlay restores the baseline exactly ----
    await removeFixtures(orgId);
    // Recreate just the graph findings so the baseline graph is comparable (assets gone).
    const S3 = await prisma.site.create({ data: { orgId, clientId: client.id, name: `${MARK}-site-main`, crownJewel: false }, select: { id: true } });
    const fSvc2 = await mkFinding("exposed postgres port :5432", "exposed-service", S3.id);
    await mkFinding("privileged account without MFA", "identity-access", S3.id);
    const blastR = await blastRadiusForNode(orgId, scope, fSvc2.id);
    assert(blastR.assetExtensions.length === 0, "with the asset overlay removed, the blast radius carries no asset extensions again");
  } finally {
    await removeFixtures(orgId);
    await prisma.$disconnect();
  }

  console.log(`\nC2b BLAST/ATTACK-PATH OK: ${passed} checks passed (Phase C2b, HIGH fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
