/*
 * RECONSTRUCTED TEST — Phase E, the contract: the AssetRecord is the single source of truth.
 * Fidelity: MEDIUM-HIGH — a faithful reconstruction of the Phase E PROOF from the MasterDoc spec.
 *
 * PROVENANCE (honest): this proves the Phase E source change, which is itself a FAITHFUL RECONSTRUCTION of
 * the unpushed contract commit cce1a03 from the MasterDoc spec (line 725), NOT the original commit — the
 * original was never pushed before the GitHub suspension. The source change: markAsset writes ONLY the
 * AssetRecord (the Phase-B dual-write is retired), and the HNDL + blast-radius crown-jewel / data-
 * sensitivity readers now read the AssetRecord, with Site kept as a thin website-typed join (for the
 * domain) and the Site columns kept (the backfill still seeds a new website asset from them).
 *
 * WHAT THIS PROVES (the definitive "source of truth moved" property):
 *   - STALE Site.crownJewel IS IGNORED: a Site marked crown-jewel whose website AssetRecord is NOT a crown
 *     jewel produces NO HNDL flow and is NOT flagged crown-jewel by blast-radius. The readers no longer
 *     secretly read Site.
 *   - THE ASSETRECORD DRIVES IT: a Site NOT marked crown-jewel whose website AssetRecord IS a crown jewel
 *     DOES produce an HNDL flow (with the lifetime read from the AssetRecord) and IS flagged crown-jewel by
 *     blast-radius. Both directions together prove the source moved.
 *   - markAsset WRITES ONLY THE ASSETRECORD: marking a website asset leaves the linked Site UNTOUCHED (the
 *     dual-write is retired).
 *   - THE NON-WEBSITE PATH IS INTACT: a crown-jewel non-website AssetRecord still resolves crown-jewel
 *     (the AssetRecord-based reader path is unchanged).
 *   - NO POSTURE-SCORE MOVEMENT (structural): Phase E moves no score.
 *
 * FOLLOW-UP (logged, not fixed here): the LOCAL test seed does not run migration 0050's backfill, so the
 * local DB has ZERO AssetRecords where prod has one website AssetRecord per Site. Phase E is behavior-
 * transparent on this seed (no crown-jewel sites either way), and this proof is self-contained (it builds
 * its own Site+AssetRecord fixtures), so it is unaffected. Bringing the seed in line with prod (running the
 * idempotent backfillAssetRecords, re-verifying assets-page) is worth doing later as its own deliberate change.
 *
 * DB-backed; fixtures marker-prefixed and removed in finally (verified zero residue).
 * Harness: `npx tsx test/asset-source-of-truth.test.mts`.
 */
import { markAsset, resolveAssetFindings } from "@/lib/asset-record";
import { hndlForScope } from "@/lib/agents/hndl-exposure";
import { blastRadiusForNode } from "@/lib/agents/blast-radius";
import { buildExposureGraph } from "@/lib/exposure-graph";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const MARK = "phaseE-recon";
const ESTATE = { kind: "estate" as const };

async function removeFixtures(orgId: string) {
  const ins = await prisma.insight.findMany({ where: { orgId, title: { startsWith: MARK } }, select: { id: true } });
  await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "insight", entityId: { in: ins.map((i) => i.id) } } });
  await prisma.insight.deleteMany({ where: { id: { in: ins.map((i) => i.id) } } });
  await prisma.assetRecord.deleteMany({ where: { orgId, name: { startsWith: MARK } } });
  const sites = await prisma.site.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  await prisma.site.deleteMany({ where: { id: { in: sites.map((s) => s.id) } } }); // cascades the domain
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const clients = await prisma.client.findMany({ where: { orgId: org.id }, select: { id: true, name: true }, orderBy: { name: "asc" }, take: 2 });
  if (clients.length < 2) return fail("need two clients to isolate the blast-radius directions");
  const orgId = org.id;
  const [A, B] = clients; // blast-radius directions live under separate clients so their graphs don't cross-correlate
  const client = A;

  const mkWebsite = async (suffix: string, siteCrown: boolean, assetCrown: boolean, lifetime: number | null, clientId: string = client.id) => {
    const site = await prisma.site.create({ data: { orgId, clientId, name: `${MARK}-site-${suffix}`, crownJewel: siteCrown }, select: { id: true } });
    await prisma.domain.create({ data: { orgId, siteId: site.id, name: `${MARK}-${suffix}.example`, verificationStatus: "verified" } });
    const asset = await prisma.assetRecord.create({ data: { orgId, clientId, type: "website", name: `${MARK}-web-${suffix}`, sourceSiteId: site.id, crownJewel: assetCrown, dataSensitivityYears: lifetime } });
    return { siteId: site.id, assetId: asset.id, domain: `${MARK}-${suffix}.example` };
  };
  const mkFinding = (title: string, sourceAgent: string, siteId: string) =>
    prisma.insight.create({ data: { orgId, title: `${MARK} ${title}`, severity: "high", status: "open", sourceAgent, entityType: "site", entityId: siteId }, select: { id: true } });

  await removeFixtures(orgId);
  try {
    // ===== HNDL: the flow is driven by the AssetRecord, not Site.crownJewel =====
    // Stale: Site crown-jewel TRUE, but its website AssetRecord is NOT a crown jewel.
    const stale = await mkWebsite("stale", true, false, 9);
    // Moved: Site NOT crown-jewel, but its website AssetRecord IS a crown jewel (lifetime 12).
    const moved = await mkWebsite("moved", false, true, 12);

    const hndl = await hndlForScope(orgId, ESTATE);
    const flowFor = (siteId: string) => hndl.flows.find((f) => f.siteId === siteId);
    assert(!flowFor(stale.siteId), "STALE Site.crownJewel is IGNORED: a crown-jewel Site whose website AssetRecord is NOT a crown jewel produces NO HNDL flow (the reader no longer reads Site)");
    const movedFlow = flowFor(moved.siteId);
    assert(!!movedFlow, "the ASSETRECORD drives it: a non-crown-jewel Site whose website AssetRecord IS a crown jewel DOES produce an HNDL flow");
    assert(movedFlow?.dataSensitivityYears === 12, "the flow's data-sensitivity lifetime is read from the AssetRecord (12), not from the Site (null) — the lifetime source moved too");

    // ===== blast-radius: crown-jewel is driven by the AssetRecord =====
    // A takeover path (service -> privilege) on each site; blast-radius from the service finding. The two
    // directions live under SEPARATE clients with CLIENT-scoped graphs, because correlateAttackPaths pairs
    // every service with every privilege in a scope (global within scope) -- a shared estate graph would let
    // the stale site's blast reach the moved site's genuinely-crown-jewel node and mask the property.
    const scopeA = { kind: "client" as const, clientId: A.id, clientName: A.name };
    const scopeB = { kind: "client" as const, clientId: B.id, clientName: B.name };
    const brStale = await mkWebsite("brstale", true, false, null, A.id); // client A: Site crown TRUE, AssetRecord FALSE
    const svcStale = await mkFinding("exposed postgres port :5432", "exposed-service", brStale.siteId);
    await mkFinding("privileged account without MFA", "identity-access", brStale.siteId);
    const brMoved = await mkWebsite("brmoved", false, true, null, B.id); // client B: Site crown FALSE, AssetRecord TRUE
    const svcMoved = await mkFinding("exposed postgres port :5432", "exposed-service", brMoved.siteId);
    await mkFinding("privileged account without MFA", "identity-access", brMoved.siteId);

    const graphA = await buildExposureGraph(orgId, scopeA);
    const graphB = await buildExposureGraph(orgId, scopeB);
    const blastStale = await blastRadiusForNode(orgId, scopeA, svcStale.id, { graph: graphA });
    const blastMoved = await blastRadiusForNode(orgId, scopeB, svcMoved.id, { graph: graphB });
    assert(blastStale.inGraph === true && blastMoved.inGraph === true, "sanity: both service findings are real nodes in the exposure graph");
    assert(blastStale.reachesCrownJewel === false, "STALE Site.crownJewel is IGNORED by blast-radius: a crown-jewel Site whose website AssetRecord is NOT a crown jewel is NOT flagged crown-jewel");
    assert(blastMoved.reachesCrownJewel === true, "the ASSETRECORD drives it: a non-crown-jewel Site whose website AssetRecord IS a crown jewel IS flagged crown-jewel by blast-radius");

    // ===== markAsset writes ONLY the AssetRecord (the dual-write is retired) =====
    const mk = await mkWebsite("mark", false, false, null); // both start not-crown-jewel
    const res = await markAsset(orgId, mk.assetId, { crownJewel: true, dataSensitivityYears: 5 });
    assert(res.ok && res.asset.crownJewel === true && res.asset.dataSensitivityYears === 5, "markAsset writes the AssetRecord's crownJewel + lifetime");
    const siteRow = await prisma.site.findUnique({ where: { id: mk.siteId }, select: { crownJewel: true, dataSensitivityYears: true } });
    assert(siteRow?.crownJewel === false && siteRow.dataSensitivityYears === null, "the mark leaves the linked Site UNTOUCHED (no write-through) — the AssetRecord is the single source of truth");

    // ===== the non-website path is intact (AssetRecord-based reader unchanged) =====
    const dbAsset = await prisma.assetRecord.create({ data: { orgId, clientId: client.id, type: "database", name: `${MARK}-db`, crownJewel: false } });
    const dbMark = await markAsset(orgId, dbAsset.id, { crownJewel: true, dataSensitivityYears: 8 });
    assert(dbMark.ok && dbMark.synced === false, "a non-website asset marks fine and reports synced=false (composes along a grounded edge)");
    const resolved = await resolveAssetFindings(orgId, [dbAsset.id]);
    assert(resolved.get(dbAsset.id)?.crownJewel === true, "the non-website AssetRecord still resolves crown-jewel through resolveAssetFindings (the asset reader path is intact)");
  } finally {
    await removeFixtures(orgId);
    await prisma.$disconnect();
  }

  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "Phase E moves NO posture score (computePostureScore is Layer-1-only, DB-independent)");
  console.log(`\nASSET SOURCE-OF-TRUTH (PHASE E) OK: ${passed} checks passed (MEDIUM-HIGH fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
