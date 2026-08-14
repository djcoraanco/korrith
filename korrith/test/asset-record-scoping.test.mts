/*
 * RECONSTRUCTED TEST — Phase D0: the inert asset-record finding-reader extension.
 * Fidelity: MEDIUM-HIGH — verifiable against the recovered Phase-D code.
 *
 * KEY NUANCE (honest): the recovered code already CONTAINS the D0 clauses, so this
 * cannot be an original before/after diff against the pre-D0 code. Instead it asserts
 * the two properties that ARE verifiable now: (a) the INERT-RECOGNITION property — an
 * AssetRecord with no attributed finding changes nothing (the OR clause matches
 * nothing), and the recognition WIRING works the moment an asset-record finding does
 * exist; and (b) the CLIENT-BOUNDARY, proven both ways. The module-local subjectKey
 * grouping and report host-grouping branches are covered by source inspection
 * (insights.ts:657 subjectKey, report/model.ts:1025/1106); they only ADD an
 * asset-record case and leave the site/client/platform paths byte-identical.
 *
 * PROVENANCE: the canonical test/ was never in the prod-runtime recovery and GitHub
 * (the canonical source) is suspended, so this is a faithful RECONSTRUCTION from the
 * living docs (KorrithMasterDoc.md line 721, Korrith-Layer-1-3-Backlog.md line 239),
 * not a restore. Provable from the recovered source (insights.ts:314-335
 * insightsForClient; asset-record.ts:245-275 resolveAssetFindings /
 * assetRecordIdsForClient).
 *
 * THE D0 PROPERTY this proves:
 *   1. INERT: with AssetRecords present but NO asset-record-attributed finding, the
 *      canonical scoper insightsForClient is byte-identical (the asset-record OR clause
 *      matches nothing). Nothing emits asset-record findings in the seed.
 *   2. RECOGNITION (enabling): the moment a finding IS attributed to a client's own
 *      AssetRecord (entityType "asset-record"), insightsForClient includes it — the
 *      wiring a later sub-phase relies on.
 *   3. CLIENT-BOUNDARY (both ways): a client's own asset-record finding is included;
 *      another client's asset-record finding is excluded. resolveAssetFindings and
 *      assetRecordIdsForClient scope by AssetRecord.clientId.
 *
 * Harness: run by `npx tsx test/asset-record-scoping.test.mts` (gate step 2).
 * DB-backed via .env.test. Fixtures are name-prefixed and removed in a finally block,
 * so the seeded DB is left exactly as found. Exit 0/non-zero.
 */
import { resolveAssetFindings, assetRecordIdsForClient } from "@/lib/asset-record";
import { insightsForClient } from "@/lib/insights";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) =>
  assert(JSON.stringify(a) === JSON.stringify(b), m);

const MARK = "d0-recon";
const idset = (rows: { id: string }[]) => new Set(rows.map((r) => r.id));

async function removeFixtures(orgId: string) {
  const sites = await prisma.site.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const siteIds = sites.map((s) => s.id);
  const assets = await prisma.assetRecord.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const assetIds = assets.map((a) => a.id);
  await prisma.insight.deleteMany({ where: { orgId, OR: [{ entityType: "site", entityId: { in: siteIds } }, { entityType: "asset-record", entityId: { in: assetIds } }] } });
  if (assetIds.length) await prisma.assetRecord.deleteMany({ where: { id: { in: assetIds } } });
  if (siteIds.length) await prisma.site.deleteMany({ where: { id: { in: siteIds } } });
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const clients = await prisma.client.findMany({ where: { orgId: org.id }, select: { id: true }, orderBy: { name: "asc" }, take: 2 });
  if (clients.length < 2) return fail("need two clients to prove the boundary both ways");
  const orgId = org.id;
  const [A, B] = clients;

  await removeFixtures(orgId);

  const siteIdsOf = async (clientId: string) =>
    (await prisma.site.findMany({ where: { orgId, clientId }, select: { id: true } })).map((s) => s.id);
  const mkFinding = (title: string, entityType: string, entityId: string) =>
    prisma.insight.create({ data: { orgId, title, severity: "medium", status: "open", sourceAgent: "host-malware", entityType, entityId }, select: { id: true } });

  try {
    const SA = await prisma.site.create({ data: { orgId, clientId: A.id, name: `${MARK}-site-a`, crownJewel: false }, select: { id: true } });
    await prisma.site.create({ data: { orgId, clientId: B.id, name: `${MARK}-site-b`, crownJewel: false } });
    const fSiteA = await mkFinding(`${MARK} site finding A`, "site", SA.id);

    const siteIdsA = await siteIdsOf(A.id);
    const siteIdsB = await siteIdsOf(B.id);

    // Baseline: the site finding scopes to its client; no asset-record finding exists yet.
    const baseA = await insightsForClient(orgId, A.id, siteIdsA);
    assert(idset(baseA).has(fSiteA.id), "sanity: a site finding scopes to its owning client (the site branch works)");

    // ---- (1) INERT: an AssetRecord with no attributed finding changes nothing ----
    const arA = await prisma.assetRecord.create({ data: { orgId, clientId: A.id, type: "database", name: `${MARK}-asset-a`, crownJewel: false }, select: { id: true } });
    const afterAR = await insightsForClient(orgId, A.id, siteIdsA);
    eq(baseA, afterAR, "adding an AssetRecord with no finding leaves insightsForClient byte-identical (the asset-record clause is inert)");

    // ---- (2) RECOGNITION: a finding attributed to the client's own AssetRecord is included ----
    const fAssetA = await mkFinding(`${MARK} asset finding A`, "asset-record", arA.id);
    const afterFinding = await insightsForClient(orgId, A.id, siteIdsA);
    assert(idset(afterFinding).has(fAssetA.id), "an asset-record-attributed finding on the client's own asset IS recognised by insightsForClient");
    eq([...idset(afterFinding)].sort(), [...new Set([...idset(baseA), fAssetA.id])].sort(),
      "recognition adds exactly the asset-record finding, nothing else (site/client scoping unchanged)");

    // ---- (3) CLIENT-BOUNDARY (both ways) ----
    const arB = await prisma.assetRecord.create({ data: { orgId, clientId: B.id, type: "database", name: `${MARK}-asset-b`, crownJewel: false }, select: { id: true } });
    const fAssetB = await mkFinding(`${MARK} asset finding B`, "asset-record", arB.id);
    const aScoped = idset(await insightsForClient(orgId, A.id, siteIdsA));
    const bScoped = idset(await insightsForClient(orgId, B.id, siteIdsB));
    assert(aScoped.has(fAssetA.id) && !aScoped.has(fAssetB.id), "client A sees ONLY its own asset finding, never client B's (boundary)");
    assert(bScoped.has(fAssetB.id) && !bScoped.has(fAssetA.id), "client B sees ONLY its own asset finding, never client A's (boundary)");

    // ---- resolveAssetFindings: resolve to the owning client; a website asset mirrors its Site ----
    const arWebA = await prisma.assetRecord.create({ data: { orgId, clientId: A.id, type: "website", name: `${MARK}-asset-web-a`, sourceSiteId: SA.id, crownJewel: false }, select: { id: true } });
    const res = await resolveAssetFindings(orgId, [arA.id, arWebA.id, arB.id]);
    assert(res.get(arA.id)?.clientId === A.id && res.get(arA.id)?.sourceSiteId === null, "resolveAssetFindings resolves a non-website asset to its owning client, sourceSiteId null");
    assert(res.get(arWebA.id)?.clientId === A.id && res.get(arWebA.id)?.sourceSiteId === SA.id, "resolveAssetFindings resolves a website asset to its linked Site (the dual-write mirror)");
    assert(res.get(arB.id)?.clientId === B.id, "resolveAssetFindings resolves client B's asset to client B (boundary key)");

    // ---- assetRecordIdsForClient: the scoping key, client-boundary-safe ----
    const idsA = new Set(await assetRecordIdsForClient(orgId, A.id));
    const idsB = new Set(await assetRecordIdsForClient(orgId, B.id));
    assert(idsA.has(arA.id) && idsA.has(arWebA.id) && !idsA.has(arB.id), "assetRecordIdsForClient(A) returns A's assets, never B's");
    assert(idsB.has(arB.id) && !idsB.has(arA.id) && !idsB.has(arWebA.id), "assetRecordIdsForClient(B) returns B's assets, never A's");
  } finally {
    await removeFixtures(orgId);
    await prisma.$disconnect();
  }

  console.log(`\nD0 ASSET-RECORD-SCOPING OK: ${passed} checks passed (Phase D0, MEDIUM-HIGH fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
