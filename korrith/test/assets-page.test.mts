/*
 * RECONSTRUCTED TEST — Phase B: the Assets page data layer (register / mark / boundary).
 * Fidelity: MEDIUM — a correctness lock verifiable against the recovered code.
 *
 * KEY NUANCE (honest): the recovered code already contains Phase B, so this is not an
 * original before/after diff. It locks the Phase B data-layer guarantees that are
 * verifiable now against assetsForScope / registerAsset / markAsset (asset-record.ts).
 * The server actions (assets/actions.ts registerAssetAction / markAssetAction) only
 * wrap these with auth + audit + revalidate; the load-bearing behaviour is the three
 * functions tested here directly.
 *
 * PROVENANCE: RECONSTRUCTION from the living docs (KorrithMasterDoc.md line 713,
 * Korrith-Layer-1-3-Backlog.md line 223; Phase B 50aa090), not a restore (canonical
 * test/ lives only on the suspended GitHub). Provable from the recovered source
 * (asset-record.ts:80-193 assetsForScope / registerAsset / markAsset;
 * domain-verify.ts:65 isDomainScannable).
 *
 * THE PHASE B PROPERTY this proves:
 *   1. A client sees its OWN assets IN FULL (assetsForScope client -> full AssetRow[]);
 *      it never sees another client's assets (boundary).
 *   2. The ESTATE sees a per-client COUNTS-ONLY roll-up (assetCount / crownJewelCount /
 *      verifiedCount + totalAssets); NO single client's asset rows or names/identifiers
 *      are leaked into the estate view.
 *   3. registerAsset: a domain identifier matching a verified, scannable Domain
 *      AUTO-VERIFIES ownership (the existing gate); everything else is operator-asserted
 *      (ownershipVerified=false); an asset with no network address has an HONEST-NULL
 *      identifier.
 *   4. markAsset (PHASE E): writes ONLY the AssetRecord (the source of truth) and leaves the
 *      linked Site UNTOUCHED -- the transitional dual-write is retired. `synced` is derived: a
 *      website asset linked to a Site reports synced=true (read directly by HNDL/blast-radius);
 *      a non-website asset reports synced=false (composes along a grounded edge, honest, never
 *      faked as assessed). A non-positive/absent lifetime is honest-null (never a fabricated date).
 *
 * Harness: `npx tsx test/assets-page.test.mts` (gate step 2). DB-backed. These
 * functions write no events/audits; fixtures are marker-prefixed and removed in a
 * finally block, so the seeded DB is left exactly as found. Exit 0/non-zero.
 */
import { assetsForScope, registerAsset, markAsset } from "@/lib/asset-record";
import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const MARK = "phaseb-recon"; // all-lowercase: registerAsset lowercases the identifier for the domain match

async function removeFixtures(orgId: string) {
  await prisma.assetRecord.deleteMany({ where: { orgId, name: { startsWith: MARK } } });
  const sites = await prisma.site.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const siteIds = sites.map((s) => s.id);
  await prisma.domain.deleteMany({ where: { OR: [{ name: { startsWith: MARK } }, { siteId: { in: siteIds } }] } });
  await prisma.site.deleteMany({ where: { id: { in: siteIds } } });
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const clients = await prisma.client.findMany({ where: { orgId: org.id }, select: { id: true, name: true }, orderBy: { name: "asc" }, take: 2 });
  if (clients.length < 2) return fail("need two clients to prove the boundary");
  const orgId = org.id;
  const [A, B] = clients;
  const scopeA: ActiveScope = { kind: "client", clientId: A.id, clientName: A.name };
  const estate: ActiveScope = { kind: "estate" };

  await removeFixtures(orgId);

  try {
    // Baseline estate roll-up for A (the seed backfilled website assets already count).
    const estate0 = await assetsForScope(orgId, estate);
    if (estate0.kind !== "estate") return fail("estate scope must return an estate roll-up");
    const rollA0 = estate0.rollup.find((r) => r.clientId === A.id);
    const baseCount = rollA0?.assetCount ?? 0;
    const baseCrown = rollA0?.crownJewelCount ?? 0;

    // ===== Part 1: client-full view + estate counts-only boundary =====
    const mk = (clientId: string, suffix: string, crownJewel: boolean) =>
      prisma.assetRecord.create({ data: { orgId, clientId, type: "database", name: `${MARK}-${suffix}`, crownJewel }, select: { id: true } });
    const a1 = await mk(A.id, "a1", true);
    const a2 = await mk(A.id, "a2", false);
    const b1 = await mk(B.id, "b1", false);

    const clientView = await assetsForScope(orgId, scopeA);
    if (clientView.kind !== "client") return fail("client scope must return a client view");
    const cids = new Set(clientView.assets.map((a) => a.id));
    assert(cids.has(a1.id) && cids.has(a2.id), "a client sees its OWN assets in the client view");
    assert(!cids.has(b1.id), "a client NEVER sees another client's assets (boundary)");
    const a1row = clientView.assets.find((a) => a.id === a1.id)!;
    assert(a1row.type === "database" && a1row.name === `${MARK}-a1` && "identifier" in a1row && "ownershipVerified" in a1row, "the client view carries FULL asset rows (type, name, identifier, ownershipVerified)");
    assert(clientView.assets.findIndex((a) => a.id === a1.id) < clientView.assets.findIndex((a) => a.id === a2.id), "the client view orders crown-jewel assets first");

    const estate1 = await assetsForScope(orgId, estate);
    if (estate1.kind !== "estate") return fail("estate scope must return an estate roll-up");
    assert(!("assets" in estate1), "the estate view has NO asset rows (counts-only by construction)");
    assert(!JSON.stringify(estate1).includes(`${MARK}-a1`) && !JSON.stringify(estate1).includes(`${MARK}-b1`), "the estate view leaks NO single client's asset name/identifier");
    const rollA1 = estate1.rollup.find((r) => r.clientId === A.id)!;
    assert(rollA1.assetCount === baseCount + 2 && rollA1.crownJewelCount === baseCrown + 1, "the estate roll-up carries per-client COUNTS (assetCount +2, crownJewelCount +1)");
    assert(Object.keys(rollA1).sort().join(",") === "assetCount,clientId,clientName,crownJewelCount,verifiedCount", "each roll-up entry is counts-only (no per-asset detail)");
    assert(estate1.rollup.some((r) => r.clientId === B.id && r.assetCount >= 1), "the estate roll-up counts client B's asset without exposing its detail");

    // ===== Part 2: registerAsset -- auto-verify vs operator-asserted vs honest-null =====
    // A verified, scannable Domain in this org, so a matching identifier auto-verifies.
    const sv = await prisma.site.create({ data: { orgId, clientId: A.id, name: `${MARK}-site-verified`, crownJewel: false }, select: { id: true } });
    await prisma.domain.create({ data: { orgId, siteId: sv.id, name: `${MARK}-verified.example`, verificationStatus: "verified", verificationEvidence: { method: "test", note: "reconstruction fixture" } } });

    const regVerified = await registerAsset(orgId, { clientId: A.id, type: "website", name: `${MARK}-reg-verified`, identifier: `${MARK}-verified.example` });
    assert(regVerified.ok && regVerified.asset.ownershipVerified === true, "registerAsset AUTO-VERIFIES an identifier matching a verified, scannable Domain (the existing gate)");
    const regAsserted = await registerAsset(orgId, { clientId: A.id, type: "database", name: `${MARK}-reg-asserted`, identifier: `${MARK}-nomatch.example` });
    assert(regAsserted.ok && regAsserted.asset.ownershipVerified === false && regAsserted.asset.identifier === `${MARK}-nomatch.example`, "registerAsset marks a non-matching identifier as operator-asserted (ownershipVerified=false)");
    const regNoNet = await registerAsset(orgId, { clientId: A.id, type: "database", name: `${MARK}-reg-nonet` });
    assert(regNoNet.ok && regNoNet.asset.identifier === null && regNoNet.asset.ownershipVerified === false, "registerAsset gives an asset with no network address an HONEST-NULL identifier");
    const regBadName = await registerAsset(orgId, { clientId: A.id, type: "database", name: "   " });
    assert(!regBadName.ok, "registerAsset rejects an empty name");
    const regBadClient = await registerAsset(orgId, { clientId: "no-such-client", type: "database", name: `${MARK}-x` });
    assert(!regBadClient.ok, "registerAsset rejects an unknown client (boundary)");

    // ===== Part 3 (PHASE E): markAsset writes ONLY the AssetRecord; `synced` is derived (a website asset
    //   the Site-reading exposure surfaces read directly) vs a non-website asset (composes along an edge). =====
    const markNonWeb = await markAsset(orgId, a1.id, { crownJewel: true, dataSensitivityYears: 5 });
    assert(markNonWeb.ok && markNonWeb.synced === false, "marking a NON-WEBSITE asset reports synced=false (composes along a grounded edge, honest -- never faked as assessed)");
    assert(markNonWeb.ok && markNonWeb.asset.crownJewel === true && markNonWeb.asset.dataSensitivityYears === 5, "marking writes the AssetRecord's crownJewel + lifetime");

    // A website AssetRecord linked to a Site reports synced=true (derived: it is read directly by HNDL/blast).
    const sw = await prisma.site.create({ data: { orgId, clientId: A.id, name: `${MARK}-site-wp`, crownJewel: false }, select: { id: true } });
    const arw = await prisma.assetRecord.create({ data: { orgId, clientId: A.id, type: "website", name: `${MARK}-web`, sourceSiteId: sw.id, crownJewel: false }, select: { id: true } });
    const markWeb = await markAsset(orgId, arw.id, { crownJewel: true, dataSensitivityYears: 7 });
    assert(markWeb.ok && markWeb.synced === true, "marking a WEBSITE asset linked to a Site reports synced=true (a website asset the exposure surfaces read directly; the AssetRecord is the source of truth)");
    // PHASE E: the dual-write is RETIRED -- the mark writes ONLY the AssetRecord, so the linked Site is UNCHANGED.
    const swRow = await prisma.site.findUnique({ where: { id: sw.id }, select: { crownJewel: true, dataSensitivityYears: true } });
    assert(swRow?.crownJewel === false && swRow.dataSensitivityYears === null, "the mark leaves the linked Site UNTOUCHED (no write-through) -- the AssetRecord is the single source of truth");

    // Honest-null lifetime: a non-positive or absent lifetime is null, never a fabricated date.
    const markZero = await markAsset(orgId, a2.id, { crownJewel: false, dataSensitivityYears: 0 });
    assert(markZero.ok && markZero.asset.dataSensitivityYears === null, "a non-positive data-sensitivity lifetime is stored as honest-null (no fabricated date)");
  } finally {
    await removeFixtures(orgId);
    await prisma.$disconnect();
  }

  console.log(`\nPHASE B ASSETS-PAGE OK: ${passed} checks passed (Phase B, MEDIUM fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
