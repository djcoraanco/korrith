/*
 * RECONSTRUCTED TEST — Phase C2a: HNDL pays off on a non-website crown-jewel asset.
 * Fidelity: HIGH — directly verifiable against the recovered Phase-D code.
 *
 * PROVENANCE: the canonical test/ was never in the prod-runtime recovery and GitHub
 * (the canonical source) is suspended, so this is a faithful RECONSTRUCTION from the
 * living docs (KorrithMasterDoc.md line 717, Korrith-Layer-1-3-Backlog.md), not a
 * restore. It is verifiable, not a mere regression lock: the property is provable
 * from the recovered source itself (hndl-exposure.ts:177-277, composeAssetFlows).
 *
 * THE THREE C2a HONESTY CONSTRAINTS this proves:
 *   1. REAL-CHANNEL-ONLY: an asset flow emits ONLY for a crown-jewel non-website asset
 *      whose grounded edge reaches a Site with an ASSESSED, quantum-vulnerable channel.
 *      An isolated asset (no edge), an asset->asset edge (reaches no channel), or an
 *      edge to a Site with no assessed channel all stay HONEST-EMPTY (no flow, never a
 *      fabricated channel). [The assessed-but-not-vulnerable branch shares the same
 *      `!channel.exposed` guard (hndl-exposure.ts:223); the channel-less case below
 *      exercises that honest-empty path.]
 *   2. HONEST EDGE GRADE: an operator-declared edge produces a CANDIDATE-grade flow
 *      (asserted, not verified); an evidence-observed edge produces a stronger OBSERVED
 *      flow. The grade is shown and never inflated.
 *   3. ZERO REGRESSION: the website HNDL `flows` / `exposedCount` are byte-identical
 *      whether or not any non-website asset flow exists (assetFlows is a separate,
 *      additive field).
 *
 * Harness: run by `npx tsx test/hndl-asset.test.mts` (gate step 2). DB-backed via
 * DATABASE_URL from .env.test. Read-only against the app (hndlForScope persists
 * nothing); all fixtures are inserted under a name-prefix marker and removed in a
 * finally block, so the seeded DB is left exactly as found. Exit 0/non-zero.
 */
import { hndlForScope } from "@/lib/agents/hndl-exposure";
import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) =>
  assert(JSON.stringify(a) === JSON.stringify(b), m);

const NOW = new Date("2026-07-01T00:00:00.000Z"); // year 2026 => sensitiveUntil = 2026 + lifetime
const LIFETIME = 15; // 2026 + 15 = 2041, well inside the cited 2030-2035 break window => exposed
const MARK = "c2a-recon";

async function removeFixtures(orgId: string) {
  const sites = await prisma.site.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const siteIds = sites.map((s) => s.id);
  const assets = await prisma.assetRecord.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const assetIds = assets.map((a) => a.id);
  await prisma.assetEdge.deleteMany({
    where: { orgId, OR: [{ fromAssetId: { in: assetIds } }, { toAssetId: { in: assetIds } }, { toSiteId: { in: siteIds } }] },
  });
  if (assetIds.length) await prisma.assetRecord.deleteMany({ where: { id: { in: assetIds } } });
  if (siteIds.length) {
    await prisma.event.deleteMany({ where: { orgId, entityType: "site", entityId: { in: siteIds } } });
    await prisma.domain.deleteMany({ where: { siteId: { in: siteIds } } });
    await prisma.site.deleteMany({ where: { id: { in: siteIds } } });
  }
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const client = await prisma.client.findFirst({ where: { orgId: org.id }, select: { id: true, name: true } });
  if (!client) return fail("no Client in the seeded database");
  const orgId = org.id;
  const scope: ActiveScope = { kind: "client", clientId: client.id, clientName: client.name };

  await removeFixtures(orgId); // clean any leftovers from an interrupted run

  // Baseline: the website HNDL flows BEFORE any non-website asset exists.
  const before = await hndlForScope(orgId, scope, { now: NOW });
  const baselineWebsite = { flows: before.flows, exposedCount: before.exposedCount };

  try {
    const mkSite = async (suffix: string, withChannel: boolean) => {
      const site = await prisma.site.create({
        data: { orgId, clientId: client.id, name: `${MARK}-site-${suffix}`, crownJewel: false },
        select: { id: true },
      });
      const domainName = `${MARK}-${suffix}.example`;
      await prisma.domain.create({ data: { orgId, siteId: site.id, name: domainName } });
      if (withChannel) {
        // A site-posture reading with a real (classical, quantum-vulnerable) TLS signal.
        await prisma.event.create({
          data: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: site.id, payload: { tls: { protocol: "TLS 1.2" } } },
        });
      }
      return { id: site.id, domain: domainName };
    };
    const mkAsset = async (suffix: string) =>
      prisma.assetRecord.create({
        data: { orgId, clientId: client.id, type: "database", name: `${MARK}-${suffix}`, crownJewel: true, dataSensitivityYears: LIFETIME },
        select: { id: true },
      });

    const vulnSite = await mkSite("vuln", true); // assessed, quantum-vulnerable channel
    const nochSite = await mkSite("noch", false); // a domain but NO assessed channel

    const isoAsset = await mkAsset("iso"); // crown-jewel, NO edge
    const a2aAsset = await mkAsset("a2a"); // crown-jewel, edge to another ASSET
    const a2aTarget = await mkAsset("a2atgt");
    const nochAsset = await mkAsset("noch"); // crown-jewel, edge to a channel-less Site
    const expoAsset = await mkAsset("expo"); // crown-jewel, edge to the vulnerable Site (operator-declared)
    const obsAsset = await mkAsset("obs"); // crown-jewel, edge to the vulnerable Site (evidence-observed)

    await prisma.assetEdge.create({ data: { orgId, clientId: client.id, fromAssetId: a2aAsset.id, toAssetId: a2aTarget.id, relation: "reads from", source: "operator_declared" } });
    await prisma.assetEdge.create({ data: { orgId, clientId: client.id, fromAssetId: nochAsset.id, toSiteId: nochSite.id, relation: "hosted on", source: "operator_declared" } });
    await prisma.assetEdge.create({ data: { orgId, clientId: client.id, fromAssetId: expoAsset.id, toSiteId: vulnSite.id, relation: "reads from", source: "operator_declared" } });
    await prisma.assetEdge.create({ data: { orgId, clientId: client.id, fromAssetId: obsAsset.id, toSiteId: vulnSite.id, relation: "reads from", source: "evidence_observed" } });

    const after = await hndlForScope(orgId, scope, { now: NOW });
    const flowFor = (id: string) => after.assetFlows.find((f) => f.assetId === id);

    // ---- Constraint 1: REAL-CHANNEL-ONLY (honest-empty where no real channel is reached) ----
    assert(!flowFor(isoAsset.id), "an isolated crown-jewel asset (no edge) produces NO flow (honest-empty)");
    assert(!flowFor(a2aAsset.id), "an asset->asset edge reaches no channel, so it produces NO flow (honest-empty)");
    assert(!flowFor(nochAsset.id), "an edge to a Site with no assessed channel produces NO flow (honest-empty)");
    assert(after.assetFlows.length === 2, "exactly the two real-channel asset flows are emitted, nothing fabricated");

    // ---- Positive: a real vulnerable channel yields a forward-dated exposed flow ----
    const expo = flowFor(expoAsset.id);
    assert(!!expo && expo.state === "exposed", "a crown-jewel asset behind a classical-TLS site yields an EXPOSED forward-dated flow");
    assert(!!expo && expo.reachedDomain === vulnSite.domain, "the flow names the reached vulnerable domain");
    assert(!!expo && expo.channelQuantumExposed === true, "the reached channel is quantum-exposed (real channel, not assumed)");
    assert(!!expo && expo.dataSensitiveUntilYear === 2026 + LIFETIME, `the forward date uses the operator lifetime (sensitive until ${2026 + LIFETIME})`);
    eq(expo?.exposureWindow, { fromYear: 2030, toYear: 2035 }, "the exposure window is the cited 2030-2035 break window (never a single fabricated year)");

    // ---- Constraint 2: HONEST EDGE GRADE (candidate vs observed, never inflated) ----
    assert(!!expo && expo.edgeGrade === "candidate" && expo.edgeSource === "operator_declared", "an operator-declared edge is graded CANDIDATE (asserted, not verified)");
    assert(!!expo && expo.assumptions.some((a) => /candidate data-flow, asserted by the operator, not a verified/i.test(a)), "the candidate flow states it is asserted, not a verified data-flow");
    const obs = flowFor(obsAsset.id);
    assert(!!obs && obs.state === "exposed" && obs.edgeGrade === "observed" && obs.edgeSource === "evidence_observed", "an evidence-observed edge is graded OBSERVED (stronger), never inflated from candidate");
    assert(!!obs && obs.assumptions.some((a) => /observed data-flow/i.test(a)), "the observed flow states it is an observed data-flow");

    // ---- Constraint 3: ZERO REGRESSION (website HNDL byte-identical) ----
    eq(baselineWebsite, { flows: after.flows, exposedCount: after.exposedCount }, "the website HNDL flows/exposedCount are byte-identical with non-website asset flows present");
    assert(after.assetExposedCount === 2, "assetExposedCount reflects exactly the two exposed asset flows (separate additive field)");

    // ---- Round-trip: removing the fixtures restores the exact baseline ----
    await removeFixtures(orgId);
    const restored = await hndlForScope(orgId, scope, { now: NOW });
    eq(baselineWebsite, { flows: restored.flows, exposedCount: restored.exposedCount }, "removing the fixtures restores the website HNDL flows to baseline");
    assert(restored.assetFlows.length === 0, "removing the fixtures leaves no residual asset flows");
  } finally {
    await removeFixtures(orgId);
    await prisma.$disconnect();
  }

  console.log(`\nC2a HNDL-ASSET OK: ${passed} checks passed (Phase C2a, HIGH fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
