/*
 * RECONSTRUCTED TEST — Phase C1 zero-regression (asset overlay).
 * Fidelity: HIGH — directly verifiable against the recovered Phase-D code.
 *
 * PROVENANCE: the canonical test/ was never in the prod-runtime recovery and GitHub
 * (the canonical source) is suspended, so this is a faithful RECONSTRUCTION from the
 * living docs (KorrithMasterDoc.md line 715, Korrith-Layer-1-3-Backlog.md), not a
 * restore of the original bytes. It is verifiable, not a mere regression lock: the
 * property it asserts is provable from the recovered source itself
 * (exposure-graph.ts:333-346 documents the separate-overlay guarantee).
 *
 * WHAT C1 PROVED (the zero-regression guarantee): the asset overlay is a SEPARATE
 * structure that no existing finding-graph consumer reads, so buildExposureGraph and
 * correlateAttackPaths — and therefore every consumer that aggregates them — are
 * byte-identical whether or not any AssetRecord/AssetEdge exists. An asset node with
 * no incident edge is honestly ISOLATED (honest-empty), never a fabricated edge.
 *
 * PHASE-D SCOPING (honest): the recovered code is Phase D (post C2a/C2b/D), where
 * blast-radius and HNDL DO compose GROUNDED asset edges by design (C2a/C2b) — a
 * grounded asset changing them is intended behaviour, NOT a regression. So this test
 * uses a NON-GROUNDED fixture (an isolated asset + one asset->asset edge, never a
 * toSite edge). Under that fixture the enduring C1 invariant holds exactly: all five
 * consumers stay byte-identical while the isolated node reads honest-empty. This is
 * the part of C1 that remains true and is the actual zero-regression guarantee.
 *
 * buildExposureGraph is UNCONDITIONALLY asset-agnostic (it queries only Insight/Site,
 * never AssetRecord/AssetEdge — verifiable in source), so its byte-identity holds for
 * ANY asset data; the report-model exposure aggregation is byte-identical BY
 * CONSTRUCTION because it consumes buildExposureGraph (report/model.ts:1558), which
 * this test proves invariant — the MasterDoc's "nineteen consumers byte-identical by
 * construction" argument.
 *
 * Harness: run by `npx tsx test/asset-graph.test.mts` (gate step 2). DB-backed via
 * DATABASE_URL from .env.test. Exit 0 on pass, non-zero on the first failed check.
 * Self-cleaning: all fixtures are removed in a finally block so the seeded DB is
 * restored and the test is idempotent.
 */
import {
  buildExposureGraph,
  correlateAttackPaths,
  buildAssetGraph,
  assetGraphPortfolio,
} from "@/lib/exposure-graph";
import { hndlForScope } from "@/lib/agents/hndl-exposure";
import { blastRadiusForScope } from "@/lib/agents/blast-radius";
import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) =>
  assert(JSON.stringify(a) === JSON.stringify(b), m);

// A fixed clock so HNDL's year math is deterministic across the baseline and
// with-assets runs (the only non-determinism otherwise would be the wall clock).
const NOW = new Date("2026-07-01T00:00:00.000Z");
const MARK = "c1-recon"; // fixture name prefix, used for pre-clean and teardown

async function removeFixtures(orgId: string) {
  // Edges first (FK), then the records. Matches both by the fixture name prefix.
  const recs = await prisma.assetRecord.findMany({
    where: { orgId, name: { startsWith: MARK } },
    select: { id: true },
  });
  const ids = recs.map((r) => r.id);
  if (ids.length) {
    await prisma.assetEdge.deleteMany({
      where: { orgId, OR: [{ fromAssetId: { in: ids } }, { toAssetId: { in: ids } }] },
    });
    await prisma.assetRecord.deleteMany({ where: { id: { in: ids } } });
  }
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true, name: true } });
  if (!org) return fail("no Org in the seeded database");
  const client = await prisma.client.findFirst({
    where: { orgId: org.id },
    select: { id: true, name: true },
  });
  if (!client) return fail("no Client in the seeded database");
  const orgId = org.id;
  const clientScope: ActiveScope = { kind: "client", clientId: client.id, clientName: client.name };
  const estateScope: ActiveScope = { kind: "estate" };

  // Pre-clean any leftovers from a prior interrupted run so the baseline is honest.
  await removeFixtures(orgId);

  // Snapshot the five consumers with NO overlay present (the baseline truth).
  const snapshot = async () => ({
    graphClient: await buildExposureGraph(orgId, clientScope),
    graphEstate: await buildExposureGraph(orgId, estateScope),
    hndlClient: await hndlForScope(orgId, clientScope, { now: NOW }),
    hndlEstate: await hndlForScope(orgId, estateScope, { now: NOW }),
    blastClient: await blastRadiusForScope(orgId, clientScope),
    blastEstate: await blastRadiusForScope(orgId, estateScope),
  });
  const before = await snapshot();
  const baseGraph = await buildAssetGraph(orgId, client.id, client.name);
  const baseNonWebsite = baseGraph.nodes.length;
  const baseEdges = baseGraph.edges.length;
  const baseIsolated = baseGraph.isolatedNodeIds.length;

  try {
    // Insert a NON-GROUNDED overlay: one isolated asset (no edge) + an asset->asset
    // edge (never a toSite edge, so it cannot enter any blast-radius/HNDL extension).
    const isolated = await prisma.assetRecord.create({
      data: { orgId, clientId: client.id, type: "database", name: `${MARK}-isolated`, crownJewel: false },
      select: { id: true },
    });
    const src = await prisma.assetRecord.create({
      data: { orgId, clientId: client.id, type: "database", name: `${MARK}-src`, crownJewel: false },
      select: { id: true },
    });
    const dst = await prisma.assetRecord.create({
      data: { orgId, clientId: client.id, type: "database", name: `${MARK}-dst`, crownJewel: false },
      select: { id: true },
    });
    const edge = await prisma.assetEdge.create({
      data: {
        orgId, clientId: client.id,
        fromAssetId: src.id, toAssetId: dst.id, // asset->asset, no toSiteId
        relation: "reads from", source: "operator_declared",
      },
      select: { id: true },
    });

    // (1) The load-bearing zero-regression proof: all five consumers byte-identical
    //     with the overlay present.
    const after = await snapshot();
    eq(before.graphClient, after.graphClient, "buildExposureGraph (client) byte-identical with AssetRecord/AssetEdge present");
    eq(before.graphEstate, after.graphEstate, "buildExposureGraph (estate) byte-identical with AssetRecord/AssetEdge present");
    eq(before.hndlClient, after.hndlClient, "hndlForScope (client) byte-identical with the overlay present");
    eq(before.hndlEstate, after.hndlEstate, "hndlForScope (estate) byte-identical with the overlay present");
    eq(before.blastClient, after.blastClient, "blastRadiusForScope (client) byte-identical with the overlay present");
    eq(before.blastEstate, after.blastEstate, "blastRadiusForScope (estate) byte-identical with the overlay present");

    // (2) correlateAttackPaths is pure and takes NO asset input: same findings ->
    //     identical result, reinforcing that the overlay cannot perturb the builder.
    const synthetic = [
      { id: "f1", title: "exposed postgres port :5432", recommendation: null, severity: "high" as const, sourceAgent: "exposed-service", entityType: "site" },
      { id: "f2", title: "privileged account without MFA", recommendation: null, severity: "high" as const, sourceAgent: "identity-access", entityType: "site" },
    ];
    eq(correlateAttackPaths(synthetic), correlateAttackPaths(synthetic), "correlateAttackPaths deterministic and asset-agnostic (takes no asset argument)");

    // (3) Overlay honesty: the edgeless asset is ISOLATED (honest-empty), the edged
    //     pair is not, no edge is fabricated, and the overlay is non-empty.
    const g = await buildAssetGraph(orgId, client.id, client.name);
    assert(g.nodes.length === baseNonWebsite + 3, `buildAssetGraph shows the 3 new non-website nodes (${baseNonWebsite}->${g.nodes.length})`);
    const nIso = g.nodes.find((n) => n.assetId === isolated.id);
    const nSrc = g.nodes.find((n) => n.assetId === src.id);
    const nDst = g.nodes.find((n) => n.assetId === dst.id);
    assert(!!nIso && nIso.isolated === true, "the edgeless asset reads isolated=true (honest-empty, no fabricated reachability)");
    assert(g.isolatedNodeIds.includes(`asset:${isolated.id}`), "the isolated asset appears in isolatedNodeIds");
    assert(!!nSrc && nSrc.isolated === false, "the edge source asset reads isolated=false (incident)");
    assert(!!nDst && nDst.isolated === false, "the edge target asset reads isolated=false (incident)");
    assert(g.edges.length === baseEdges + 1, `exactly the one declared edge is present, none fabricated (${baseEdges}->${g.edges.length})`);
    const e = g.edges.find((x) => x.id === edge.id);
    assert(!!e && e.candidate === true && e.source === "operator_declared", "the operator-declared edge is graded candidate (never inflated to observed)");
    assert(g.empty === false, "the overlay reports non-empty with asset nodes present");

    // (4) Estate roll-up is COUNTS-ONLY (client-boundary): the portfolio exposes node/
    //     edge/isolated counts per client, never a single client's graph detail.
    const portfolio = await assetGraphPortfolio(orgId);
    const roll = portfolio.clients.find((c) => c.clientId === client.id);
    assert(!!roll, "the client appears in the estate asset-graph portfolio roll-up");
    assert(
      roll!.nodeCount === baseNonWebsite + 3 && roll!.edgeCount === baseEdges + 1 && roll!.isolatedCount === baseIsolated + 1,
      "the roll-up carries the correct counts (nodes/edges/isolated)",
    );
    const rollKeys = Object.keys(roll!).sort().join(",");
    assert(
      rollKeys === "clientId,clientName,edgeCount,isolatedCount,nodeCount",
      `the roll-up is counts-only, leaking no per-client graph detail (keys: ${rollKeys})`,
    );

    // (5) Removing the overlay restores the exact baseline (round-trip / no residue).
    await removeFixtures(orgId);
    const restored = await snapshot();
    eq(before.graphClient, restored.graphClient, "removing the overlay restores buildExposureGraph (client) to baseline");
    const gRestored = await buildAssetGraph(orgId, client.id, client.name);
    assert(gRestored.nodes.length === baseNonWebsite, "removing the overlay restores the asset-graph node count to baseline");
  } finally {
    // Always leave the seeded DB exactly as we found it.
    await removeFixtures(orgId);
    await prisma.$disconnect();
  }

  console.log(`\nC1 ASSET-GRAPH OK: ${passed} checks passed (Phase C1 zero-regression, HIGH fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
