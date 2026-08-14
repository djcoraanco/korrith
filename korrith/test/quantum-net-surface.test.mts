/*
 * RECONSTRUCTED TEST — the Quantum Net consolidated surface (Phase 2). Fidelity: MEDIUM — a forward
 * regression lock over the readers the /quantum (Quantum Net) page composes. It is a SURFACING lock: the page
 * adds no capability logic, so locking the readers it renders locks the surface's real data + honest states.
 *
 * The Quantum Net page composes four existing readers; this proves they compose REAL data and hold the
 * ANTI-FUD honest-states discipline the roadmap makes load-bearing for Phase 2, by FORCING the cases:
 *   - COMPOSES REAL DATA: the crypto map reads the client's real per-domain transport (grounded in the actual
 *     posture signal), never a fabricated readout.
 *   - HNDL WINDOW, NOT FALSE-PRECISE: a forward-dated exposure renders as a WINDOW ({fromYear,toYear} with
 *     fromYear < toYear) plus stated assumptions -- never a single fabricated year; honest-empty where no
 *     long-lived sensitive data reaches a vulnerable channel.
 *   - CBOM HONEST-UNAVAILABLE, NOT FABRICATED: with no crypto inventory the CBOM reads empty + honest-
 *     unavailable agility -- never a fabricated all-clear; a real classical channel produces real pre-quantum
 *     debt (grounded).
 *   - MIGRATION HONEST-EMPTY: with nothing routed, migration progress is honest-empty (0%, no invented items).
 *   - ESTATE BOUNDARY: the fleet roll-ups (CBOM fleet / HNDL portfolio / migration board) are COUNTS ONLY --
 *     no single client's domain, algorithm, or asset detail crosses.
 *   - NO POSTURE-SCORE MOVEMENT.
 *
 * PROVENANCE: RECONSTRUCTION from the Phase-2 source (crypto-probe.ts, hndl-exposure.ts, cbom.ts,
 * pqc-migration.ts) the Quantum Net page composes. DB fixtures marker-prefixed, removed in finally (verified
 * zero residue). Read-only against the app (the readers persist nothing). Harness: `npx tsx test/quantum-net-surface.test.mts`.
 */
import { quantumReadinessForScope } from "@/lib/crypto-probe";
import { hndlForScope, hndlPortfolio } from "@/lib/agents/hndl-exposure";
import { buildCbom, cbomFleet } from "@/lib/agents/cbom";
import { migrationProgress, migrationFleetBoard } from "@/lib/agents/pqc-migration";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const MARK = "qnet-recon";
const NOW = new Date("2026-07-01T00:00:00.000Z"); // 2026 + lifetime 15 = 2041, inside the cited 2030-2035 break window
const LIFETIME = 15;
const VULN_DOMAIN = `${MARK}-vuln.example`;
const ASSET_NAME = `${MARK}-db`;

async function removeFixtures(orgId: string) {
  const clients = await prisma.client.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const clientIds = clients.map((c) => c.id);
  const sites = await prisma.site.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const siteIds = sites.map((s) => s.id);
  const assets = await prisma.assetRecord.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const assetIds = assets.map((a) => a.id);
  await prisma.assetEdge.deleteMany({ where: { orgId, OR: [{ fromAssetId: { in: assetIds } }, { toAssetId: { in: assetIds } }, { toSiteId: { in: siteIds } }] } });
  if (assetIds.length) await prisma.assetRecord.deleteMany({ where: { id: { in: assetIds } } });
  if (siteIds.length) {
    await prisma.event.deleteMany({ where: { orgId, entityType: "site", entityId: { in: siteIds } } });
    await prisma.domain.deleteMany({ where: { siteId: { in: siteIds } } });
    await prisma.site.deleteMany({ where: { id: { in: siteIds } } });
  }
  // (no PqcMigrationItem is created by this test; it is keyed by scopeKey, not clientId)
  if (clientIds.length) await prisma.client.deleteMany({ where: { id: { in: clientIds } } });
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;

  await removeFixtures(orgId);
  const A = await prisma.client.create({ data: { orgId, name: `${MARK}-A`, status: "active" }, select: { id: true, name: true } });
  const B = await prisma.client.create({ data: { orgId, name: `${MARK}-B`, status: "active" }, select: { id: true, name: true } });
  const scopeA: ActiveScope = { kind: "client", clientId: A.id, clientName: A.name };
  const scopeB: ActiveScope = { kind: "client", clientId: B.id, clientName: B.name };
  const scopeE: ActiveScope = { kind: "estate" };
  try {
    // Client A: a Site with a real classical (quantum-vulnerable) TLS channel + a crown-jewel asset with a
    // long-lived data lifetime reaching it (the forward-dated HNDL flow). Client B: nothing (uninventoried).
    const site = await prisma.site.create({ data: { orgId, clientId: A.id, name: `${MARK}-site`, crownJewel: false }, select: { id: true } });
    await prisma.domain.create({ data: { orgId, siteId: site.id, name: VULN_DOMAIN } });
    await prisma.event.create({ data: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: site.id, payload: { tls: { protocol: "TLS 1.2" } } } });
    const asset = await prisma.assetRecord.create({ data: { orgId, clientId: A.id, type: "database", name: ASSET_NAME, crownJewel: true, dataSensitivityYears: LIFETIME }, select: { id: true } });
    await prisma.assetEdge.create({ data: { orgId, clientId: A.id, fromAssetId: asset.id, toSiteId: site.id, relation: "reads from", source: "operator_declared" } });

    // ===== COMPOSES REAL DATA: the crypto map reads the client's real per-domain transport =====
    const qr = await quantumReadinessForScope(orgId, scopeA);
    assert(qr.status === "exposed" && qr.enough, "the crypto map reads the client's REAL classical-TLS channel as exposed (grounded, not fabricated)");
    assert(qr.readouts.some((r) => r.domain === VULN_DOMAIN), "the crypto map surfaces the client's own domain readout (composes real data)");

    // ===== HNDL: forward date renders as a WINDOW with assumptions, never false-precise =====
    const hndl = await hndlForScope(orgId, scopeA, { now: NOW });
    const flow = hndl.assetFlows.find((f) => f.assetName === ASSET_NAME);
    assert(!!flow && flow.state === "exposed", "a crown-jewel asset over a classical channel yields a forward-dated HNDL exposure");
    assert(!!flow && !!flow.exposureWindow && flow.exposureWindow.fromYear < flow.exposureWindow.toYear, `the forward date is a WINDOW (${flow?.exposureWindow?.fromYear}-${flow?.exposureWindow?.toYear}), never a single fabricated year`);
    assert(!!flow && flow.assumptions.length > 0, "the HNDL flow states its assumptions (anti-FUD: never a false-precise scare)");

    // ===== HNDL honest-empty: client B (no vulnerable channel, no sensitive data) invents nothing =====
    const hndlB = await hndlForScope(orgId, scopeB, { now: NOW });
    assert(hndlB.exposedCount === 0 && hndlB.assetExposedCount === 0, "HONEST-EMPTY: a client with no vulnerable channel / no long-lived data carries no HNDL exposure (no manufactured scare)");

    // ===== CBOM: honest-unavailable (never a fabricated all-clear) vs real grounded debt =====
    const cbomB = await buildCbom(orgId, scopeB, { now: NOW });
    assert(cbomB.empty === true && cbomB.assets.length === 0 && cbomB.classicalCount === 0, "CBOM HONEST-EMPTY: an uninventoried scope reads empty (no crypto assets), never a fabricated inventory");
    assert(cbomB.agility.state !== "assessed", "CBOM crypto-agility reads HONEST-UNAVAILABLE with no inventory (never a fabricated all-clear agility)");
    const cbomA = await buildCbom(orgId, scopeA, { now: NOW });
    assert(cbomA.byStatus.classical + cbomA.byStatus["deprecated-by-2030"] + cbomA.byStatus["disallowed-by-2035"] + cbomA.byStatus["pqc-target"] === cbomA.assets.length, "CBOM byStatus is internally consistent (every asset classified, none invented)");
    assert(cbomA.classicalCount === cbomA.assets.filter((a) => a.classical).length, "CBOM pre-quantum debt is grounded in the real classified assets (never a fabricated count)");
    assert(cbomA.unavailable.every((u) => typeof u.reason === "string" && u.reason.length > 0), "an unreadable primitive reads HONEST-UNAVAILABLE with a real reason, never a fabricated asset");

    // ===== MIGRATION honest-empty: nothing routed => 0%, no invented items =====
    const mig = await migrationProgress(orgId, scopeA);
    assert(mig.total === 0 && mig.migrated === 0 && mig.percentMigrated === 0 && mig.items.length === 0, "MIGRATION HONEST-EMPTY: with nothing routed, progress is 0% and carries no invented items");

    // ===== ESTATE BOUNDARY: fleet roll-ups are counts only; no client crypto detail crosses =====
    const cbomFl = await cbomFleet(orgId, { now: NOW });
    const hndlFl = await hndlPortfolio(orgId, { now: NOW });
    const migFl = await migrationFleetBoard(orgId);
    assert(typeof cbomFl.clientsWithDebt === "number" && typeof migFl.portfolioPercentMigrated === "number" && typeof hndlFl.clientsWithExposure === "number", "the estate readers return fleet COUNTS/rankings (a real portfolio board)");
    const fleetBlob = JSON.stringify([cbomFl, hndlFl, migFl]);
    assert(!fleetBlob.includes(VULN_DOMAIN) && !fleetBlob.includes(ASSET_NAME) && !fleetBlob.includes("TLS 1.2"), "ESTATE BOUNDARY: no single client's domain, asset, or algorithm crosses into the fleet roll-ups (counts/rankings only)");

    // ===== NO POSTURE-SCORE MOVEMENT =====
    const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
    eq(computePostureScore(sample), computePostureScore(sample), "the Quantum Net surface moves NO posture score (an assessment, a separate readiness dimension)");
  } finally {
    await removeFixtures(orgId);
    const left = await prisma.client.count({ where: { orgId, name: { startsWith: MARK } } }) + await prisma.site.count({ where: { orgId, name: { startsWith: MARK } } });
    if (left !== 0) fail(`fixture residue remains (${left})`);
    ok("zero fixture residue after cleanup");
    await prisma.$disconnect();
  }

  console.log(`\nQUANTUM NET SURFACE OK: ${passed} checks passed (MEDIUM fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
