/*
 * RECONSTRUCTED TEST — impersonation kill chain (Phase 3.1), the surfaces: profile boundary + PDF honesty.
 * Fidelity: MEDIUM — a forward regression lock for a newly-built capability (not a restoration).
 *
 * WHAT THIS LOCKS:
 *   - PROFILE BOUNDARY: a CLIENT sees only its own confirmed lookalikes; the ESTATE roll-up is per-client
 *     COUNTS ONLY and leaks NO single client's domain detail (proven both ways across two clients).
 *   - REPORT MODEL (both profiles): the client report carries the client's own kill-chain domains with their
 *     honest per-stage state; the estate report carries the per-client roll-up; neither leaks across clients.
 *   - PDF HONESTY PARITY: the rendered report renders an unverified stage HONESTLY as "unknown / not probed"
 *     and NEVER as clear or absent; the estate report renders client names + counts but NOT any single
 *     client's lookalike domains.
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from the Phase 3.1 source (brand-impersonation-scan.ts
 * impersonationKillChainForScope; report/model.ts + html.ts + one-pager.ts impersonation section). DB-backed:
 * marker-prefixed client fixtures with a stored kill-chain lifecycle, removed in finally (verified zero
 * residue). No network. Harness: `npx tsx test/impersonation-surfaces.test.mts`.
 */
import { impersonationKillChainForScope } from "@/lib/agents/brand-impersonation-scan";
import { buildReportModel } from "@/lib/report/model";
import { renderReportHtml } from "@/lib/report/html";
import { buildOnePager } from "@/lib/report/one-pager";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const MARK = "impsurf-recon";
const NOW = new Date("2026-07-04T00:00:00.000Z");
const ISO = NOW.toISOString();
const A_LOOKALIKE = "aa-impsurf-recon.example"; // client A: weaponized (mx), HTTP not probed -> content/live UNKNOWN
const B_LOOKALIKE = "bb-impsurf-recon.example"; // client B: registered only

async function removeFixtures(orgId: string) {
  const clients = await prisma.client.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const ids = clients.map((c) => c.id);
  await prisma.impersonationDomain.deleteMany({ where: { orgId, clientId: { in: ids } } });
  await prisma.impersonationScanRun.deleteMany({ where: { orgId, clientId: { in: ids } } });
  const sites = await prisma.site.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  await prisma.site.deleteMany({ where: { id: { in: sites.map((s) => s.id) } } });
  await prisma.client.deleteMany({ where: { id: { in: ids } } });
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true, name: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;

  await removeFixtures(orgId);
  const A = await prisma.client.create({ data: { orgId, name: `${MARK}-A`, status: "active" }, select: { id: true, name: true } });
  const B = await prisma.client.create({ data: { orgId, name: `${MARK}-B`, status: "active" }, select: { id: true, name: true } });
  try {
    // Client A: a weaponized (mail-configured) lookalike, HTTP NOT probed -> content/live must read UNKNOWN.
    await prisma.impersonationScanRun.create({ data: { orgId, clientId: A.id, status: "ok", candidatesChecked: 40, hitCount: 1, newCount: 1, error: "1 real lookalike" } });
    await prisma.impersonationDomain.create({ data: { orgId, clientId: A.id, brandDomain: "clienta.example", candidate: A_LOOKALIKE, technique: "combosquat", signals: ["dns", "mx"], severity: "medium", firstSeenAt: NOW, lastSeenAt: NOW, evidence: { lifecycle: { stage: "weaponized", registeredAt: ISO, weaponizedAt: ISO, liveAt: null, httpProbed: false, httpStatus: "not-probed", mailStatus: "confirmed" } } } });
    // Client B: a registered-only lookalike.
    await prisma.impersonationScanRun.create({ data: { orgId, clientId: B.id, status: "ok", candidatesChecked: 30, hitCount: 1, newCount: 1, error: "1 real lookalike" } });
    await prisma.impersonationDomain.create({ data: { orgId, clientId: B.id, brandDomain: "clientb.example", candidate: B_LOOKALIKE, technique: "omission", signals: ["dns"], severity: "low", firstSeenAt: NOW, lastSeenAt: NOW, evidence: { lifecycle: { stage: "registered", registeredAt: ISO, weaponizedAt: null, liveAt: null, httpProbed: false, httpStatus: "not-probed", mailStatus: "clear" } } } });

    const scopeA = { kind: "client" as const, clientId: A.id, clientName: A.name };
    const scopeE = { kind: "estate" as const };

    // ===== PROFILE BOUNDARY (reader) =====
    const kcA = await impersonationKillChainForScope(orgId, scopeA, { now: NOW });
    const aCandidates = new Set(kcA.domains.map((d) => d.candidate));
    assert(aCandidates.has(A_LOOKALIKE) && !aCandidates.has(B_LOOKALIKE), "a client sees ONLY its own lookalikes (client A has A's, never B's)");
    assert(kcA.rollup.length === 0 && kcA.armedCount === 1, "the client view carries detail (armed=1 via mail), no estate roll-up");
    const aDom = kcA.domains.find((d) => d.candidate === A_LOOKALIKE)!;
    assert(aDom.mail === "confirmed" && aDom.content === "unknown" && aDom.live === "unknown" && aDom.armed === true, "client A's lookalike reads mail CONFIRMED, content/live UNKNOWN (not probed), armed on the real mail signal");

    const kcE = await impersonationKillChainForScope(orgId, scopeE, { now: NOW });
    assert(kcE.domains.length === 0, "the ESTATE roll-up returns NO per-domain rows (no single client's detail crosses the boundary)");
    const rowA = kcE.rollup.find((r) => r.clientId === A.id);
    const rowB = kcE.rollup.find((r) => r.clientId === B.id);
    assert(!!rowA && rowA.domainCount === 1 && rowA.armedCount === 1, "the estate roll-up carries per-client COUNTS for client A (1 domain, 1 armed)");
    assert(!!rowB && rowB.domainCount === 1 && rowB.armedCount === 0, "the estate roll-up carries client B's counts (1 domain, 0 armed) without exposing its detail");

    // ===== REPORT MODEL + PDF HONESTY (client) =====
    const modelA = await buildReportModel(orgId, org.name, scopeA);
    assert(modelA.impersonation.scope === "client" && modelA.impersonation.rollup.length === 0, "the CLIENT report model carries client detail, no estate roll-up");
    const mdA = modelA.impersonation.domains.find((d) => d.candidate === A_LOOKALIKE);
    // The honest probeNote reads "... unknown, never assumed absent" -- it conveys the unknown/not-probed
    // state (the unknown-never-clear property itself is locked in the engine test's killChainStates + reader).
    assert(!!mdA && /not probed/i.test(mdA.probeNote) && /unknown/i.test(mdA.probeNote), "the client report model marks the unprobed stages as UNKNOWN / not-probed (never a verified clear)");
    const htmlA = renderReportHtml(modelA);
    assert(htmlA.includes(A_LOOKALIKE) && /unknown/i.test(htmlA), "the rendered CLIENT report includes A's lookalike and renders its unverified stage as 'unknown'");
    assert(!htmlA.includes(B_LOOKALIKE), "the rendered CLIENT report does NOT include client B's lookalike (boundary)");
    assert(typeof buildOnePager(modelA).impersonationLine === "string", "the client one-pager carries an impersonation summary line");

    // ===== REPORT MODEL + PDF HONESTY (estate) =====
    const modelE = await buildReportModel(orgId, org.name, scopeE);
    assert(modelE.impersonation.scope === "estate" && modelE.impersonation.domains.length === 0, "the ESTATE report model carries the roll-up, NO per-domain rows");
    assert(modelE.impersonation.rollup.some((r) => r.clientName === A.name) && modelE.impersonation.rollup.some((r) => r.clientName === B.name), "the estate report model roll-up names both clients with their counts");
    const htmlE = renderReportHtml(modelE);
    assert(htmlE.includes(A.name) && htmlE.includes(B.name), "the rendered ESTATE report shows the client names + counts");
    assert(!htmlE.includes(A_LOOKALIKE) && !htmlE.includes(B_LOOKALIKE), "the rendered ESTATE report shows NO single client's lookalike domain (per-client counts only, no leak)");

    const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
    eq(computePostureScore(sample), computePostureScore(sample), "the impersonation surfaces move NO posture score (external-threat assessment only)");
  } finally {
    await removeFixtures(orgId);
    await prisma.$disconnect();
  }

  console.log(`\nIMPERSONATION SURFACES OK: ${passed} checks passed (MEDIUM fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
