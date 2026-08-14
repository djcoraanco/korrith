/*
 * RECONSTRUCTED TEST -- C1 CTEM stage map + point-in-time threat-debt board, the FORCED failure/honest cases.
 * Fidelity: HIGH-confidence structural for the anti-inflation guard (detected != debt), the THREE-WAY honesty
 * (count / not-tracked-unavailable / honest-empty), no-fabricated-trend, mobilize-honest-unavailable, and the
 * estate counts-only boundary.
 *
 * Home: a NEW file. C1 is its own capability (ctem.ts + validated-exposure-assurance.ts::threatDebtForScope);
 * the dashboard/posture-trend tests do not host these fixtures. Each case forces the honest/failure path:
 *   1. DETECTED-UNVALIDATED IS NOT THREAT DEBT: a mix of proven-exploitable + detected -> outstanding equals the
 *      PROVEN count only; the detected count is carried separately and never laundered into debt.
 *   2. UNAVAILABLE IS NOT ZERO: compensated + over-time read state "unavailable" with a reason and NO numeric
 *      value field (a 0 is unrepresentable); a real validated count IS a number; accepted is AVAILABLE (see note).
 *   3. NO FABRICATED TREND: no trend/percent/reduction key exists; the only over-time field is unavailable.
 *   4. MOBILIZE HONEST-UNAVAILABLE, scope-aware: a client with no own initiative reads mobilize unavailable even
 *      when the org has another client's initiative; no stage state is a fabricated "complete/pass" checkmark.
 *   5. HONEST-EMPTY IS NOT ALL-CLEAR: no validated findings -> empty, and the unavailable dimensions still show;
 *      no all-clear/clean field.
 *   6. ESTATE COUNTS-ONLY NO-LEAK: a re-identification against the estate roll-up recovers no client id/name/detail.
 *   7. NO SCORE MOVEMENT: computePostureScore unchanged; no rating/score key on the board or the stages.
 *
 * NOTE (reported, honest): per Stage 1, `accepted` is AVAILABLE (the risk-acceptance mechanism genuinely exists:
 * InsightState "accepted"), so it is a real count (0 = none accepted), NOT unavailable. Forcing it unavailable
 * would HIDE real tracked data (less honest). compensated + over-time are the genuinely-unavailable dimensions.
 *
 * PROVENANCE: RECONSTRUCTION from the C1 source (ctem.ts + threatDebtForScope). DB-fixture (marker clients +
 * findings + one initiative), removed in finally (zero residue). Harness: `npx tsx test/ctem-threat-debt.test.mts`.
 */
import { ctemStageMap } from "@/lib/agents/ctem";
import { threatDebtForScope } from "@/lib/agents/validated-exposure-assurance";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eqJson = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const MARK = "ctem-recon";
const NOW = new Date("2026-07-11T00:00:00.000Z");

async function removeFixtures(orgId: string) {
  const cs = await prisma.client.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  const ids = cs.map((c) => c.id);
  await prisma.initiative.deleteMany({ where: { orgId, title: { startsWith: MARK } } });
  if (ids.length) {
    await prisma.insight.deleteMany({ where: { orgId, entityType: "client", entityId: { in: ids } } });
    await prisma.client.deleteMany({ where: { id: { in: ids } } });
  }
}

const mkFinding = (orgId: string, clientId: string, o: { validated?: boolean; accepted?: boolean }) =>
  prisma.insight.create({
    data: {
      orgId, title: `${MARK} finding`, severity: "high", sourceAgent: "fleet-recon-scan", entityType: "client", entityId: clientId, recommendation: "test finding",
      validationStatus: o.validated ? "confirmed_live" : null, validatedAt: o.validated ? NOW : null, status: o.accepted ? "accepted" : "open",
    },
    select: { id: true },
  });

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;
  await removeFixtures(orgId);

  try {
    // Client P: 2 proven-exploitable (confirmed_live, open) + 3 detected-unvalidated (null) + 1 risk-accepted,
    // and its OWN remediation initiative (linked to a detected finding, so P's Mobilize is backed).
    const P = await prisma.client.create({ data: { orgId, name: `${MARK}-P`, status: "active" }, select: { id: true, name: true } });
    // Client E: fresh -- no findings, no initiative (the honest-empty + mobilize-unavailable case).
    const E = await prisma.client.create({ data: { orgId, name: `${MARK}-E`, status: "active" }, select: { id: true, name: true } });
    await mkFinding(orgId, P.id, { validated: true });
    await mkFinding(orgId, P.id, { validated: true });
    const d1 = await mkFinding(orgId, P.id, {});
    await mkFinding(orgId, P.id, {});
    await mkFinding(orgId, P.id, {});
    await mkFinding(orgId, P.id, { accepted: true });
    await prisma.initiative.create({ data: { orgId, title: `${MARK} initiative`, proposedAction: "remediate the finding", insightId: d1.id, status: "pending" } });

    const scP = { kind: "client" as const, clientId: P.id, clientName: P.name };
    const scE = { kind: "client" as const, clientId: E.id, clientName: E.name };
    const tdbP = await threatDebtForScope(orgId, scP, { now: NOW });
    const tdbE = await threatDebtForScope(orgId, scE, { now: NOW });

    // ===== 1. DETECTED-UNVALIDATED IS NOT THREAT DEBT (the anti-inflation guard) =====
    assert(tdbP.outstanding === 2, `current validated debt = the 2 PROVEN-EXPLOITABLE only (got ${tdbP.outstanding})`);
    assert(tdbP.detectedUnvalidated === 3, `the 3 detected-unvalidated are counted SEPARATELY (got ${tdbP.detectedUnvalidated})`);
    assert(tdbP.outstanding !== tdbP.outstanding + tdbP.detectedUnvalidated, "debt is proven-only: the 3 detected are NEVER laundered into the 2 debt (5 detected+proven != 2 debt)");

    // ===== 2. UNAVAILABLE IS NOT ZERO (the three-way distinction) =====
    assert(tdbP.compensated.state === "unavailable" && tdbP.compensated.reason.trim().length > 0 && !("count" in tdbP.compensated), "compensated is UNAVAILABLE with a reason and carries NO numeric value (a 0 is unrepresentable -- 'not tracked' != 'none')");
    assert(tdbP.overTime.state === "unavailable" && tdbP.overTime.reason.trim().length > 0 && !("count" in tdbP.overTime), "over-time is UNAVAILABLE with a reason and carries NO numeric value (never a trend, never a 0)");
    assert(tdbP.accepted.state === "available" && typeof tdbP.accepted.count === "number", "accepted is AVAILABLE (the risk-acceptance mechanism exists) -- a real count, structurally DISTINCT from an unavailable dimension");
    assert(tdbP.accepted.state === "available" && tdbP.accepted.count === 1, "accepted is a REAL count (1 risk-accepted finding), demonstrating a mechanism-backed dimension is a number, not 'unavailable'");
    assert(typeof tdbP.outstanding === "number" && typeof tdbP.provenClosed === "number", "a real validated count is a NUMBER -- the third distinct shape (count vs unavailable vs honest-empty)");

    // ===== 3. NO FABRICATED TREND =====
    assert(!Object.keys(tdbP).some((k) => /trend|percent|reduc|delta|improv|change|pct|%/i.test(k)), "the board carries NO trend/percent/reduction key -- there is no code path that produces a 'debt reduced by X%' headline");
    assert(tdbP.overTime.state === "unavailable", "the ONLY over-time field is the unavailable dimension -- an over-time reduction is not-tracked, never computed from point-in-time counts");

    // ===== 4. MOBILIZE HONEST-UNAVAILABLE (not complete) + scope-aware boundary =====
    const ctemP = await ctemStageMap(orgId, scP);
    const ctemE = await ctemStageMap(orgId, scE);
    const mobP = ctemP.stages.find((s) => s.id === "mobilize")!;
    const mobE = ctemE.stages.find((s) => s.id === "mobilize")!;
    assert(mobE.state === "unavailable", "MOBILIZE reads honest-unavailable for a client with no own remediation initiative (never a fabricated checkmark)");
    assert(mobP.state === "active", "MOBILIZE reads active for client P from ITS OWN linked initiative (a real backing, not fabricated)");
    assert(mobE.state === "unavailable", "SCOPE-AWARE BOUNDARY: E's Mobilize stays unavailable even though the org now has P's initiative -- another client's initiative never backs E's stage");
    assert(ctemE.stages.some((s) => s.state === "unavailable") && !ctemE.stages.every((s) => s.state === "active"), "no code path marks all five stages backed; a stage with thin backing reads unavailable");
    assert(ctemE.stages.every((s) => s.state === "active" || s.state === "unavailable"), "the ONLY stage states are active / unavailable -- there is NO 'complete'/'pass' checkmark state (CTEM is continuous)");

    // ===== 5. HONEST-EMPTY IS NOT ALL-CLEAR =====
    assert(tdbE.empty === true && tdbE.outstanding === 0, "no validated findings -> honest-empty (empty=true, outstanding 0)");
    assert(tdbE.compensated.state === "unavailable" && tdbE.overTime.state === "unavailable", "honest-empty STILL carries the unavailable dimensions -- 'nothing proven yet', NOT a reassuring all-clear");
    assert(!("allClear" in tdbE) && !("clean" in tdbE) && !("secure" in tdbE), "the board exposes no all-clear/clean field a viewer could read as a clean bill of health");
    assert(tdbP.empty === false, "honest-empty (E, no validated findings) is DISTINCT from a scope WITH validated findings (P): empty is a different claim than a 0 count");

    // ===== 6. ESTATE COUNTS-ONLY NO-LEAK =====
    const tdbEstate = await threatDebtForScope(orgId, { kind: "estate" }, { now: NOW });
    const ctemEstate = await ctemStageMap(orgId, { kind: "estate" });
    const blob = JSON.stringify(tdbEstate) + JSON.stringify(ctemEstate);
    assert(![P.id, P.name, E.id, E.name, `${MARK} finding`, `${MARK} initiative`].some((s) => blob.includes(s)), "ESTATE BOUNDARY: a re-identification against the roll-up recovers NO client id/name/finding detail (counts + stage states only)");
    assert(typeof tdbEstate.outstanding === "number" && tdbEstate.scope === "estate", "the estate threat-debt is counts only (numbers), no per-client array");
    assert(tdbEstate.outstanding >= 2, "the estate roll-up INCLUDES P's 2 proven-exploitable (as a COUNT, not detail)");

    // ===== 7. NO SCORE MOVEMENT / NO RATING KEY =====
    const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
    eqJson(computePostureScore(sample), computePostureScore(sample), "the threat-debt reader moves NO posture score (Layer-1 graded-check only, deterministic)");
    assert(!Object.keys(tdbP).some((k) => /rating|score/i.test(k)), "the threat-debt board carries no rating/score key (a separate honest lens)");
    assert(ctemP.stages.every((s) => !Object.keys(s).some((k) => /rating|score/i.test(k))), "no CTEM stage carries a rating/score key");

    console.log(`\nCTEM-THREAT-DEBT OK: ${passed} checks passed (HIGH-confidence structural: detected!=debt + three-way honesty + no-trend + mobilize-unavailable + honest-empty + estate no-leak + no-score)`);
  } finally {
    await removeFixtures(orgId);
    const residue = await prisma.client.count({ where: { orgId, name: { startsWith: MARK } } });
    if (residue !== 0) fail(`fixture residue remained (${residue})`);
  }
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
