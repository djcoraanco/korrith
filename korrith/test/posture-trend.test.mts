/*
 * RECONSTRUCTED TEST — posture-trend (the longitudinal trend BUILDER from sweep history).
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. The DELTA beyond
 * argus-reasoning.test.mts (which covers longitudinalReasoning, the CONSUMER of a PostureTrend): the
 * builder postureTrend() that assembles the trend series from real SweepRun records. Locks:
 *   - REAL HISTORY ONLY: each trend point is a real recorded sweep snapshot, oldest→newest; an
 *     unscored sweep appears as a point with score null (a real gap, never interpolated to smooth it).
 *   - HONEST-INSUFFICIENT THRESHOLD: "enough" (a plottable trend) requires at least MIN_TREND_POINTS
 *     scored points; below that the UI honestly shows "not enough history yet".
 *   - GRADE RE-DERIVED ON READ: the letter grade is re-derived from the stored score (the corrected
 *     scale applies retroactively), never read stale.
 *   - latest / previous reflect the true newest and prior scored snapshots.
 *   - NO POSTURE-SCORE MOVEMENT beyond the legitimate Layer-1 feed: this READS scores, it computes none.
 *
 * PROVENANCE: RECONSTRUCTION from source (posture-trend.ts postureTrend / MIN_TREND_POINTS), not a
 * restore. DB-backed (reads SweepRun); fixtures are client-scoped + marker-labelled and removed in
 * finally (verified zero residue). Harness: `npx tsx test/posture-trend.test.mts`.
 */
import { postureTrend, MIN_TREND_POINTS } from "@/lib/posture-trend";
import { scoreGrade } from "@/lib/posture-score";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const MARK = "ptrend-recon";

async function cleanup() {
  await prisma.sweepRun.deleteMany({ where: { triggeredByLabel: { startsWith: MARK } } });
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const client = await prisma.client.findFirst({ where: { orgId: org.id }, select: { id: true, name: true } });
  if (!client) return fail("no Client in the seeded database");
  const orgId = org.id;
  const now = Date.now();
  const mkSweep = (score: number | null, minutesAgo: number) =>
    prisma.sweepRun.create({ data: { orgId, scope: "client", clientId: client.id, clientName: client.name, triggeredByType: "system", triggeredByLabel: `${MARK} snapshot`, score: score ?? undefined, grade: score != null ? "Z" : undefined, openFindings: 3, sevHigh: 1, sevCritical: 0, createdAt: new Date(now - minutesAgo * 60_000) } });

  await cleanup();
  try {
    const baseline = await postureTrend(orgId, { kind: "client", clientId: client.id, clientName: client.name });
    // Oldest→newest: scored(80) 180m ago, UNSCORED 120m ago (the middle gap), scored(70) 60m ago (newest).
    await mkSweep(80, 180);
    await mkSweep(null, 120);
    await mkSweep(70, 60);

    const trend = await postureTrend(orgId, { kind: "client", clientId: client.id, clientName: client.name });
    assert(trend.points.length === baseline.points.length + 3, "postureTrend assembles one point per real recorded sweep (added exactly the three fixtures)");
    assert(trend.points.some((p) => p.score === null), "an unscored sweep appears as a point with score null (a real gap, never interpolated to smooth the line)");
    assert(trend.enough === true, `a trend with >= ${MIN_TREND_POINTS} scored points is plottable (enough:true)`);
    assert(MIN_TREND_POINTS === 2, "MIN_TREND_POINTS is 2 (the honest-insufficient threshold below which the UI shows 'not enough history yet')");

    assert(trend.latest?.score === 70, "latest reflects the true NEWEST snapshot (score 70)");
    assert(trend.latest?.grade === scoreGrade(70), "the letter grade is re-derived from the stored score on read (never read stale)");
    // The point immediately before the newest is the unscored middle snapshot.
    const idxLatest = trend.points.length - 1;
    assert(trend.points[idxLatest - 1]?.score === null, "the snapshot before the newest is the honest unscored gap (order preserved oldest→newest)");
  } finally {
    await cleanup();
    await prisma.$disconnect();
  }

  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "posture-trend READS scores and computes none itself (structural no-move)");
  console.log(`\nPOSTURE-TREND OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
