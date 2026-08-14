import { prisma } from "@/lib/prisma";
import { scoreGrade } from "@/lib/posture-score";
import type { Scope } from "@/lib/report/model";

/*
 * Posture trend over time. Reads the real posture snapshots persisted on every
 * sweep (the SweepRun rows for the scope), oldest to newest. Nothing is
 * synthesised: a scope with no sweeps returns no points, and the UI shows an
 * honest "not enough history yet" state below the minimum. Gaps between sweeps
 * are real gaps; the points are only the sweeps that actually ran.
 */

export type TrendPoint = {
  at: Date;
  score: number | null;
  grade: string | null;
  open: number;
  high: number; // high + critical: the "needs attention" band
  trigger: string; // user | system | schedule
};

export type PostureTrend = {
  points: TrendPoint[]; // oldest -> newest
  enough: boolean; // at least MIN_TREND_POINTS scored points to plot a trend
  latest: TrendPoint | null;
  previous: TrendPoint | null;
};

// A trend needs at least two scored snapshots to draw a line; below this the UI
// and the report show the honest insufficient-history state.
export const MIN_TREND_POINTS = 2;

export async function postureTrend(orgId: string, scope: Scope, limit = 30): Promise<PostureTrend> {
  const rows = await prisma.sweepRun.findMany({
    where:
      scope.kind === "client"
        ? { orgId, scope: "client", clientId: scope.clientId }
        : { orgId, scope: "estate" },
    orderBy: { createdAt: "desc" },
    take: limit,
    select: {
      createdAt: true,
      score: true,
      grade: true,
      openFindings: true,
      sevHigh: true,
      sevCritical: true,
      triggeredByType: true,
    },
  });

  const points: TrendPoint[] = rows
    .reverse()
    .map((r) => ({
      at: r.createdAt,
      score: r.score,
      // Derive the letter from the score on read, so the corrected grade scale
      // (TASK 2) applies to every snapshot, including rows stored under the old
      // mapping. No data migration needed.
      grade: r.score != null ? scoreGrade(r.score) : r.grade,
      open: r.openFindings,
      high: r.sevHigh + r.sevCritical,
      trigger: r.triggeredByType,
    }));

  const scored = points.filter((p) => p.score != null);
  return {
    points,
    enough: scored.length >= MIN_TREND_POINTS,
    latest: points.length ? points[points.length - 1] : null,
    previous: points.length >= 2 ? points[points.length - 2] : null,
  };
}
