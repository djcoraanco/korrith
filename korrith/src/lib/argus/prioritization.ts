import type { Severity } from "@prisma/client";

import type { PostureTrend } from "@/lib/posture-trend";

// Structural minimums so both the typed ArgusFinding and a raw Insight row can be ranked /
// reasoned over without coupling this module to either.
type RankableFinding = { id: string; title: string; severity: Severity };
type DatedFinding = { severity: Severity; createdAt: Date };

/*
 * Argus prioritization quality (Part C). Two grounded, deterministic layers over the real
 * findings and the recorded sweep history:
 *
 *   (i) Longitudinal reasoning: regressions (new or worse since the last sweep), aging
 *       (findings persisting across N sweeps), velocity (rate of new findings), and trajectory
 *       (improving or worsening), all read from the RECORDED history, never projected.
 *
 *  (ii) Business-context weighting: the per-client flags (commerce, EU market, criticality)
 *       fold into Argus's risk RANKING so the same technical severity ranks higher on a
 *       higher-business-impact asset. This affects prioritization ONLY and never moves the
 *       deterministic posture score (which is a pure function of the graded Layer 1 checks).
 *
 * Risk-acceptance is respected by construction: these read the OPEN findings only (an accepted
 * finding is not in the open set), so Argus never counts an accepted risk as new or aging.
 */

// ---- business-context weighting (prioritization only) ----------------------

export type BusinessContext = { commerce: boolean; euMarket: boolean; criticality: string };

export const CRITICALITY_WEIGHT: Record<string, number> = { standard: 0, elevated: 0.3, critical: 0.6 };

// The business-impact multiplier for a client's RANKING. Base 1.0, raised by the real
// per-client flags. Bounded and deterministic. NEVER applied to the posture score.
export function businessWeight(ctx: BusinessContext): number {
  let w = 1;
  if (ctx.commerce) w += 0.3;
  if (ctx.euMarket) w += 0.2;
  w += CRITICALITY_WEIGHT[ctx.criticality] ?? 0;
  return Math.round(w * 100) / 100;
}

export function businessWeightLabel(ctx: BusinessContext): string {
  const parts: string[] = [];
  if (ctx.criticality === "critical") parts.push("critical asset");
  else if (ctx.criticality === "elevated") parts.push("elevated criticality");
  if (ctx.commerce) parts.push("commerce");
  if (ctx.euMarket) parts.push("EU market");
  return parts.length ? parts.join(", ") : "standard business impact";
}

const SEV_WEIGHT: Record<Severity, number> = { critical: 100, high: 70, medium: 40, low: 15, info: 5 };

export type RankedFinding = { id: string; title: string; severity: Severity; baseScore: number; rankScore: number };

// Rank findings by technical severity scaled by the business weight. Pure and deterministic
// (ties broken by severity then id). The same finding ranks HIGHER under a higher business
// weight, but the underlying severity (and the posture score) is unchanged.
export function businessRankedFindings(findings: RankableFinding[], weight: number): RankedFinding[] {
  return findings
    .map((f) => ({ id: f.id, title: f.title, severity: f.severity, baseScore: SEV_WEIGHT[f.severity], rankScore: Math.round(SEV_WEIGHT[f.severity] * weight * 100) / 100 }))
    .sort((a, b) => b.rankScore - a.rankScore || SEV_WEIGHT[b.severity] - SEV_WEIGHT[a.severity] || a.id.localeCompare(b.id));
}

// ---- longitudinal reasoning (recorded history only) ------------------------

// Findings persisting across at least this many recorded sweeps are "aging".
export const AGING_SWEEP_THRESHOLD = 3;

export type Trajectory = "improving" | "worsening" | "flat" | "insufficient";

export type LongitudinalReasoning = {
  enough: boolean; // at least two recorded sweeps to compare
  sweeps: number;
  // Change since the immediately previous sweep (the regression signal).
  regression: { openDelta: number; highDelta: number; scoreDelta: number | null; isRegression: boolean };
  newSinceLastSweep: number; // open findings created after the previous sweep
  aging: { thresholdSweeps: number; count: number };
  velocity: { perSweep: number; windowSweeps: number }; // new findings per sweep over the window
  trajectory: Trajectory;
  summary: string;
};

// Compute the longitudinal reasoning from the RECORDED posture trend and the current open
// findings. Every number is read from real recorded sweeps and real finding timestamps; below
// two sweeps it carries the honest insufficient-history state and asserts no trend.
export function longitudinalReasoning(trend: PostureTrend, findings: DatedFinding[], now: Date = new Date()): LongitudinalReasoning {
  const points = trend.points; // oldest -> newest
  const sweeps = points.length;
  const insufficient = sweeps < 2;

  const latest = trend.latest;
  const previous = trend.previous;

  const openDelta = latest && previous ? latest.open - previous.open : 0;
  const highDelta = latest && previous ? latest.high - previous.high : 0;
  const scoreDelta = latest && previous && latest.score != null && previous.score != null ? latest.score - previous.score : null;
  const isRegression = openDelta > 0 || highDelta > 0 || (scoreDelta != null && scoreDelta < 0);

  // New since the previous sweep: open findings stamped after the previous sweep's time.
  const prevAt = previous?.at ?? null;
  const newSinceLastSweep = prevAt ? findings.filter((f) => f.createdAt.getTime() > prevAt.getTime()).length : 0;

  // Aging: a finding persists across a recorded sweep when that sweep ran at/after the finding
  // was created. Count the findings that have persisted across at least the threshold sweeps.
  const sweptAfter = (createdAt: Date) => points.filter((p) => p.at.getTime() >= createdAt.getTime()).length;
  const agingCount = findings.filter((f) => sweptAfter(f.createdAt) >= AGING_SWEEP_THRESHOLD).length;

  // Velocity: new findings per sweep over the recorded window (the span the trend covers).
  const windowStart = points[0]?.at ?? null;
  const windowSweeps = Math.max(1, sweeps - 1);
  const newInWindow = windowStart ? findings.filter((f) => f.createdAt.getTime() >= windowStart.getTime()).length : findings.length;
  const perSweep = Math.round((newInWindow / windowSweeps) * 100) / 100;

  // Trajectory: from the recorded scored points (first vs last scored), or open-count when no
  // scored points. Never projected beyond the recorded history.
  let trajectory: Trajectory = "insufficient";
  if (!insufficient) {
    const scored = points.filter((p) => p.score != null);
    if (scored.length >= 2) {
      const d = (scored[scored.length - 1].score as number) - (scored[0].score as number);
      trajectory = d > 0 ? "improving" : d < 0 ? "worsening" : "flat";
    } else {
      const d = (latest?.open ?? 0) - (points[0]?.open ?? 0);
      trajectory = d < 0 ? "improving" : d > 0 ? "worsening" : "flat";
    }
  }

  const summary = insufficient
    ? `Not enough recorded sweep history yet (${sweeps} sweep${sweeps === 1 ? "" : "s"}) to reason over time. Run more sweeps to surface regressions, aging and velocity.`
    : `${isRegression ? "Regression since the last sweep" : "No regression since the last sweep"}: ${openDelta >= 0 ? "+" : ""}${openDelta} open, ${highDelta >= 0 ? "+" : ""}${highDelta} high${scoreDelta != null ? `, score ${scoreDelta >= 0 ? "+" : ""}${scoreDelta}` : ""}. ${newSinceLastSweep} new since the last sweep; ${agingCount} aging (open across ${AGING_SWEEP_THRESHOLD}+ sweeps); velocity ${perSweep}/sweep; trajectory ${trajectory}.`;

  return {
    enough: !insufficient,
    sweeps,
    regression: { openDelta, highDelta, scoreDelta, isRegression },
    newSinceLastSweep,
    aging: { thresholdSweeps: AGING_SWEEP_THRESHOLD, count: agingCount },
    velocity: { perSweep, windowSweeps },
    trajectory,
    summary,
  };
}
