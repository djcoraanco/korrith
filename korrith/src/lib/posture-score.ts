/*
 * Security posture score: a deterministic, transparent 0-100 score where HIGHER
 * IS BETTER. It is derived in the open from the graded Layer 1 checks only, so
 * the same posture always produces the same number and a reader can reconstruct
 * it by hand.
 *
 * Model: each assessed check maps its letter grade to a sub-score, and the score
 * is the weight-weighted average of those sub-scores over the checks that were
 * actually assessed. Not-yet-assessed checks (grade absent or n/a) are excluded
 * entirely, so a posture is never penalised for a layer we have not reached. The
 * weights are fixed and reflect the security leverage of each check; they sum to
 * 100 so a weight reads directly as "share of the score".
 */

export const POSTURE_SCORE_LABEL = "Security posture score";

// Letter grade -> sub-score (0-100, higher is better). Fixed and explainable:
// a clean A is full marks, an F is a floor of 20 (the check ran and failed, but
// a single failing control is not a zero-posture site on its own).
export const GRADE_SUBSCORE: Record<string, number> = { A: 100, B: 85, C: 70, D: 55, F: 20 };

// Per-check weights (share of the score). Transport carries the most weight, then
// response headers, email authentication, DNS integrity, and attack surface.
// Fixed; sums to 100.
export const CHECK_WEIGHTS: { key: string; label: string; weight: number }[] = [
  { key: "tls", label: "Transport (TLS)", weight: 30 },
  { key: "headers", label: "Web response headers", weight: 25 },
  { key: "email", label: "Email authentication", weight: 20 },
  { key: "dns", label: "DNS integrity", weight: 15 },
  { key: "attack", label: "Attack surface", weight: 10 },
];

const WEIGHT_OF = new Map(CHECK_WEIGHTS.map((c) => [c.key, c.weight]));
const LABEL_OF = new Map(CHECK_WEIGHTS.map((c) => [c.key, c.label]));

export type GradedCheck = { key: string; grade: string; host?: string };

export type CheckContribution = {
  key: string;
  label: string;
  host?: string;
  grade: string;
  subScore: number;
  weight: number;
  // Points this check contributes to the final score (weight * subScore / totalWeight).
  contribution: number;
};

export type PostureScore = {
  // 0-100, higher is better. Null when no check has been assessed yet.
  score: number | null;
  band: "green" | "amber" | "red" | null;
  breakdown: CheckContribution[];
  totalWeight: number;
};

// Band for a higher-is-better score. Consistent everywhere the score is shown.
export function scoreBand(score: number): "green" | "amber" | "red" {
  if (score >= 80) return "green";
  if (score >= 50) return "amber";
  return "red";
}

// A deterministic overall letter grade from the score, so the same score always
// reads as the same grade across the page, the PDF and the deck. The conventional
// scale (90+ A, 80+ B, 70+ C, 60+ D, under 60 F), so a 67 reads as D, not C. A
// pure function of the real score; transparent and explainable.
export function scoreGrade(score: number): "A" | "B" | "C" | "D" | "F" {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 60) return "D";
  return "F";
}

const VALID_GRADE = /^[A-F]$/;

// The graded Layer 1 checks in a posture payload (a real A-F grade only; "?",
// "n/a" or absent are not assessed and are excluded). Order follows CHECK_WEIGHTS
// so the breakdown is stable.
export function gradedChecksFromPayload(payload: Record<string, unknown> | null, host?: string): GradedCheck[] {
  if (!payload) return [];
  const out: GradedCheck[] = [];
  for (const { key } of CHECK_WEIGHTS) {
    const block = payload[key];
    if (!block || typeof block !== "object") continue;
    const g = String((block as Record<string, unknown>).grade ?? "").toUpperCase();
    if (VALID_GRADE.test(g)) out.push({ key, grade: g, host });
  }
  return out;
}

// Compute the posture score from a set of graded checks. Pure and deterministic:
// the result depends only on the (key, grade) pairs, never on time or order.
// Multiple sites pool their checks (each contributes its weight), so a client or
// an estate is the weighted average across everything assessed.
export function computePostureScore(checks: GradedCheck[]): PostureScore {
  const assessed = checks.filter((c) => WEIGHT_OF.has(c.key) && VALID_GRADE.test(c.grade.toUpperCase()));
  if (assessed.length === 0) return { score: null, band: null, breakdown: [], totalWeight: 0 };

  const totalWeight = assessed.reduce((sum, c) => sum + (WEIGHT_OF.get(c.key) ?? 0), 0);
  const breakdown: CheckContribution[] = assessed.map((c) => {
    const grade = c.grade.toUpperCase();
    const weight = WEIGHT_OF.get(c.key) ?? 0;
    const subScore = GRADE_SUBSCORE[grade] ?? 0;
    return {
      key: c.key,
      label: LABEL_OF.get(c.key) ?? c.key,
      host: c.host,
      grade,
      subScore,
      weight,
      contribution: totalWeight ? (weight * subScore) / totalWeight : 0,
    };
  });
  const raw = breakdown.reduce((sum, b) => sum + b.contribution, 0);
  const score = Math.round(raw);
  return { score, band: scoreBand(score), breakdown, totalWeight };
}

// Mean of several site/client scores for a portfolio roll-up, ignoring the
// unscored. Deterministic. Null when nothing is scored.
export function meanScore(scores: (number | null)[]): number | null {
  const real = scores.filter((s): s is number => s != null);
  if (real.length === 0) return null;
  return Math.round(real.reduce((a, b) => a + b, 0) / real.length);
}

export type DomainScore = { domain: string; score: number | null };

// Aggregate a posture score across one or more domains, deduplicating to one
// graded check per (domain, check) so duplicate site rows for the same domain
// never double-count. Returns the per-domain scores and a single aggregate that
// is the weighted average across each unique domain's graded checks (the breakdown
// holds one contribution per domain per check, no fractional split). For a single
// domain the aggregate equals that domain's score, so a single-domain client reads
// the same deterministic number as before. Pure and deterministic.
export function aggregateScore(checks: GradedCheck[]): { aggregate: PostureScore; perDomain: DomainScore[] } {
  const byDomain = new Map<string, Map<string, GradedCheck>>();
  for (const c of checks) {
    const d = (c.host ?? "").toLowerCase() || "(unknown)";
    if (!byDomain.has(d)) byDomain.set(d, new Map());
    // One entry per (domain, check): the first wins; duplicates collapse here.
    if (!byDomain.get(d)!.has(c.key)) byDomain.get(d)!.set(c.key, c);
  }
  const dedupChecks: GradedCheck[] = [];
  const perDomain: DomainScore[] = [];
  for (const [domain, m] of [...byDomain.entries()].sort((a, b) => a[0].localeCompare(b[0]))) {
    const dchecks = [...m.values()];
    dedupChecks.push(...dchecks);
    perDomain.push({ domain, score: computePostureScore(dchecks).score });
  }
  return { aggregate: computePostureScore(dedupChecks), perDomain };
}
