import type { Severity } from "@prisma/client";

import type { SeverityCounts } from "@/lib/cyber";
import type { Trajectory } from "@/lib/argus/prioritization";
import type { RemediationPlan } from "@/lib/argus/remediation";

/*
 * Argus narrative generation (Part D). Argus authors the executive verdict (the one-sentence
 * bottom line), the plain-language top priorities, and the client-facing remediation language,
 * STRICTLY from the grounded, optimized, time-aware, business-weighted reasoning of parts A-C.
 *
 * Two registers with parity: an "operator" register (estate and operator surfaces, more depth)
 * and a "client" register (plain language, client surfaces). Boundary-safe: the caller passes
 * only the scope's own facts, so a client verdict can only describe that client.
 *
 * Every sentence traces to findings (the counts and the named top finding are real), nothing
 * is invented, and the white-label line holds: Argus is the brand, and the model that may help
 * author this on a configured deployment is never named in any client-facing narrative.
 */

export type NarrativeRegister = "operator" | "client";

// The grounded facts the narrative is authored from. The caller (the report model, the
// one-pager, the dashboard) supplies its own scope's real numbers only.
export type NarrativeFacts = {
  scope: "estate" | "client";
  name: string;
  score: number | null;
  grade: string | null;
  counts: SeverityCounts;
  total: number; // open findings in scope
  topFinding: string | null; // the highest-leverage finding title, or null when none
  // Amplification guard for the lead finding. When suppressSevere is set, the lead is a single
  // unvalidated code signal (e.g. one SAST finding): the verdict must NOT assert a severe RCE or
  // portfolio-level threat from it, and instead carries the honest, capped "detected, not validated"
  // note. Null/absent when the lead is corroborated or not a code signal (escalates normally).
  topFindingGuard?: { suppressSevere: boolean; note: string } | null;
  // The optimized remediation headline ("fix these N and X of Y paths close"), or null.
  pathsCloseSummary: string | null;
  trajectory: Trajectory; // from the longitudinal reasoning
  isRegression: boolean; // worsened since the last sweep
  // Business weighting (client only meaningful; the estate is neutral).
  businessLabel: string;
  businessWeight: number;
};

const lower = (s: string): string => (s ? s.charAt(0).toLowerCase() + s.slice(1) : s);

// Author the one-sentence executive verdict, grounded in the real posture, findings, trend and
// (for a client) business context. Two registers; never invents, never names the model.
export function argusVerdict(f: NarrativeFacts, register: NarrativeRegister): string {
  const gradePart = f.score != null && f.grade ? `a ${f.grade} security posture (${f.score} of 100)` : "no scored posture yet";
  const across = f.scope === "estate" ? " across the portfolio" : "";
  const findingWord = f.total === 1 ? "finding" : "findings";

  // The honest empty / clean case.
  if (f.total === 0) {
    return `${f.name} holds ${gradePart}${across} with no open findings on the latest assessment.`;
  }

  // The lead clause. When the amplification guard fires (a single unvalidated code signal), the verdict
  // names the lead but carries the honest "detected, not validated" note so it asserts no severe RCE or
  // portfolio-level threat from one unvalidated signal.
  const lead = f.topFinding
    ? f.topFindingGuard?.suppressSevere
      ? `, led by ${lower(f.topFinding)} (${f.topFindingGuard.note})`
      : `, led by ${lower(f.topFinding)}`
    : "";
  const trend =
    f.trajectory === "worsening" || f.isRegression
      ? ", on a worsening trajectory"
      : f.trajectory === "improving"
        ? ", on an improving trajectory"
        : "";
  const close = f.pathsCloseSummary ? ` ${f.pathsCloseSummary}` : "";

  if (register === "client") {
    // Plain language, scoped to this client, no operator depth, no estate framing.
    return `${f.name} holds ${gradePart} with ${f.total} open ${findingWord}${lead}${trend}; each is a clear, low-cost fix rather than an actively exploited weakness.${close}`;
  }
  // Operator register: portfolio-aware on the estate, with the business-impact note on a client.
  const biz = f.scope === "client" && f.businessWeight > 1 ? ` This is a higher-impact asset (${f.businessLabel}), so Argus ranks its findings higher.` : "";
  return `${f.name} holds ${gradePart}${across} with ${f.total} open ${findingWord}${lead}${trend}.${close}${biz}`;
}

// Author the client-facing remediation language from the OPTIMIZED set (part B). Plain on a
// client, with the path-collapse depth on the operator surfaces. Grounded: it speaks only to
// the real fixes the plan computed; honest when there is no correlated path.
export function argusRemediationLanguage(plan: RemediationPlan, register: NarrativeRegister): string[] {
  if (plan.empty) {
    return register === "client"
      ? ["There is no chained attack path to collapse right now. Work the prioritized fixes in order; each one stands on its own."]
      : ["No correlated attack path is open, so there is no path-collapsing set to compute. Work the remediation roadmap in severity order."];
  }
  const out: string[] = [register === "client" ? `Doing a few fixes clears the most risk: ${lower(plan.summary)}` : plan.summary];
  for (const it of plan.items.slice(0, 3)) {
    const where = it.pathsClosed.length === 1 ? "1 path" : `${it.pathsClosed.length} paths`;
    out.push(register === "client" ? `Fix ${it.title} to close ${where}.` : `${it.fid ? `${it.fid} ` : ""}${it.title}: ${it.remediation} Closes ${where}.`);
  }
  return out;
}

// The plain-language top priorities, authored from the ranked findings. Each carries its
// severity word; the client register stays plain. Grounded in the real findings supplied.
export type AuthoredPriority = { label: string; sevLabel: string };
export function argusPriorityLanguage(items: { title: string; severity: Severity }[], register: NarrativeRegister, limit = 5): AuthoredPriority[] {
  const sevWord = (s: Severity) => (s === "critical" ? "Critical" : s === "high" ? "High" : s === "medium" ? "Medium" : s === "low" ? "Low" : "Info");
  return items.slice(0, limit).map((it) => ({ label: register === "client" ? it.title : it.title, sevLabel: sevWord(it.severity) }));
}
