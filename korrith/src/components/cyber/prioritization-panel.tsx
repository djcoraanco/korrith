import { TrendingUp } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import { buildArgusContext } from "@/lib/argus/context";
import { optimizeRemediation } from "@/lib/argus/remediation";
import { argusVerdict } from "@/lib/argus/narrative";
import { severityCounts } from "@/lib/cyber";
import type { Scope } from "@/lib/report/model";

const SEV_W: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

/*
 * Argus prioritization quality (Part C): the longitudinal reasoning over the recorded sweep
 * history (regressions, aging, velocity, trajectory, with the real numbers) and the business
 * weighting (the per-client flags fold into the risk RANKING, never the posture score). Scope
 * bound and client-boundary-safe: a client panel reads only that client's findings and flags.
 * Honest insufficient-history state below two recorded sweeps.
 */

const mono = "font-mono";

export async function PrioritizationPanel({ orgId, scope }: { orgId: string; scope: Scope }) {
  const ctx = await buildArgusContext(orgId, scope);
  const lr = ctx.longitudinal;
  const b = ctx.business;

  // Argus authors a grounded dashboard verdict (Part D) from this scope's real findings, the
  // optimized remediation, the trajectory and the business weighting. Boundary-safe: the
  // context is already scoped, so a client verdict only ever describes that client.
  const security = ctx.findings.filter((f) => f.security);
  const counts = severityCounts(security);
  const top = [...security].sort((a, c) => (SEV_W[c.severity] ?? 0) - (SEV_W[a.severity] ?? 0))[0]?.title ?? null;
  const plan = optimizeRemediation(ctx.exposure);
  const verdict = argusVerdict(
    {
      scope: ctx.scope,
      name: ctx.scopeLabel,
      score: null,
      grade: null,
      counts,
      total: security.length,
      topFinding: top,
      pathsCloseSummary: plan.empty ? null : plan.summary,
      trajectory: lr.trajectory,
      isRegression: lr.regression.isRegression,
      businessLabel: b.label,
      businessWeight: b.weight,
    },
    ctx.scope === "client" ? "client" : "operator"
  );
  const trajTone = lr.trajectory === "improving" ? "var(--k-green)" : lr.trajectory === "worsening" ? "var(--k-red)" : "var(--k-faint)";

  const cell = (n: number | string, label: string, tone = "var(--k-text)") => (
    <div style={{ display: "flex", flexDirection: "column", gap: 2, minWidth: 84 }}>
      <span className={mono} style={{ fontSize: 18, color: tone, lineHeight: 1 }}>{n}</span>
      <span style={{ fontSize: 9, color: "var(--k-faint)" }}>{label}</span>
    </div>
  );

  return (
    <Panel
      icon={TrendingUp}
      title="Argus prioritization"
      right={scope.kind === "client" ? <span className={mono} style={{ fontSize: 11, color: b.weight > 1 ? "var(--k-amber)" : "var(--k-faint)" }}>ranking x{b.weight.toFixed(2)}</span> : undefined}
    >
      <div style={{ padding: "10px 20px", fontSize: 12.5, color: "var(--k-text)", lineHeight: 1.55, borderBottom: "1px solid var(--k-line)" }} data-argus-verdict>{verdict}</div>
      <div className={`${mono} px-5 py-2`} style={{ fontSize: 10, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.5 }}>
        reasoned over {lr.sweeps} recorded sweep{lr.sweeps === 1 ? "" : "s"}; numbers are from real history, never projected. ranking only, never the posture score.
      </div>
      {!lr.enough ? (
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>{lr.summary}</div>
      ) : (
        <div style={{ display: "flex", flexWrap: "wrap", gap: 18, padding: "12px 20px" }}>
          {cell(`${lr.regression.openDelta >= 0 ? "+" : ""}${lr.regression.openDelta}`, "open since last", lr.regression.isRegression ? "var(--k-red)" : "var(--k-green)")}
          {cell(`${lr.regression.highDelta >= 0 ? "+" : ""}${lr.regression.highDelta}`, "high since last", lr.regression.highDelta > 0 ? "var(--k-red)" : "var(--k-text)")}
          {cell(lr.newSinceLastSweep, "new findings")}
          {cell(lr.aging.count, `aging (${lr.aging.thresholdSweeps}+ sweeps)`, lr.aging.count > 0 ? "var(--k-amber)" : "var(--k-text)")}
          {cell(lr.velocity.perSweep, "new / sweep")}
          {cell(lr.trajectory, "trajectory", trajTone)}
        </div>
      )}
      {scope.kind === "client" ? (
        <div className="px-5 py-2" style={{ fontSize: 10.5, color: "var(--k-sub)", borderTop: "1px solid var(--k-line)", lineHeight: 1.5 }}>
          Business weighting: {b.label} (ranking x{b.weight.toFixed(2)}). The same technical severity ranks higher on a higher-business-impact asset. This changes prioritization order only; the deterministic posture score is unchanged.
        </div>
      ) : null}
    </Panel>
  );
}
