import { Wrench } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import { toneColor } from "@/components/instrument/instrument";
import { severityColor } from "@/lib/insights";
import type { RemediationPlan } from "@/lib/argus/remediation";

/*
 * Argus remediation intelligence (Part B): the minimum set of fixes that collapses the most
 * attack paths, a deterministic set-cover over the exposure-graph edges, ordered by
 * paths-closed-per-fix ("fix these N and X of Y paths close"). Each item cites the finding it
 * resolves and the paths it closes. Honest empty when there is no correlated path; the logic
 * fires only on real paths, never an invented one. Scope-bound by the caller.
 */

const mono = "font-mono";

export function RemediationPanel({ plan }: { plan: RemediationPlan }) {
  if (plan.empty) {
    return (
      <Panel icon={Wrench} title="Optimized remediation">
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
          no correlated attack path is open, so there is no path-collapsing remediation set to compute. work the remediation roadmap in severity order. an honest empty state from the real findings, never an invented path.
        </div>
      </Panel>
    );
  }
  return (
    <Panel icon={Wrench} title="Optimized remediation" right={<span className={mono} style={{ fontSize: 11, color: "var(--k-green)" }}>{plan.pathsClosed}/{plan.totalPaths} paths</span>}>
      <div className={`${mono} px-5 py-2`} style={{ fontSize: 10.5, color: "var(--k-sub)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.5 }}>{plan.summary} fewest fixes, most paths closed; break the cheapest link first.</div>
      {plan.items.map((it, i) => (
        <div key={it.findingId} className="px-5 py-3" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <span style={{ width: 18, fontSize: 11, color: "var(--k-faint)" }} className={mono}>{i + 1}.</span>
            <span style={{ fontSize: 13, color: "var(--k-text)", flex: 1 }}>{it.fid ? `${it.fid} · ` : ""}{it.title}</span>
            <span className={mono} style={{ fontSize: 10, color: "var(--k-faint)" }}>closes {it.pathsClosed.length} path{it.pathsClosed.length === 1 ? "" : "s"}</span>
            <span className={mono} style={{ fontSize: 10, color: toneColor(severityColor(it.severity)), textTransform: "uppercase" }}>{it.severity}</span>
          </div>
          <div style={{ fontSize: 11, color: "var(--k-sub)", marginTop: 4, marginLeft: 28, lineHeight: 1.5 }}>{it.remediation} Paths closed: {it.pathsClosed.join("; ")}.</div>
        </div>
      ))}
    </Panel>
  );
}
