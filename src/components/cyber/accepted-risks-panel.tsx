import { ShieldOff } from "lucide-react";

import { Panel, toneColor } from "@/components/instrument/instrument";
import { severityColor, agentLabel, RISK_ACCEPTANCE_MAPPING, type AcceptedRisk } from "@/lib/insights";
import { relativeTime } from "@/lib/utils";
import { NavLink } from "@/components/loader/nav-link";

/*
 * Accepted risks, a panel shared by both profiles. An accepted finding is documented
 * risk acceptance, not remediation and not silent suppression: it is excluded from
 * the open count and tiles but listed here in full, with its rationale, the operator
 * who accepted it, when, and the SOC 2 / ISO 27001 risk-acceptance mapping, so it
 * stays auditable. Renders only when there is at least one accepted risk.
 */
export function AcceptedRisksPanel({ risks }: { risks: AcceptedRisk[] }) {
  if (risks.length === 0) return null;
  return (
    <Panel icon={ShieldOff} title="Accepted risks" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-amber)" }}>{risks.length} accepted</span>}>
      <div className="px-5 py-3 font-mono" style={{ fontSize: 10, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
        documented risk acceptance, not remediation. these findings are excluded from the open count and tiles but kept here in full and fully auditable. {RISK_ACCEPTANCE_MAPPING}
      </div>
      {risks.map((r, i) => (
        <div key={r.id} className="flex flex-wrap items-start gap-3 px-5 py-3" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
          <span style={{ width: 3, alignSelf: "stretch", background: toneColor(severityColor(r.severity)) }} />
          <NavLink href={`/cybersecurity/finding/${r.id}`} style={{ flex: "2 1 280px", minWidth: 0, display: "block" }}>
            <div style={{ fontSize: 14, color: "var(--k-text)", lineHeight: 1.35 }}>{r.title}</div>
            <div className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", marginTop: 3, lineHeight: 1.5 }}>{r.rationale}</div>
            <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3 }}>
              {agentLabel(r.sourceAgent)} · {r.severity} · accepted{r.acceptedAt ? ` ${relativeTime(r.acceptedAt)}` : ""}{r.acceptedBy ? ` by ${r.acceptedBy}` : ""} · view detail
            </div>
          </NavLink>
        </div>
      ))}
    </Panel>
  );
}
