import { ArrowLeft, CheckCircle2 } from "lucide-react";

import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { resolvedFindingsForScope, type ResolvedFindingRow } from "@/lib/resolved-findings";
import { Panel } from "@/components/instrument/instrument";
import { NavLink } from "@/components/loader/nav-link";

/*
 * Resolved findings (completed sweep items), profile aware. A dedicated view of findings that were
 * present and that a real later sweep confirmed resolved, with the first-seen date, the
 * resolved-detected date and the elapsed time to resolution. A client profile sees only its own
 * resolutions; the estate sees the portfolio roll-up. No fabrication: a finding is here ONLY
 * because a real later sweep observed it absent (verified) or an authoritative source superseded
 * it; a finding that went unavailable (an agent silent, a capability unreadable) is honest-
 * unavailable and stays OPEN, so it never reads as resolved here.
 */
export const dynamic = "force-dynamic";

function dateStamp(d: Date): string {
  return d.toISOString().slice(0, 10);
}
function elapsedLabel(days: number): string {
  if (days <= 0) return "same day";
  if (days === 1) return "1 day";
  return `${days} days`;
}

const SEV_TONE: Record<string, string> = { critical: "var(--k-red)", high: "var(--k-red)", medium: "var(--k-amber)", low: "var(--k-blue)", info: "var(--k-faint)" };

export default async function ResolvedFindingsPage() {
  const tenant = await requireTenant();
  const scope = await getActiveScope(tenant);
  const rows = await resolvedFindingsForScope(tenant.orgId, scope);

  const title = scope.kind === "client" ? `Resolved findings · ${scope.clientName}` : "Resolved findings · estate";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-resolved-findings>
      <NavLink href="/cybersecurity" className="font-mono" style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11, color: "var(--k-blue)" }}>
        <ArrowLeft size={13} /> back to cybersecurity
      </NavLink>

      <Panel icon={CheckCircle2} title={title} right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{rows.length} resolved</span>}>
        <div className="px-5 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
          Findings that were present and that a real later sweep confirmed resolved. Each carries when it first appeared, when a sweep first observed it gone, and the elapsed time to resolution. A finding is here only because a later sweep observed it absent (verified) or an authoritative source superseded it; a finding that went unavailable (an agent silent or a capability unreadable) is honest-unavailable and stays open, never read as resolved.
        </div>
        {rows.length === 0 ? (
          <div className="px-5 py-6 font-mono" data-resolved-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>
            No resolved findings yet. A finding appears here once a real later sweep observes it is no longer present.
          </div>
        ) : (
          rows.map((r: ResolvedFindingRow) => (
            <div key={r.id} data-resolved-row data-resolved-kind={r.kind} className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "flex-start", justifyContent: "space-between", gap: 12, padding: "12px 20px", borderTop: "1px solid var(--k-line)" }}>
              <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0, flex: "1 1 360px" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                  <span data-resolved-severity style={{ fontSize: 10, color: SEV_TONE[r.severity] ?? "var(--k-faint)", textTransform: "uppercase" }}>{r.severity}</span>
                  <span style={{ fontSize: 12.5, color: "var(--k-text)" }}>{r.title}</span>
                </div>
                <div style={{ fontSize: 10, color: "var(--k-faint)" }}>{r.capability}</div>
                <div style={{ fontSize: 10, color: "var(--k-sub)" }}>{r.note}</div>
              </div>
              <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-end", gap: 3, fontSize: 10.5, color: "var(--k-faint)" }}>
                <span><span style={{ color: "var(--k-green)" }}>{r.kind === "verified" ? "verified resolved" : "superseded"}</span> · resolved {dateStamp(r.resolvedDetected)}</span>
                <span>first seen {dateStamp(r.firstSeen)} · {elapsedLabel(r.elapsedDays)} to resolution</span>
              </div>
            </div>
          ))
        )}
      </Panel>
    </div>
  );
}
