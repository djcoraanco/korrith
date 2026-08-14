import { ArrowLeft, History as HistoryIcon, User, Cpu, CalendarClock } from "lucide-react";

import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { prisma } from "@/lib/prisma";
import { relativeTime } from "@/lib/utils";
import { scoreBand, scoreGrade } from "@/lib/posture-score";
import { Panel, toneColor } from "@/components/instrument/instrument";
import { NavLink } from "@/components/loader/nav-link";

/*
 * Sweep history, profile aware. Reads the real SweepRun records persisted on
 * every cybersecurity sweep. A client profile sees only its own sweeps; the
 * estate profile sees the audit across every client and the estate roll-up. No
 * fabrication: each row is a record that was written when a sweep completed, with
 * the real trigger, scope, resulting report id and result summary.
 */
function fmt(date: Date): string {
  return date.toISOString().slice(0, 16).replace("T", " ") + " UTC";
}

export default async function SweepHistoryPage() {
  const tenant = await requireTenant();
  const scope = await getActiveScope(tenant.orgId);

  const runs = await prisma.sweepRun.findMany({
    where:
      scope.kind === "client"
        ? { orgId: tenant.orgId, clientId: scope.clientId }
        : { orgId: tenant.orgId },
    orderBy: { createdAt: "desc" },
    take: 100,
  });

  const title = scope.kind === "client" ? `Sweep history · ${scope.clientName}` : "Sweep history · estate";
  const lead =
    scope.kind === "client"
      ? "Every sweep run for this client, most recent first. Real records only."
      : "Every sweep across all clients and the estate roll-up, most recent first. Real records only.";

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-sweep-history>
      <NavLink href="/cybersecurity" className="font-mono" style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 11, color: "var(--k-blue)" }}>
        <ArrowLeft size={13} /> back to cybersecurity
      </NavLink>

      <Panel icon={HistoryIcon} title={title}>
        <div className="px-5 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)" }}>
          {lead}
        </div>

        {runs.length === 0 ? (
          <div className="px-5 py-6 font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }} data-sweep-empty>
            No sweeps recorded yet. The next sweep writes the first record here.
          </div>
        ) : (
          <div style={{ overflowX: "auto" }}>
            <table className="font-mono" style={{ width: "100%", borderCollapse: "collapse", fontSize: 11.5 }}>
              <thead>
                <tr style={{ color: "var(--k-faint)", textAlign: "left" }}>
                  <th style={{ padding: "8px 12px", fontWeight: 500 }}>when</th>
                  {scope.kind === "estate" ? <th style={{ padding: "8px 12px", fontWeight: 500 }}>scope</th> : null}
                  <th style={{ padding: "8px 12px", fontWeight: 500 }}>triggered by</th>
                  <th style={{ padding: "8px 12px", fontWeight: 500 }}>domains</th>
                  <th style={{ padding: "8px 12px", fontWeight: 500 }}>result</th>
                  <th style={{ padding: "8px 12px", fontWeight: 500 }}>report id</th>
                </tr>
              </thead>
              <tbody>
                {runs.map((r, i) => (
                  <tr key={r.id} data-sweep-row style={{ borderTop: i === 0 ? "1px solid var(--k-line)" : "1px solid var(--k-line)", color: "var(--k-sub)" }}>
                    <td style={{ padding: "9px 12px", whiteSpace: "nowrap" }}>
                      <div style={{ color: "var(--k-text)" }}>{relativeTime(r.createdAt)}</div>
                      <div style={{ color: "var(--k-faint)", fontSize: 10 }}>{fmt(r.createdAt)}</div>
                    </td>
                    {scope.kind === "estate" ? (
                      <td style={{ padding: "9px 12px" }}>
                        {r.scope === "estate" ? "Estate roll-up" : r.clientName ?? "Client"}
                      </td>
                    ) : null}
                    <td style={{ padding: "9px 12px" }}>
                      <span style={{ display: "inline-flex", alignItems: "center", gap: 5, color: "var(--k-text)" }}>
                        {r.triggeredByType === "schedule" ? <CalendarClock size={12} /> : r.triggeredByType === "system" ? <Cpu size={12} /> : <User size={12} />}
                        {r.triggeredByLabel}
                      </span>
                    </td>
                    <td style={{ padding: "9px 12px", maxWidth: 240, wordBreak: "break-word" }}>
                      {r.domains.length === 0 ? <span style={{ color: "var(--k-faint)" }}>none in scope</span> : r.domains.join(", ")}
                    </td>
                    <td style={{ padding: "9px 12px", whiteSpace: "nowrap" }}>
                      {r.score == null ? (
                        <span style={{ color: "var(--k-faint)" }}>not scored</span>
                      ) : (
                        <span style={{ color: toneColor(scoreBand(r.score)) }}>
                          {r.score} / 100 · {scoreGrade(r.score)}
                        </span>
                      )}
                      <span style={{ color: "var(--k-faint)" }}> · {r.openFindings} open</span>
                    </td>
                    <td style={{ padding: "9px 12px", color: "var(--k-faint)", whiteSpace: "nowrap" }}>{r.reportId ?? "not recorded"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
    </div>
  );
}
