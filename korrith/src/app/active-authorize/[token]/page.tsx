import { Crosshair, ScrollText, Server, ListChecks, CalendarClock, Lock, FileText, ShieldAlert } from "lucide-react";

import { getActiveTestAuthorizationForSigning } from "@/lib/agents/active-testing";
import { ActiveSignForm } from "./sign-form";

/*
 * The public client signing surface for active-testing Rules of Engagement (the secure link, no
 * login). It shows a clean, read-only summary of EXACTLY what the client is authorizing: the target
 * hosts and domains, the authorized test types and intensity, the environment, the time window, and
 * the hosting provider, with a plain note that this is ACTIVE and potentially disruptive testing.
 * The client acknowledges the stronger active-testing consent and e-signs by name and title.
 * Client-boundary safe: a token resolves only to its own authorization.
 */
export const dynamic = "force-dynamic";

function fmtDate(d: Date): string {
  return d.toISOString().slice(0, 10);
}
const cardLine = { display: "flex", gap: 10, padding: "12px 16px", borderTop: "1px solid var(--k-line)", fontSize: 12.5, lineHeight: 1.6 } as const;
const iconWrap = { color: "var(--k-faint)", flex: "0 0 auto", marginTop: 1 } as const;
const labelStyle = { fontSize: 10.5, color: "var(--k-faint)", marginBottom: 2 } as const;

export default async function ActiveAuthorizeSigningPage({ params }: { params: Promise<{ token: string }> }) {
  const { token } = await params;
  const lookup = await getActiveTestAuthorizationForSigning(token);

  return (
    <div className="font-mono" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <header style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <Crosshair size={20} style={{ color: "var(--k-amber)" }} />
        <div>
          <div style={{ fontSize: 15, color: "var(--k-text)", letterSpacing: 0.5 }}>Korrith</div>
          <div style={{ fontSize: 11, color: "var(--k-faint)" }}>Active-testing Rules of Engagement signing</div>
        </div>
      </header>

      {!lookup.ok ? (
        <div data-active-sign-unavailable className="font-mono" style={{ display: "flex", flexDirection: "column", gap: 8, padding: "20px", border: "1px solid var(--k-line)" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, color: "var(--k-amber)", fontSize: 14 }}>
            <Lock size={15} /> {lookup.state === "already_signed" ? "Already signed" : "This link cannot be signed"}
          </div>
          <div style={{ fontSize: 12.5, color: "var(--k-sub)", lineHeight: 1.6 }}>{lookup.reason}</div>
        </div>
      ) : (
        <>
          <div style={{ fontSize: 12.5, color: "var(--k-sub)", lineHeight: 1.7 }}>
            <b style={{ color: "var(--k-text)" }}>{lookup.view.clientName}</b> is being asked to authorize Korrith <b style={{ color: "var(--k-amber)" }}>ACTIVE security testing</b> of the targets below. Please review exactly what is being authorized, then e-sign. This is <b style={{ color: "var(--k-amber)" }}>active and potentially disruptive testing</b>, not read-only observation: it interacts with the targets and may cause disruption. Nothing runs unless this is countersigned, explicitly armed for the engagement, within the window, and the global kill-switch is up.
          </div>

          <div data-active-sign-summary style={{ border: "1px solid var(--k-line)" }}>
            <div style={{ padding: "10px 16px", fontSize: 11, color: "var(--k-faint)", letterSpacing: 0.4 }}>WHAT YOU ARE AUTHORIZING</div>
            <div style={cardLine}><ScrollText size={14} style={iconWrap} /><div><div style={labelStyle}>engagement reference</div><span style={{ color: "var(--k-text)" }}>{lookup.view.engagementRef}</span></div></div>
            <div style={cardLine}><Server size={14} style={iconWrap} /><div><div style={labelStyle}>authorized targets</div><span style={{ color: "var(--k-text)" }}>{[...lookup.view.targetHosts, ...lookup.view.targetDomains].join(", ") || "none"}</span></div></div>
            <div style={cardLine}><ListChecks size={14} style={iconWrap} /><div><div style={labelStyle}>authorized test types and intensity</div><span style={{ color: "var(--k-text)" }}>{lookup.view.testTypes.join(", ")} · intensity {lookup.view.intensity}</span></div></div>
            <div style={cardLine}><ShieldAlert size={14} style={iconWrap} /><div><div style={labelStyle}>environment</div><span style={{ color: lookup.view.environment === "production" ? "var(--k-red)" : "var(--k-text)" }}>{lookup.view.environment}</span></div></div>
            <div style={cardLine}><CalendarClock size={14} style={iconWrap} /><div><div style={labelStyle}>permitted time window</div><span style={{ color: "var(--k-text)" }}>{fmtDate(lookup.view.startsAt)} to {fmtDate(lookup.view.expiresAt)}</span></div></div>
            <div style={cardLine}><Crosshair size={14} style={iconWrap} /><div><div style={labelStyle}>hosting provider (AUP attested by Korrith)</div><span style={{ color: "var(--k-text)" }}>{lookup.view.aupProvider}</span></div></div>
          </div>

          <details data-active-full-agreement open style={{ border: "1px solid var(--k-line)" }}>
            <summary style={{ cursor: "pointer", padding: "10px 16px", fontSize: 11.5, color: "var(--k-text)", display: "flex", alignItems: "center", gap: 8, listStyle: "none" }}>
              <FileText size={14} style={{ color: "var(--k-amber)" }} />
              <span>The full Rules of Engagement agreement (read before signing)</span>
            </summary>
            <div style={{ borderTop: "1px solid var(--k-line)", padding: "14px 18px", maxHeight: 360, overflowY: "auto" }}>
              <div style={{ fontSize: 10, color: "var(--k-amber)", border: "1px solid var(--k-amber)", padding: "6px 10px", marginBottom: 12, lineHeight: 1.5 }}>{lookup.view.agreement.placeholder}</div>
              <div style={{ fontSize: 13, color: "var(--k-text)", marginBottom: 10 }}>Active Testing Rules of Engagement Agreement</div>
              <ol style={{ margin: 0, paddingLeft: 18, display: "flex", flexDirection: "column", gap: 9, fontSize: 11.5, color: "var(--k-sub)", lineHeight: 1.7, textAlign: "justify" }}>
                {lookup.view.agreement.clauses.map((c, i) => <li key={i}>{c}</li>)}
              </ol>
              <div style={{ fontSize: 11.5, color: "var(--k-text)", margin: "16px 0 6px", borderBottom: "1px solid var(--k-line)", paddingBottom: 4 }}>Schedule A: Rules of Engagement detail (from the Korrith record)</div>
              <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 11 }}>
                <tbody>
                  {lookup.view.agreement.schedule.map((r) => (
                    <tr key={r.label}>
                      <th style={{ textAlign: "left", verticalAlign: "top", width: "38%", border: "1px solid var(--k-line)", padding: "5px 8px", color: "var(--k-faint)", fontWeight: 600 }}>{r.label}</th>
                      <td style={{ border: "1px solid var(--k-line)", padding: "5px 8px", color: "var(--k-text)" }}>{r.value}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <div style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 12, borderTop: "1px solid var(--k-line)", paddingTop: 8, lineHeight: 1.6 }}>{lookup.view.agreement.footer}</div>
            </div>
          </details>

          <ActiveSignForm token={token} consent={lookup.view.consent} />
        </>
      )}
    </div>
  );
}
