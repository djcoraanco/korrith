import { ShieldCheck, ScrollText, Server, ListChecks, CalendarClock, Lock, FileText } from "lucide-react";

import { getAuthorizationForSigning } from "@/lib/agents/host-agent";
import { SignForm } from "./sign-form";

/*
 * The public client signing surface (the secure link, no login). It shows a clean, read-only
 * summary of EXACTLY what the client is authorizing: their hosts, the capability scope in plain
 * language, the validity window, the SOW reference, and a plain-language note that the agent is
 * read-only, outbound-only and PII-safe. The client e-signs by name and title. Client-boundary
 * safe: a token resolves only to its own authorization, never the estate or another client.
 */
export const dynamic = "force-dynamic";

function fmtDate(d: Date): string {
  return d.toISOString().slice(0, 10);
}

const cardLine = { display: "flex", gap: 10, padding: "12px 16px", borderTop: "1px solid var(--k-line)", fontSize: 12.5, lineHeight: 1.6 } as const;
const iconWrap = { color: "var(--k-faint)", flex: "0 0 auto", marginTop: 1 } as const;
const labelStyle = { fontSize: 10.5, color: "var(--k-faint)", marginBottom: 2 } as const;

export default async function AuthorizeSigningPage({ params }: { params: Promise<{ token: string }> }) {
  const { token } = await params;
  const lookup = await getAuthorizationForSigning(token);

  return (
    <div className="font-mono" style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <header style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <ShieldCheck size={20} style={{ color: "var(--k-blue)" }} />
        <div>
          <div style={{ fontSize: 15, color: "var(--k-text)", letterSpacing: 0.5 }}>Korrith</div>
          <div style={{ fontSize: 11, color: "var(--k-faint)" }}>Scope authorization signing</div>
        </div>
      </header>

      {!lookup.ok ? (
        <div data-sign-unavailable className="font-mono" style={{ display: "flex", flexDirection: "column", gap: 8, padding: "20px", border: "1px solid var(--k-line)" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 8, color: "var(--k-amber)", fontSize: 14 }}>
            <Lock size={15} /> {lookup.state === "already_signed" ? "Already signed" : "This link cannot be signed"}
          </div>
          <div style={{ fontSize: 12.5, color: "var(--k-sub)", lineHeight: 1.6 }}>{lookup.reason}</div>
        </div>
      ) : (
        <>
          <div style={{ fontSize: 12.5, color: "var(--k-sub)", lineHeight: 1.7 }}>
            <b style={{ color: "var(--k-text)" }}>{lookup.view.clientName}</b> is being asked to authorize a read-only Korrith host agent. Please review exactly what is being authorized below, then e-sign. The agent is <b style={{ color: "var(--k-text)" }}>read-only and outbound-only</b>: it observes posture and ships signed evidence to Korrith, it never acts on your hosts and opens no inbound access. It reports counts and status only, never an account name, email, or file content.
          </div>

          <div data-sign-summary style={{ border: "1px solid var(--k-line)" }}>
            <div style={{ padding: "10px 16px", fontSize: 11, color: "var(--k-faint)", letterSpacing: 0.4 }}>WHAT YOU ARE AUTHORIZING</div>
            <div style={cardLine}>
              <ScrollText size={14} style={iconWrap} />
              <div><div style={labelStyle}>engagement reference</div><span style={{ color: "var(--k-text)" }}>{lookup.view.engagementRef}</span></div>
            </div>
            <div style={cardLine}>
              <Server size={14} style={iconWrap} />
              <div><div style={labelStyle}>authorized hosts</div><span style={{ color: "var(--k-text)" }}>{lookup.view.hosts.join(", ")}</span></div>
            </div>
            <div style={cardLine}>
              <ListChecks size={14} style={iconWrap} />
              <div style={{ minWidth: 0 }}>
                <div style={labelStyle}>capability scope (read-only, the agent can never go beyond this)</div>
                <ul style={{ margin: 0, paddingLeft: 16, color: "var(--k-text)", display: "flex", flexDirection: "column", gap: 2 }}>
                  {lookup.view.capabilities.map((c) => <li key={c.id}>{c.label}</li>)}
                </ul>
              </div>
            </div>
            <div style={cardLine}>
              <CalendarClock size={14} style={iconWrap} />
              <div><div style={labelStyle}>validity window</div><span style={{ color: "var(--k-text)" }}>{fmtDate(lookup.view.startsAt)} to {fmtDate(lookup.view.expiresAt)}</span></div>
            </div>
            <div style={cardLine}>
              <ShieldCheck size={14} style={iconWrap} />
              <div><div style={labelStyle}>presented by (Korrith)</div><span style={{ color: "var(--k-text)" }}>{lookup.view.authorizedBy}</span></div>
            </div>
          </div>

          {/* The FULL agreement the client signs: the same versioned template and Schedule A that
              render into the executed PDF, readable in-page (expandable) before signing. */}
          <details data-full-agreement open style={{ border: "1px solid var(--k-line)" }}>
            <summary style={{ cursor: "pointer", padding: "10px 16px", fontSize: 11.5, color: "var(--k-text)", display: "flex", alignItems: "center", gap: 8, listStyle: "none" }}>
              <FileText size={14} style={{ color: "var(--k-blue)" }} />
              <span>The full authorization agreement (read before signing)</span>
            </summary>
            <div style={{ borderTop: "1px solid var(--k-line)", padding: "14px 18px", maxHeight: 360, overflowY: "auto" }}>
              <div style={{ fontSize: 10, color: "var(--k-amber)", border: "1px solid var(--k-amber)", padding: "6px 10px", marginBottom: 12, lineHeight: 1.5 }}>{lookup.view.agreement.placeholder}</div>
              <div style={{ fontSize: 13, color: "var(--k-text)", marginBottom: 10 }}>Host Agent Authorization Agreement</div>
              <ol style={{ margin: 0, paddingLeft: 18, display: "flex", flexDirection: "column", gap: 9, fontSize: 11.5, color: "var(--k-sub)", lineHeight: 1.7, textAlign: "justify" }}>
                {lookup.view.agreement.clauses.map((c, i) => <li key={i}>{c}</li>)}
              </ol>
              <div style={{ fontSize: 11.5, color: "var(--k-text)", margin: "16px 0 6px", borderBottom: "1px solid var(--k-line)", paddingBottom: 4 }}>Schedule A: authorization detail (from the Korrith record)</div>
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

          <SignForm token={token} consent={lookup.view.consent} />
        </>
      )}
    </div>
  );
}
