import { Cpu, KeyRound, ScrollText, ListChecks, FileSignature, Puzzle, BellRing } from "lucide-react";

import { requireOperator } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { prisma } from "@/lib/prisma";
import { hostAgentDrilldownForScope, hostAgentAuditForOrg, hostAuthorizationsForScope, HOST_AGENT_CAPABILITIES, HOST_AGENT_ALL_READERS, type HostAgentCapabilityStatus } from "@/lib/agents/host-agent";
import { NavLink } from "@/components/loader/nav-link";
import { Panel } from "@/components/instrument/instrument";
import { RevokeAgentButton, EnrollAgentForm, RecordAuthorizationForm, RevokeAuthorizationButton, CountersignForm, RejectAuthorizationForm, ReissueSignLinkButton } from "@/components/cyber/host-agent-controls";
import { relativeTime } from "@/lib/utils";

/*
 * Host-agent control plane surface (Phase 0), profile aware. The estate sees every
 * enrolled agent; a client profile sees only its own. Each row shows the host, the
 * bound client, the status, last-seen, the authorized capability scope, and a one-click
 * revoke. The operator issues one-time enrollment tokens here, and the audit trail of
 * every enrollment, ingest and revoke is surfaced below. Read-only over the agents.
 */
export const dynamic = "force-dynamic";

function fmt(d: Date | null): string {
  return d ? relativeTime(d) : "never";
}

const STATUS_TONE: Record<string, string> = { active: "var(--k-green)", pending: "var(--k-amber)", revoked: "var(--k-faint)" };

export default async function HostAgentsPage() {
  const t = await requireOperator();
  const scope = await getActiveScope(t);
  const [rows, audit, clients, authorizations] = await Promise.all([
    hostAgentDrilldownForScope(t.orgId, scope),
    hostAgentAuditForOrg(t.orgId),
    scope.kind === "estate" ? prisma.client.findMany({ where: { orgId: t.orgId, status: { not: "archived" } }, select: { id: true, name: true }, orderBy: { name: "asc" } }) : Promise.resolve([]),
    hostAuthorizationsForScope(t.orgId, scope),
  ]);
  const canManage = t.role === "owner" || t.role === "admin";
  // Inside a client's scope, the draft and enrollment forms are locked to that client (no picker),
  // so the operator can start and complete the flow for the client they are viewing. From the
  // estate scope the forms keep the client picker (and the estate owned-asset enrollment path).
  const lockedClient = scope.kind === "client" ? { id: scope.clientId, name: scope.clientName } : undefined;
  const AUTH_TONE: Record<string, string> = { authorized: "var(--k-green)", awaiting_client: "var(--k-blue)", awaiting_estate: "var(--k-amber)", pending: "var(--k-amber)", expired: "var(--k-amber)", rejected: "var(--k-red)", revoked: "var(--k-faint)" };
  const AUTH_LABEL: Record<string, string> = { authorized: "active (client-signed & countersigned)", awaiting_client: "awaiting client signature", awaiting_estate: "awaiting estate review", pending: "active, not yet valid", expired: "expired (cannot enroll)", rejected: "rejected (cannot enroll)", revoked: "revoked (cannot enroll)" };
  const CAP_TONE: Record<HostAgentCapabilityStatus["state"], string> = { live: "var(--k-green)", unavailable: "var(--k-amber)", pending: "var(--k-blue)", roadmap: "var(--k-faint)" };

  // Authorizations needing operator action, in the current (tenant-scoped) scope: primarily the
  // client-signed ones awaiting the estate's countersignature, secondarily those awaiting the
  // client's signature. Honest: only real pending rows; the banner is hidden when none are pending.
  const awaitingEstate = authorizations.filter((a) => a.status === "awaiting_estate").length;
  const awaitingClient = authorizations.filter((a) => a.status === "awaiting_client").length;
  const pendingTotal = awaitingEstate + awaitingClient;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-host-agents-page>
      {canManage && pendingTotal > 0 ? (
        <a data-pending-banner href="#scope-authorizations" style={{ textDecoration: "none", display: "flex", alignItems: "center", gap: 14, padding: "14px 18px", border: `1px solid ${awaitingEstate > 0 ? "var(--k-amber)" : "var(--k-blue)"}`, background: "var(--k-hair)" }}>
          <BellRing size={20} style={{ color: awaitingEstate > 0 ? "var(--k-amber)" : "var(--k-blue)", flex: "0 0 auto" }} />
          <div className="font-mono" style={{ display: "flex", flexDirection: "column", gap: 3, flex: 1, minWidth: 0 }}>
            <span data-pending-count style={{ fontSize: 13.5, color: "var(--k-text)" }}>
              {pendingTotal} scope authorization{pendingTotal === 1 ? "" : "s"} need{pendingTotal === 1 ? "s" : ""} your attention
            </span>
            <span style={{ fontSize: 11, color: "var(--k-sub)", lineHeight: 1.5 }}>
              {awaitingEstate > 0 ? <b style={{ color: "var(--k-amber)" }}>{awaitingEstate} awaiting estate review (countersign)</b> : null}
              {awaitingEstate > 0 && awaitingClient > 0 ? " · " : null}
              {awaitingClient > 0 ? <span style={{ color: "var(--k-blue)" }}>{awaitingClient} awaiting client signature</span> : null}
            </span>
          </div>
          <span className="font-mono" style={{ fontSize: 11, color: "var(--k-blue)", flex: "0 0 auto" }}>review below {"→"}</span>
        </a>
      ) : null}
      <Panel
        icon={Cpu}
        title={`Host agents${scope.kind === "client" ? ` · ${scope.clientName}` : ""}`}
        right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{rows.filter((r) => r.status === "active").length} active</span>}
      >
        <div className="px-4 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
          The trust root for host-internal capabilities. An agent reports a capability live only while it posts fresh signed evidence; an enrolled agent that goes silent reads unavailable (never clean), and a revoked or absent agent reads roadmap. Read-only: nothing here acts on a host.
        </div>
        {rows.length === 0 ? (
          <div className="px-4 py-6 font-mono" data-host-agents-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>
            No host agents enrolled yet. Host-internal capabilities read the honest roadmap state until an agent is enrolled for that client.
          </div>
        ) : (
          rows.map((r) => (
            <div key={r.id} data-host-agent-row data-status={r.status} className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", justifyContent: "space-between", gap: 12, padding: "12px 16px", borderTop: "1px solid var(--k-line)" }}>
              <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0, flex: "1 1 280px" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                  <span style={{ fontSize: 13, color: "var(--k-text)" }}>{r.host}</span>
                  <span data-agent-status style={{ fontSize: 10.5, color: STATUS_TONE[r.status] ?? "var(--k-faint)" }}>{r.status}</span>
                  {r.status === "active" ? <span style={{ fontSize: 10, color: r.fresh ? "var(--k-green)" : "var(--k-amber)" }}>{r.fresh ? "fresh" : "silent"}</span> : null}
                  <span style={{ fontSize: 10, color: "var(--k-faint)" }}>{r.clientName ?? "estate"}</span>
                </div>
                <div style={{ fontSize: 10, color: "var(--k-faint)" }}>enrolled {fmt(r.enrolledAt)} · last report {fmt(r.lastSeenAt)}</div>
                {/* Per-agent drill-down: each authorized capability and whether it is live
                    (fresh signed evidence), unavailable (silent past the window), pending (no
                    report yet) or roadmap (the agent is revoked). Operational and trust focused. */}
                <div data-agent-drilldown style={{ display: "flex", flexWrap: "wrap", gap: 6, marginTop: 2 }}>
                  {r.caps.length === 0 ? (
                    <span style={{ fontSize: 10, color: "var(--k-faint)" }}>no capabilities authorized</span>
                  ) : (
                    r.caps.map((c) => (
                      <span key={c.capability} data-cap-status={c.state} style={{ fontSize: 10, color: "var(--k-sub)", display: "inline-flex", alignItems: "center", gap: 4, border: "1px solid var(--k-line)", padding: "1px 6px" }}>
                        <span style={{ width: 5, height: 5, borderRadius: 9, background: CAP_TONE[c.state] }} />
                        {c.capability}
                        <span style={{ color: CAP_TONE[c.state] }}>{c.state}</span>
                        {c.lastEvidenceAt ? <span style={{ color: "var(--k-faint)" }}>{relativeTime(c.lastEvidenceAt)}</span> : null}
                      </span>
                    ))
                  )}
                </div>
                <div style={{ fontSize: 10, marginTop: 1 }}>
                  <NavLink href="/cybersecurity" style={{ color: "var(--k-blue)" }}>see the findings these reports produce</NavLink>
                </div>
              </div>
              {canManage && r.status === "active" ? <RevokeAgentButton agentId={r.id} /> : null}
            </div>
          ))
        )}
      </Panel>

      <div id="scope-authorizations" style={{ scrollMarginTop: 16 }}>
      <Panel
        icon={FileSignature}
        title={`Scope authorizations${scope.kind === "client" ? ` · ${scope.clientName}` : ""}`}
        right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{authorizations.filter((a) => a.status === "authorized").length} active</span>}
      >
        <div className="px-4 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
          All authorization is done online; there is no paper path. A client-owned host cannot be enrolled without a current, two-party-signed scope authorization that covers that exact host and the requested capability scope. The operator drafts it and issues a secure single-use signing link; the client opens the link, acknowledges the versioned consent, and e-signs (name and title, no login); the estate reviews and countersigns, which generates the executed agreement PDF (Schedule A populated from this record, both signatures, the consent version and hash) and is downloadable below. Only an active (client-signed AND countersigned) authorization opens enrollment. Prove-on-own-companies-first: the estate is the owned-asset path and needs no authorization. No active authorization, no token.
        </div>
        {authorizations.length === 0 ? (
          <div className="px-4 py-6 font-mono" data-authorizations-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>
            {scope.kind === "client" ? "No scope authorization on record for this client yet, so no host can be enrolled until one is drafted, client-signed and countersigned." : "No client scope authorizations on record yet. Draft one to begin the two-party signing; the estate is the owned-asset path."}
          </div>
        ) : (
          authorizations.map((a) => (
            <div key={a.id} data-authorization-row data-auth-status={a.status} className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "flex-start", justifyContent: "space-between", gap: 12, padding: "12px 16px", borderTop: "1px solid var(--k-line)" }}>
              <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0, flex: "1 1 320px" }}>
                <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                  <span style={{ fontSize: 13, color: "var(--k-text)" }}>{a.clientName ?? "client"}</span>
                  <span data-auth-status-label style={{ fontSize: 10.5, color: AUTH_TONE[a.status] ?? "var(--k-faint)" }}>{AUTH_LABEL[a.status] ?? a.status}</span>
                  <span style={{ fontSize: 10, color: "var(--k-faint)" }}>{a.engagementRef}</span>
                </div>
                <div style={{ fontSize: 10, color: "var(--k-faint)" }}>hosts: {a.hosts.join(", ")}</div>
                <div style={{ fontSize: 10, color: "var(--k-faint)" }}>scope: {a.capabilities.join(", ") || "none"}</div>
                <div style={{ fontSize: 10, color: "var(--k-faint)" }}>valid {a.startsAt.toISOString().slice(0, 10)} to {a.expiresAt.toISOString().slice(0, 10)} · drafted by {a.authorizedBy}</div>
                {/* The two-party signature trail, honest at every stage. */}
                <div data-auth-signing style={{ fontSize: 10, color: "var(--k-faint)" }}>
                  {a.clientSignedBy ? <span>client-signed by {a.clientSignedBy}{a.clientSignedTitle ? `, ${a.clientSignedTitle}` : ""}{a.clientSignedAt ? ` · ${a.clientSignedAt.toISOString().slice(0, 10)}` : ""}</span> : <span>client signature: not yet signed</span>}
                  {a.countersignedBy ? <span> · countersigned by {a.countersignedBy}{a.countersignedAt ? ` · ${a.countersignedAt.toISOString().slice(0, 10)}` : ""}</span> : null}
                  {a.consentVersion ? <span> · consent {a.consentVersion}</span> : null}
                  {a.status === "rejected" && a.rejectedReason ? <span style={{ color: "var(--k-red)" }}> · rejected: {a.rejectedReason}</span> : null}
                </div>
                {a.hasExecutedAgreement ? (
                  <div style={{ fontSize: 10, marginTop: 1 }}>
                    <a data-executed-agreement href={`/api/host-agents/authorization/${a.id}/agreement`} style={{ color: "var(--k-blue)", display: "inline-flex", alignItems: "center", gap: 4 }}>
                      <FileSignature size={11} /> download the executed agreement (PDF)
                    </a>
                  </div>
                ) : null}
                {/* Estate review actions appear only for a client-signed authorization. */}
                {canManage && a.status === "awaiting_estate" ? (
                  <div style={{ display: "flex", flexDirection: "column", gap: 6, marginTop: 4 }}>
                    <CountersignForm authId={a.id} />
                    <RejectAuthorizationForm authId={a.id} />
                  </div>
                ) : null}
                {/* Re-issue a signing link while awaiting the client, or to restart after a rejection. */}
                {canManage && (a.status === "awaiting_client" || a.status === "rejected") ? (
                  <div style={{ marginTop: 4 }}><ReissueSignLinkButton authId={a.id} /></div>
                ) : null}
              </div>
              {canManage && a.status !== "revoked" && a.status !== "rejected" ? <RevokeAuthorizationButton authId={a.id} /> : null}
            </div>
          ))
        )}
        {canManage ? (
          <div style={{ borderTop: "1px solid var(--k-line)" }}>
            <div className="px-4 pt-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)" }}>
              {scope.kind === "client" ? `Draft a scope authorization for ${scope.clientName} and issue the client signing link (two-party signing)` : "Draft a scope authorization and issue the client signing link (two-party signing)"}
            </div>
            <RecordAuthorizationForm clients={clients} capabilities={[...HOST_AGENT_CAPABILITIES]} readers={HOST_AGENT_ALL_READERS} lockedClient={lockedClient} />
          </div>
        ) : null}
      </Panel>
      </div>

      {canManage ? (
        <Panel icon={KeyRound} title="Enroll a host agent">
          <div className="px-4 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
            Issue a one-time, short-lived enrollment token bound to a host, a client, and the capabilities the agent may report. For a client-owned host this is gated by the two-party signing above: the token is refused unless an active (client-signed AND estate-countersigned) authorization covers that host and the requested scope, and it can never request a capability beyond the authorized scope. If the host is still awaiting the client's signature or the estate's countersignature, the token issue states exactly that and stays locked. The token is shown once; the agent registers its own key and receives a per-agent scoped credential. No shared secret across agents.
          </div>
          <EnrollAgentForm clients={clients} capabilities={[...HOST_AGENT_CAPABILITIES]} readers={HOST_AGENT_ALL_READERS} lockedClient={lockedClient} />
        </Panel>
      ) : null}

      {canManage ? (
        <Panel icon={ListChecks} title="Install an agent on a host">
          <div className="px-4 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
            The host agent is a small read-only, outbound-only binary. It ships the universal readers (os-patch, config-posture, identity-access including file-integrity) on any host, and the present-only readers (host-malware via ClamAV, crowdsec) where the tool is installed. It is scope-bound: it only reads and ships the capabilities the token authorized.
          </div>
          <div data-agent-install-steps style={{ padding: "12px 16px", display: "flex", flexDirection: "column", gap: 10, fontSize: 12, color: "var(--k-sub)", lineHeight: 1.6 }}>
            <div><b style={{ color: "var(--k-text)" }}>1. Issue a one-time token.</b> Above, issue an enrollment token bound to the host, the client, and the capabilities the agent may report. It is shown once and is short-lived.</div>
            <div><b style={{ color: "var(--k-text)" }}>2. Get the signed binary onto the box.</b> Build it (<code style={{ color: "var(--k-text)" }}>cd agent &amp;&amp; go build -o korrith-agent .</code>) and copy it over, or fetch the signed release artifact and verify its signature before installing.</div>
            <div>
              <b style={{ color: "var(--k-text)" }}>3. Run the installer with the token.</b>
              <div style={{ marginTop: 4 }}><code style={{ color: "var(--k-text)", background: "var(--k-hair)", padding: "3px 8px", display: "inline-block" }}>sudo ./install.sh --url https://your-korrith-host --token YOUR_TOKEN</code></div>
              <div style={{ fontSize: 11, color: "var(--k-faint)", marginTop: 3 }}>It creates a dedicated unprivileged user, installs the binary and a systemd service and timer, enrolls (storing the credential and key 0600), and ships the first report.</div>
            </div>
            <div><b style={{ color: "var(--k-text)" }}>4. Watch it flip.</b> The agent appears active above, and each authorized capability flips from roadmap to live on the next report (a present-only reader reads honest-unavailable where its tool is not installed). If the agent goes silent past the freshness window, its capabilities read unavailable (never a clean bill).</div>
          </div>
          <div className="px-4 py-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", lineHeight: 1.6 }}>
            Security: read-only, outbound HTTPS only, no inbound port, ever; it runs as a dedicated unprivileged user with only the read access each reader needs, signs every payload with its own key, and verifies it is talking to the real Korrith. Strict PII discipline: privileged accounts are reported at role and count level, end-users in aggregate only, never a name, email, or file content. Revoke any agent anytime from this page; the credential is invalidated immediately and its capabilities flip back to roadmap.
          </div>
        </Panel>
      ) : null}

      {canManage ? (
        <Panel icon={Puzzle} title="Install the WordPress plugin (no-shell clients)">
          <div className="px-4 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
            The second form factor, for clients with no shell access. It is the same read-only, outbound-only, signed-evidence agent as the server binary, but app-level (inside WordPress, not the host shell) and installed from the WP admin with no terminal. Its app-level readers are the authoritative WordPress component inventory (cms-inventory), user posture at role and count level (identity-access), file-integrity of core and plugin files against the published baselines (file-integrity), and security configuration posture (config-posture), all read from inside WordPress, unlike the outside-in cms-scan fingerprint.
          </div>
          <div data-wp-plugin-steps style={{ padding: "12px 16px", display: "flex", flexDirection: "column", gap: 10, fontSize: 12, color: "var(--k-sub)", lineHeight: 1.6 }}>
            <div><b style={{ color: "var(--k-text)" }}>1. Issue a one-time token.</b> Above, issue an enrollment token bound to the WordPress site as the host, the client, and the WordPress reader capabilities (cms-inventory, identity-access, file-integrity, config-posture), within a current scope authorization.</div>
            <div><b style={{ color: "var(--k-text)" }}>2. Build the plugin zip.</b> Package it (<code style={{ color: "var(--k-text)" }}>npm run wp:build</code>) to produce <code style={{ color: "var(--k-text)" }}>korrith-agent-wordpress.zip</code>.</div>
            <div><b style={{ color: "var(--k-text)" }}>3. Install from the WP admin.</b> Upload and activate the plugin zip in the WordPress admin (Plugins, Add New, Upload), then open Settings, Korrith Agent, paste the Korrith URL and the token, and enrol. No terminal needed; the plugin generates its own Ed25519 key and stores the per-agent credential in WordPress.</div>
            <div><b style={{ color: "var(--k-text)" }}>4. Watch them flip.</b> On a WordPress schedule (wp-cron) the plugin signs and ships each authorized reader; every capability flips from roadmap to live for that client on its first signed report, becomes scored findings in the unified set, and reads unavailable (never a clean bill) if the plugin goes silent. A reader that cannot read ships an honest-unavailable reading, never a fabricated clean.</div>
          </div>
          <div className="px-4 py-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", lineHeight: 1.6 }}>
            App-level, not host-shell. Read-only, outbound HTTPS only, no inbound surface; scope-bound to the capabilities the token authorized; PII-free (component slugs, versions, role names, counts and file paths only, never a name, email, file content or secret value: identity-access reads accounts at role and count level only and file-integrity reads only whether a salt is set, never its value). It signs over the same canonical message as the server agent, so the signing contract holds across the binary and the plugin alike.
          </div>
        </Panel>
      ) : null}

      <Panel icon={ScrollText} title="Control-plane audit trail" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{audit.length} recent</span>}>
        {audit.length === 0 ? (
          <div className="px-4 py-6 font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>No host-agent control-plane activity yet.</div>
        ) : (
          audit.map((a) => (
            <div key={a.id} data-host-agent-audit className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10, padding: "9px 16px", borderTop: "1px solid var(--k-line)", fontSize: 11 }}>
              <span style={{ color: "var(--k-text)", flex: "1 1 220px" }}>{a.action.replace("host-agent.", "")}</span>
              <span style={{ color: "var(--k-faint)" }}>{a.actorType}</span>
              <span style={{ color: "var(--k-faint)" }}>{relativeTime(a.createdAt)}</span>
            </div>
          ))
        )}
      </Panel>
    </div>
  );
}
