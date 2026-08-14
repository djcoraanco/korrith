"use client";

import * as React from "react";
import { useActionState } from "react";
import { ShieldOff, KeyRound, Copy, Check, Link2, PenLine, RotateCcw, ExternalLink } from "lucide-react";

import { InlineLoader } from "@/components/loader/inline-loader";
import { createAgentTokenAction, revokeAgentAction, createAuthorizationAction, revokeAuthorizationAction, reissueSignLinkAction, countersignAuthorizationAction, rejectAuthorizationAction, type TokenState, type RevokeState, type AuthState } from "@/app/(dashboard)/host-agents/actions";

const ghost = {
  background: "transparent",
  border: "1px solid var(--k-line)",
  padding: "4px 10px",
  fontSize: 11,
  display: "inline-flex",
  alignItems: "center",
  gap: 6,
  cursor: "pointer",
} as const;

// One-click revoke: immediately invalidates the agent's credential and flips its
// capabilities back to roadmap.
export function RevokeAgentButton({ agentId }: { agentId: string }) {
  const [state, formAction, isPending] = useActionState<RevokeState, FormData>(revokeAgentAction, null);
  return (
    <form action={formAction} style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
      <input type="hidden" name="agentId" value={agentId} />
      <button type="submit" data-revoke-agent disabled={isPending} style={{ ...ghost, color: "var(--k-red)", borderColor: "var(--k-red)", opacity: isPending ? 0.7 : 1 }}>
        {isPending ? <InlineLoader size={11} /> : <ShieldOff size={12} />} {isPending ? "revoking" : "revoke"}
      </button>
      {state && !isPending ? <span style={{ fontSize: 10.5, color: state.ok ? "var(--k-green)" : "var(--k-red)" }}>{state.message}</span> : null}
    </form>
  );
}

// One-click revoke of a scope authorization: revokes any agent under it and flips its
// capabilities back to roadmap.
export function RevokeAuthorizationButton({ authId }: { authId: string }) {
  const [state, formAction, isPending] = useActionState<RevokeState, FormData>(revokeAuthorizationAction, null);
  return (
    <form action={formAction} style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
      <input type="hidden" name="authId" value={authId} />
      <button type="submit" data-revoke-authorization disabled={isPending} style={{ ...ghost, color: "var(--k-red)", borderColor: "var(--k-red)", opacity: isPending ? 0.7 : 1 }}>
        {isPending ? <InlineLoader size={11} /> : <ShieldOff size={12} />} {isPending ? "revoking" : "revoke"}
      </button>
      {state && !isPending ? <span style={{ fontSize: 10.5, color: state.ok ? "var(--k-green)" : "var(--k-red)" }}>{state.message}</span> : null}
    </form>
  );
}

const field = { background: "var(--k-hair)", border: "1px solid var(--k-line)", color: "var(--k-text)", padding: "5px 8px", fontSize: 12 } as const;
function isoDate(d: Date): string { return d.toISOString().slice(0, 10); }

// Record a per-client, per-host scope authorization (the signed SOW). The gate the token
// issuance enforces: no current authorization on record means no client-host enrollment. When
// rendered inside a client's scope, the client is locked to that client (no picker); from the
// estate scope, the operator picks the client from the list.
export function RecordAuthorizationForm({ clients, capabilities, readers, lockedClient }: { clients: { id: string; name: string }[]; capabilities: string[]; readers: Record<string, "universal" | "present-only" | "app-level">; lockedClient?: { id: string; name: string } }) {
  const [state, formAction, isPending] = useActionState<AuthState, FormData>(createAuthorizationAction, null);
  const today = new Date();
  const in90 = new Date(today.getTime() + 90 * 86400_000);
  return (
    <form action={formAction} className="font-mono" data-record-authorization style={{ display: "flex", flexDirection: "column", gap: 10, padding: "14px 16px" }}>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, flex: "1 1 200px" }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>client</span>
          {lockedClient ? (
            <>
              <input type="hidden" name="clientId" value={lockedClient.id} />
              <div data-locked-client style={{ ...field, color: "var(--k-text)" }}>{lockedClient.name}</div>
            </>
          ) : (
            <select name="clientId" required defaultValue="" style={field}>
              <option value="" disabled>select a client</option>
              {clients.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
            </select>
          )}
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, flex: "1 1 200px" }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>SOW / engagement reference</span>
          <input name="engagementRef" required placeholder="SOW-2026-014" style={field} />
        </label>
      </div>
      <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
        <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>authorized host(s), comma or space separated</span>
        <input name="hosts" required placeholder="client-web-01, client-db-01" style={field} />
      </label>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
        <span style={{ fontSize: 10.5, color: "var(--k-faint)", flexBasis: "100%" }}>authorized capability scope (the agent can never request beyond this)</span>
        {capabilities.map((c) => (
          <label key={c} style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 11, color: "var(--k-sub)" }}>
            <input type="checkbox" name="capabilities" value={c} defaultChecked={readers[c] === "universal"} style={{ accentColor: "var(--k-blue)" }} /> {c}
          </label>
        ))}
      </div>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, flex: "1 1 220px" }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>authorized by (operator signatory, name / title)</span>
          <input name="authorizedBy" required placeholder="operator engagement lead" style={field} />
          <span style={{ fontSize: 9.5, color: "var(--k-faint)" }}>the client signatory is captured when they e-sign the link, not entered here</span>
        </label>
      </div>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, flex: "1 1 140px" }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>valid from</span>
          <input type="date" name="startsAt" required defaultValue={isoDate(today)} style={field} />
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, flex: "1 1 140px" }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>expires</span>
          <input type="date" name="expiresAt" required defaultValue={isoDate(in90)} style={field} />
        </label>
      </div>
      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <button type="submit" data-record-auth disabled={isPending} style={{ ...ghost, color: "var(--k-blue)", borderColor: "var(--k-blue)", opacity: isPending ? 0.7 : 1 }}>
          {isPending ? <InlineLoader size={11} /> : <PenLine size={12} />} {isPending ? "drafting" : "draft authorization & issue signing link"}
        </button>
        {state && !state.ok && !isPending ? <span style={{ fontSize: 10.5, color: "var(--k-red)" }}>{state.reason}</span> : null}
      </div>
      {state?.ok && state.signToken && !isPending ? (
        <div style={{ borderTop: "1px solid var(--k-line)", paddingTop: 10 }}>
          <span style={{ fontSize: 10.5, color: "var(--k-amber)" }}>{state.reason}</span>
          <SignLinkReveal token={state.signToken} expiresAt={state.signLinkExpiresAt} />
        </div>
      ) : null}
    </form>
  );
}

// Reveal the secure client signing LINK (origin + /authorize/<token>) for the operator to send.
// The link is single-use and expiring; the page only ever shows it once, right after it is issued.
function SignLinkReveal({ token, expiresAt }: { token: string; expiresAt?: string }) {
  const [origin, setOrigin] = React.useState("");
  const [copied, setCopied] = React.useState(false);
  React.useEffect(() => { setOrigin(window.location.origin); }, []);
  const link = `${origin}/authorize/${token}`;
  return (
    <div style={{ marginTop: 8, display: "flex", flexDirection: "column", gap: 6 }}>
      <span style={{ fontSize: 10, color: "var(--k-faint)" }}>client signing link (single-use{expiresAt ? `, expires ${expiresAt.slice(0, 10)}` : ""}), send it to the client signatory, or open it to review</span>
      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
        {/* The link is a real clickable anchor (opens the signing surface in a new tab), in addition
            to the copy button. rel="noopener noreferrer" so the opened tab cannot reach this one. */}
        <a data-sign-link href={link} target="_blank" rel="noopener noreferrer" style={{ fontSize: 11, color: "var(--k-blue)", background: "var(--k-hair)", padding: "3px 8px", wordBreak: "break-all", flex: "1 1 240px", textDecoration: "underline" }}>{link}</a>
        <a data-open-sign-link href={link} target="_blank" rel="noopener noreferrer" style={{ ...ghost, color: "var(--k-blue)", textDecoration: "none" }}>
          <ExternalLink size={12} /> open
        </a>
        <button type="button" onClick={async () => { try { await navigator.clipboard.writeText(link); setCopied(true); setTimeout(() => setCopied(false), 1500); } catch { /* copy by hand */ } }} style={{ ...ghost, color: copied ? "var(--k-green)" : "var(--k-blue)" }}>
          {copied ? <Check size={12} /> : <Link2 size={12} />} {copied ? "copied" : "copy link"}
        </button>
      </div>
    </div>
  );
}

// Estate review: countersign a client-signed authorization (moves it to active, the gate opens),
// capturing the estate countersignatory's name / title.
export function CountersignForm({ authId }: { authId: string }) {
  const [state, formAction, isPending] = useActionState<RevokeState, FormData>(countersignAuthorizationAction, null);
  return (
    <form action={formAction} data-countersign-form style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
      <input type="hidden" name="authId" value={authId} />
      <input name="countersignedBy" required placeholder="estate reviewer, name / title" style={{ ...field, flex: "1 1 180px", fontSize: 11, padding: "4px 8px" }} />
      <button type="submit" data-countersign disabled={isPending} style={{ ...ghost, color: "var(--k-green)", borderColor: "var(--k-green)", opacity: isPending ? 0.7 : 1 }}>
        {isPending ? <InlineLoader size={11} /> : <PenLine size={12} />} {isPending ? "countersigning" : "review & countersign"}
      </button>
      {state && !isPending ? <span style={{ fontSize: 10.5, color: state.ok ? "var(--k-green)" : "var(--k-red)" }}>{state.message}</span> : null}
    </form>
  );
}

// Estate review: reject a client-signed authorization with a reason (enrollment stays locked).
export function RejectAuthorizationForm({ authId }: { authId: string }) {
  const [state, formAction, isPending] = useActionState<RevokeState, FormData>(rejectAuthorizationAction, null);
  return (
    <form action={formAction} data-reject-form style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
      <input type="hidden" name="authId" value={authId} />
      <input name="rejectReason" required placeholder="reason for rejecting" style={{ ...field, flex: "1 1 180px", fontSize: 11, padding: "4px 8px" }} />
      <button type="submit" data-reject disabled={isPending} style={{ ...ghost, color: "var(--k-red)", borderColor: "var(--k-red)", opacity: isPending ? 0.7 : 1 }}>
        {isPending ? <InlineLoader size={11} /> : <ShieldOff size={12} />} {isPending ? "rejecting" : "reject"}
      </button>
      {state && !isPending ? <span style={{ fontSize: 10.5, color: state.ok ? "var(--k-green)" : "var(--k-red)" }}>{state.message}</span> : null}
    </form>
  );
}

// Re-issue a single-use client signing link (after a rejection or an expired link). Reveals the
// fresh link once.
export function ReissueSignLinkButton({ authId }: { authId: string }) {
  const [state, formAction, isPending] = useActionState<AuthState, FormData>(reissueSignLinkAction, null);
  return (
    <form action={formAction} data-reissue-form style={{ display: "flex", flexDirection: "column", gap: 6 }}>
      <input type="hidden" name="authId" value={authId} />
      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
        <button type="submit" data-reissue-link disabled={isPending} style={{ ...ghost, color: "var(--k-blue)", borderColor: "var(--k-blue)", opacity: isPending ? 0.7 : 1 }}>
          {isPending ? <InlineLoader size={11} /> : <RotateCcw size={12} />} {isPending ? "issuing" : "issue new signing link"}
        </button>
        {state && !state.ok && !isPending ? <span style={{ fontSize: 10.5, color: "var(--k-red)" }}>{state.reason}</span> : null}
      </div>
      {state?.ok && state.signToken && !isPending ? <SignLinkReveal token={state.signToken} expiresAt={state.signLinkExpiresAt} /> : null}
    </form>
  );
}

function CopyToken({ token }: { token: string }) {
  const [copied, setCopied] = React.useState(false);
  return (
    <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8, marginTop: 8 }}>
      <code data-agent-token style={{ fontSize: 11, color: "var(--k-text)", background: "var(--k-hair)", padding: "3px 8px", wordBreak: "break-all", flex: "1 1 240px" }}>{token}</code>
      <button
        type="button"
        onClick={async () => {
          try { await navigator.clipboard.writeText(token); setCopied(true); setTimeout(() => setCopied(false), 1500); } catch { /* visible to copy by hand */ }
        }}
        style={{ ...ghost, color: copied ? "var(--k-green)" : "var(--k-blue)" }}
      >
        {copied ? <Check size={12} /> : <Copy size={12} />} {copied ? "copied" : "copy"}
      </button>
    </div>
  );
}

// Issue a one-time enrollment token bound to a host, a client (or the estate), and the
// capabilities the agent may report. The token is shown ONCE. Each capability is marked by
// what the agent ships today: a universal reader (any host), a present-only reader (where the
// tool is installed), or roadmap (control-plane authorized, no agent reader yet).
export function EnrollAgentForm({ clients, capabilities, readers, lockedClient }: { clients: { id: string; name: string }[]; capabilities: string[]; readers: Record<string, "universal" | "present-only" | "app-level">; lockedClient?: { id: string; name: string } }) {
  const [state, formAction, isPending] = useActionState<TokenState, FormData>(createAgentTokenAction, null);
  const tag = (c: string): { label: string; tone: string } => {
    const kind = readers[c];
    if (kind === "universal") return { label: "available · universal", tone: "var(--k-green)" };
    if (kind === "present-only") return { label: "available · present-only", tone: "var(--k-blue)" };
    if (kind === "app-level") return { label: "available · WordPress plugin", tone: "var(--k-cyan)" };
    return { label: "roadmap", tone: "var(--k-faint)" };
  };
  return (
    <form action={formAction} className="font-mono" style={{ display: "flex", flexDirection: "column", gap: 10, padding: "14px 16px" }}>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, flex: "1 1 200px" }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>host identifier</span>
          <input name="host" required placeholder="client-web-01" style={{ background: "var(--k-hair)", border: "1px solid var(--k-line)", color: "var(--k-text)", padding: "5px 8px", fontSize: 12 }} />
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, flex: "1 1 200px" }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>client</span>
          {lockedClient ? (
            <>
              <input type="hidden" name="clientId" value={lockedClient.id} />
              <div data-locked-client style={{ background: "var(--k-hair)", border: "1px solid var(--k-line)", color: "var(--k-text)", padding: "5px 8px", fontSize: 12 }}>{lockedClient.name}</div>
            </>
          ) : (
            <select name="clientId" defaultValue="estate" style={{ background: "var(--k-hair)", border: "1px solid var(--k-line)", color: "var(--k-text)", padding: "5px 8px", fontSize: 12 }}>
              <option value="estate">estate host</option>
              {clients.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
            </select>
          )}
        </label>
      </div>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
        <span style={{ fontSize: 10.5, color: "var(--k-faint)", flexBasis: "100%" }}>capabilities the agent may report (universal readers run on any host; present-only readers ship where the tool is installed; roadmap has no agent reader yet)</span>
        {capabilities.map((c) => {
          const t = tag(c);
          return (
            <label key={c} data-capability-option={c} style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 11, color: "var(--k-sub)" }}>
              <input type="checkbox" name="capabilities" value={c} defaultChecked={readers[c] === "universal"} style={{ accentColor: "var(--k-blue)" }} /> {c}
              <span style={{ fontSize: 9, color: t.tone }}>{t.label}</span>
            </label>
          );
        })}
      </div>
      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <button type="submit" data-issue-token disabled={isPending} style={{ ...ghost, color: "var(--k-blue)", borderColor: "var(--k-blue)", opacity: isPending ? 0.7 : 1 }}>
          {isPending ? <InlineLoader size={11} /> : <KeyRound size={12} />} {isPending ? "issuing" : "issue enrollment token"}
        </button>
        {state && !state.ok && !isPending ? <span style={{ fontSize: 10.5, color: "var(--k-red)" }}>{state.reason}</span> : null}
      </div>
      {state?.ok && state.token ? (
        <div style={{ borderTop: "1px solid var(--k-line)", paddingTop: 10 }}>
          <span style={{ fontSize: 10.5, color: "var(--k-amber)" }}>{state.reason}</span>
          <CopyToken token={state.token} />
        </div>
      ) : null}
    </form>
  );
}
