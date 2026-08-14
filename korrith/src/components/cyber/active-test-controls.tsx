"use client";

import * as React from "react";
import { useActionState } from "react";
import { ShieldOff, PenLine, RotateCcw, Link2, Check, ExternalLink, Zap, ZapOff, AlertOctagon, RefreshCw } from "lucide-react";

import { InlineLoader } from "@/components/loader/inline-loader";
import {
  draftActiveTestAction,
  reissueActiveLinkAction,
  countersignActiveAction,
  rejectActiveAction,
  revokeActiveAction,
  armAction,
  disarmAction,
  tripKillSwitchAction,
  resetKillSwitchAction,
  type DraftState,
  type ActState,
} from "@/app/(dashboard)/active-testing/actions";

const ghost = { background: "transparent", border: "1px solid var(--k-line)", padding: "4px 10px", fontSize: 11, display: "inline-flex", alignItems: "center", gap: 6, cursor: "pointer" } as const;
const field = { background: "var(--k-hair)", border: "1px solid var(--k-line)", color: "var(--k-text)", padding: "5px 8px", fontSize: 12 } as const;
function isoDate(d: Date): string { return d.toISOString().slice(0, 10); }

// Reveal the secure client signing LINK for the Rules of Engagement (origin + /active-authorize/<token>),
// clickable (new tab) and copyable. Single-use, shown once.
function SignLinkReveal({ token, expiresAt }: { token: string; expiresAt?: string }) {
  const [origin, setOrigin] = React.useState("");
  const [copied, setCopied] = React.useState(false);
  React.useEffect(() => { setOrigin(window.location.origin); }, []);
  const link = `${origin}/active-authorize/${token}`;
  return (
    <div style={{ marginTop: 8, display: "flex", flexDirection: "column", gap: 6 }}>
      <span style={{ fontSize: 10, color: "var(--k-faint)" }}>client signing link (single-use{expiresAt ? `, expires ${expiresAt.slice(0, 10)}` : ""}), send it to the client signatory or open it to review</span>
      <div style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
        <a data-active-sign-link href={link} target="_blank" rel="noopener noreferrer" style={{ fontSize: 11, color: "var(--k-blue)", background: "var(--k-hair)", padding: "3px 8px", wordBreak: "break-all", flex: "1 1 240px", textDecoration: "underline" }}>{link}</a>
        <a href={link} target="_blank" rel="noopener noreferrer" style={{ ...ghost, color: "var(--k-blue)", textDecoration: "none" }}><ExternalLink size={12} /> open</a>
        <button type="button" onClick={async () => { try { await navigator.clipboard.writeText(link); setCopied(true); setTimeout(() => setCopied(false), 1500); } catch { /* copy by hand */ } }} style={{ ...ghost, color: copied ? "var(--k-green)" : "var(--k-blue)" }}>
          {copied ? <Check size={12} /> : <Link2 size={12} />} {copied ? "copied" : "copy link"}
        </button>
      </div>
    </div>
  );
}

const TEST_TYPE_LABEL: Record<string, string> = {
  "default-credential": "default-credential testing",
  "weak-credential": "weak-credential testing",
  "exposed-service-validation": "exposed-service validation",
};

// Draft a Rules of Engagement authorization. Inside a client scope it is locked to that client; from
// the estate scope the operator picks the client or the estate owned-asset path.
export function DraftActiveTestForm({ clients, testTypes, lockedClient }: { clients: { id: string; name: string }[]; testTypes: string[]; lockedClient?: { id: string; name: string } }) {
  const [state, formAction, isPending] = useActionState<DraftState, FormData>(draftActiveTestAction, null);
  const today = new Date();
  const in30 = new Date(today.getTime() + 30 * 86400_000);
  return (
    <form action={formAction} className="font-mono" data-draft-active-test style={{ display: "flex", flexDirection: "column", gap: 10, padding: "14px 16px" }}>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, flex: "1 1 200px" }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>client (or the estate owned-asset path)</span>
          {lockedClient ? (
            <>
              <input type="hidden" name="clientId" value={lockedClient.id} />
              <div data-locked-client style={{ ...field, color: "var(--k-text)" }}>{lockedClient.name}</div>
            </>
          ) : (
            <select name="clientId" defaultValue="estate" style={field}>
              <option value="estate">estate (owned asset, no client consent)</option>
              {clients.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
            </select>
          )}
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, flex: "1 1 200px" }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>SOW / engagement reference</span>
          <input name="engagementRef" required placeholder="ROE-2026-001" style={field} />
        </label>
      </div>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, flex: "1 1 200px" }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>target host(s), comma or space separated</span>
          <input name="targetHosts" placeholder="stg-web-01" style={field} />
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, flex: "1 1 200px" }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>target domain(s)</span>
          <input name="targetDomains" placeholder="staging.example.com" style={field} />
        </label>
      </div>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
        <span style={{ fontSize: 10.5, color: "var(--k-faint)", flexBasis: "100%" }}>authorized test types (the gate refuses any type beyond these)</span>
        {testTypes.map((tt) => (
          <label key={tt} style={{ display: "inline-flex", alignItems: "center", gap: 5, fontSize: 11, color: "var(--k-sub)" }}>
            <input type="checkbox" name="testTypes" value={tt} style={{ accentColor: "var(--k-blue)" }} /> {TEST_TYPE_LABEL[tt] ?? tt}
          </label>
        ))}
      </div>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, flex: "1 1 130px" }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>intensity ceiling</span>
          <select name="intensity" defaultValue="standard" style={field}><option value="low">low</option><option value="standard">standard</option><option value="aggressive">aggressive</option></select>
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, flex: "1 1 130px" }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>environment</span>
          <select name="environment" defaultValue="staging" style={field}><option value="staging">staging (default)</option><option value="production">production</option></select>
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, flex: "1 1 130px" }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>window from</span>
          <input type="date" name="startsAt" required defaultValue={isoDate(today)} style={field} />
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, flex: "1 1 130px" }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>window to</span>
          <input type="date" name="expiresAt" required defaultValue={isoDate(in30)} style={field} />
        </label>
      </div>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 10 }}>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, flex: "1 1 160px" }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>authorized by (operator signatory)</span>
          <input name="authorizedBy" required placeholder="operator lead, name / title" style={field} />
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, flex: "1 1 140px" }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>hosting provider (AUP)</span>
          <input name="aupProvider" required placeholder="Hostinger" style={field} />
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 4, flex: "1 1 160px" }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>AUP attested by (operator)</span>
          <input name="aupAttestedBy" required placeholder="operator lead, name / title" style={field} />
        </label>
      </div>
      <label style={{ display: "flex", alignItems: "flex-start", gap: 8, fontSize: 11, color: "var(--k-sub)", lineHeight: 1.5 }}>
        <input type="checkbox" name="aupConfirm" style={{ accentColor: "var(--k-blue)", marginTop: 2 }} />
        <span>I attest the hosting-provider Acceptable Use Policy permits this active testing of these targets.</span>
      </label>
      <label style={{ display: "flex", alignItems: "flex-start", gap: 8, fontSize: 11, color: "var(--k-sub)", lineHeight: 1.5 }}>
        <input type="checkbox" name="instabilityAck" data-instability-ack style={{ accentColor: "var(--k-amber)", marginTop: 2 }} />
        <span>Instability acknowledgment (required for adversary emulation): I acknowledge that autonomous, chained emulation can be disruptive and is staging-only.</span>
      </label>
      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <button type="submit" data-draft-active-submit disabled={isPending} style={{ ...ghost, color: "var(--k-blue)", borderColor: "var(--k-blue)", opacity: isPending ? 0.7 : 1 }}>
          {isPending ? <InlineLoader size={11} /> : <PenLine size={12} />} {isPending ? "drafting" : "draft Rules of Engagement"}
        </button>
        {state && !state.ok && !isPending ? <span style={{ fontSize: 10.5, color: "var(--k-red)" }}>{state.reason}</span> : null}
      </div>
      {state?.ok && !isPending ? (
        <div style={{ borderTop: "1px solid var(--k-line)", paddingTop: 10 }}>
          <span style={{ fontSize: 10.5, color: "var(--k-amber)" }}>{state.reason}</span>
          {state.signToken ? <SignLinkReveal token={state.signToken} expiresAt={state.signLinkExpiresAt} /> : null}
        </div>
      ) : null}
    </form>
  );
}

function NamedActionForm({ action, authId, field: fieldName, placeholder, label, icon, color, data }: { action: (p: ActState, f: FormData) => Promise<ActState>; authId: string; field: string; placeholder: string; label: string; icon: React.ReactNode; color: string; data: string }) {
  const [state, formAction, isPending] = useActionState<ActState, FormData>(action, null);
  return (
    <form action={formAction} {...{ [data]: "" }} style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
      <input type="hidden" name="authId" value={authId} />
      <input name={fieldName} required placeholder={placeholder} style={{ ...field, flex: "1 1 180px", fontSize: 11, padding: "4px 8px" }} />
      <button type="submit" disabled={isPending} style={{ ...ghost, color, borderColor: color, opacity: isPending ? 0.7 : 1 }}>
        {isPending ? <InlineLoader size={11} /> : icon} {label}
      </button>
      {state && !isPending ? <span style={{ fontSize: 10.5, color: state.ok ? "var(--k-green)" : "var(--k-red)" }}>{state.message}</span> : null}
    </form>
  );
}

export function ArmForm({ authId }: { authId: string }) {
  return <NamedActionForm action={armAction} authId={authId} field="armedBy" placeholder="arming operator, name / title" label="arm for engagement" icon={<Zap size={12} />} color="var(--k-amber)" data="data-arm-form" />;
}
export function CountersignActiveForm({ authId }: { authId: string }) {
  return <NamedActionForm action={countersignActiveAction} authId={authId} field="countersignedBy" placeholder="estate reviewer, name / title" label="review & countersign" icon={<PenLine size={12} />} color="var(--k-green)" data="data-countersign-active" />;
}
export function RejectActiveForm({ authId }: { authId: string }) {
  return <NamedActionForm action={rejectActiveAction} authId={authId} field="rejectReason" placeholder="reason for rejecting" label="reject" icon={<ShieldOff size={12} />} color="var(--k-red)" data="data-reject-active" />;
}

function SimpleButton({ action, authId, label, icon, color, data }: { action: (p: ActState, f: FormData) => Promise<ActState>; authId: string; label: string; icon: React.ReactNode; color: string; data: string }) {
  const [state, formAction, isPending] = useActionState<ActState, FormData>(action, null);
  return (
    <form action={formAction} {...{ [data]: "" }} style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
      <input type="hidden" name="authId" value={authId} />
      <button type="submit" disabled={isPending} style={{ ...ghost, color, borderColor: color, opacity: isPending ? 0.7 : 1 }}>
        {isPending ? <InlineLoader size={11} /> : icon} {label}
      </button>
      {state && !isPending ? <span style={{ fontSize: 10.5, color: state.ok ? "var(--k-green)" : "var(--k-red)" }}>{state.message}</span> : null}
    </form>
  );
}
export function DisarmButton({ authId }: { authId: string }) {
  return <SimpleButton action={disarmAction} authId={authId} label="disarm" icon={<ZapOff size={12} />} color="var(--k-sub)" data="data-disarm" />;
}
export function RevokeActiveButton({ authId }: { authId: string }) {
  return <SimpleButton action={revokeActiveAction} authId={authId} label="revoke" icon={<ShieldOff size={12} />} color="var(--k-red)" data="data-revoke-active" />;
}

export function ReissueActiveLinkButton({ authId }: { authId: string }) {
  const [state, formAction, isPending] = useActionState<DraftState, FormData>(reissueActiveLinkAction, null);
  return (
    <form action={formAction} data-reissue-active style={{ display: "flex", flexDirection: "column", gap: 6 }}>
      <input type="hidden" name="authId" value={authId} />
      <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
        <button type="submit" disabled={isPending} style={{ ...ghost, color: "var(--k-blue)", borderColor: "var(--k-blue)", opacity: isPending ? 0.7 : 1 }}>
          {isPending ? <InlineLoader size={11} /> : <RotateCcw size={12} />} {isPending ? "issuing" : "issue new signing link"}
        </button>
        {state && !state.ok && !isPending ? <span style={{ fontSize: 10.5, color: "var(--k-red)" }}>{state.reason}</span> : null}
      </div>
      {state?.ok && state.signToken && !isPending ? <SignLinkReveal token={state.signToken} expiresAt={state.signLinkExpiresAt} /> : null}
    </form>
  );
}

// The prominent global kill-switch: trip (with a name and optional reason) or, when tripped, reset.
export function KillSwitchControl({ tripped, trippedBy, trippedAt }: { tripped: boolean; trippedBy: string | null; trippedAt: string | null }) {
  const [tripState, tripAction, tripping] = useActionState<ActState, FormData>(tripKillSwitchAction, null);
  const [resetState, resetAction, resetting] = useActionState<ActState, FormData>(resetKillSwitchAction, null);
  if (tripped) {
    return (
      <div data-killswitch-tripped className="font-mono" style={{ padding: "16px 18px", border: "2px solid var(--k-red)", background: "color-mix(in srgb, var(--k-red) 8%, transparent)", display: "flex", flexDirection: "column", gap: 10 }}>
        <div style={{ display: "flex", alignItems: "center", gap: 10, color: "var(--k-red)", fontSize: 15 }}>
          <AlertOctagon size={20} /> Kill-switch TRIPPED: all active testing is halted
        </div>
        <div style={{ fontSize: 11, color: "var(--k-sub)", lineHeight: 1.5 }}>
          Everything is disarmed and nothing can be armed until this is reset.{trippedBy ? ` Tripped by ${trippedBy}` : ""}{trippedAt ? ` at ${trippedAt}` : ""}.
        </div>
        <form action={resetAction} data-killswitch-reset style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
          <input name="resetBy" required placeholder="resetting operator, name / title" style={{ ...field, flex: "1 1 200px", fontSize: 11 }} />
          <button type="submit" disabled={resetting} style={{ ...ghost, color: "var(--k-amber)", borderColor: "var(--k-amber)", opacity: resetting ? 0.7 : 1 }}>
            {resetting ? <InlineLoader size={11} /> : <RefreshCw size={12} />} reset the kill-switch
          </button>
          {resetState && !resetting ? <span style={{ fontSize: 10.5, color: resetState.ok ? "var(--k-green)" : "var(--k-red)" }}>{resetState.message}</span> : null}
        </form>
      </div>
    );
  }
  return (
    <div data-killswitch-armed className="font-mono" style={{ padding: "14px 18px", border: "1px solid var(--k-line)", display: "flex", flexDirection: "column", gap: 8 }}>
      <div style={{ display: "flex", alignItems: "center", gap: 10, color: "var(--k-text)", fontSize: 13 }}>
        <AlertOctagon size={16} style={{ color: "var(--k-amber)" }} /> Global kill-switch
      </div>
      <div style={{ fontSize: 11, color: "var(--k-faint)", lineHeight: 1.5 }}>Not tripped. Tripping it immediately disarms every engagement and halts all active testing until it is explicitly reset.</div>
      <form action={tripAction} data-killswitch-trip style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 8 }}>
        <input name="trippedBy" required placeholder="operator, name / title" style={{ ...field, flex: "1 1 160px", fontSize: 11 }} />
        <input name="reason" placeholder="reason (optional)" style={{ ...field, flex: "1 1 160px", fontSize: 11 }} />
        <button type="submit" disabled={tripping} style={{ ...ghost, color: "var(--k-red)", borderColor: "var(--k-red)", opacity: tripping ? 0.7 : 1 }}>
          {tripping ? <InlineLoader size={11} /> : <AlertOctagon size={12} />} trip the kill-switch
        </button>
        {tripState && !tripping ? <span style={{ fontSize: 10.5, color: tripState.ok ? "var(--k-green)" : "var(--k-red)" }}>{tripState.message}</span> : null}
      </form>
    </div>
  );
}
