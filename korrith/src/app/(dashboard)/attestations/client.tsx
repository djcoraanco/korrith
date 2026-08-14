"use client";

import * as React from "react";
import { useActionState } from "react";
import { Loader2, BadgeCheck, ShieldQuestion } from "lucide-react";

import { issuePostureAttestation, issueNonExposureAttestation, issueRemediationAttestation, verifyPastedAttestation, type IssueState, type VerifyState } from "@/app/(dashboard)/attestations/actions";

const issueInitial: IssueState = null;
const verifyInitial: VerifyState = null;

const btnStyle: React.CSSProperties = { display: "inline-flex", alignItems: "center", gap: 6, background: "var(--k-ink)", border: "1px solid var(--k-line)", color: "var(--k-text)", fontSize: 12, padding: "6px 11px", cursor: "pointer", borderRadius: 4 };

// Issue a posture attestation (1.1): calls the existing capability's issue operation.
export function IssuePostureButton() {
  const [state, action, pending] = useActionState(issuePostureAttestation, issueInitial);
  return (
    <form action={action} style={{ display: "flex", flexDirection: "column", gap: 7, padding: "10px 16px" }}>
      <button type="submit" disabled={pending} style={btnStyle} className="font-mono">
        {pending ? <Loader2 size={13} className="animate-spin" /> : <BadgeCheck size={13} />} Issue a posture attestation
      </button>
      {state && <span className="font-mono" style={{ fontSize: 11, color: state.ok ? "var(--k-green)" : "var(--k-amber)" }}>{state.message}</span>}
    </form>
  );
}

// Issue a proof-of-non-exposure attestation (1.4).
export function IssueNonExposureButton() {
  const [state, action, pending] = useActionState(issueNonExposureAttestation, issueInitial);
  return (
    <form action={action} style={{ display: "flex", flexDirection: "column", gap: 7, padding: "10px 16px" }}>
      <button type="submit" disabled={pending} style={btnStyle} className="font-mono">
        {pending ? <Loader2 size={13} className="animate-spin" /> : <BadgeCheck size={13} />} Issue a proof-of-non-exposure
      </button>
      {state && <span className="font-mono" style={{ fontSize: 11, color: state.ok ? "var(--k-green)" : "var(--k-amber)" }}>{state.message}</span>}
    </form>
  );
}

// Issue a proof-of-remediation attestation (proven-closed only): reuses the same signer/verify/download path.
export function IssueRemediationButton() {
  const [state, action, pending] = useActionState(issueRemediationAttestation, issueInitial);
  return (
    <form action={action} style={{ display: "flex", flexDirection: "column", gap: 7, padding: "10px 16px" }}>
      <button type="submit" disabled={pending} style={btnStyle} className="font-mono">
        {pending ? <Loader2 size={13} className="animate-spin" /> : <BadgeCheck size={13} />} Issue a proof-of-remediation
      </button>
      {state && <span className="font-mono" style={{ fontSize: 11, color: state.ok ? "var(--k-green)" : "var(--k-amber)" }}>{state.message}</span>}
    </form>
  );
}

const STATUS_TONE: Record<string, string> = { genuine: "var(--k-green)", invalid: "var(--k-red)", stale: "var(--k-amber)", revoked: "var(--k-red)", expired: "var(--k-amber)" };

// The independent verifier (1.2): paste-or-load an attestation and see genuine / invalid / stale /
// revoked with the reason. Pre-filled with the current attestation for convenience.
export function AttestationVerifier({ prefill }: { prefill: string }) {
  const [state, action, pending] = useActionState(verifyPastedAttestation, verifyInitial);
  return (
    <form action={action} style={{ display: "flex", flexDirection: "column", gap: 9, padding: "12px 16px" }}>
      <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>Paste a shared attestation JSON, or use the loaded current one. Verification stands on the signature and the ledger, not on Korrith's word.</span>
      <textarea name="attestation" defaultValue={prefill} spellCheck={false} className="font-mono" style={{ width: "100%", minHeight: 120, background: "var(--k-ink)", border: "1px solid var(--k-line)", color: "var(--k-text)", fontSize: 10.5, padding: "8px 10px", outline: "none", resize: "vertical", lineHeight: 1.4 }} />
      <button type="submit" disabled={pending} style={{ ...btnStyle, alignSelf: "flex-start" }} className="font-mono">
        {pending ? <Loader2 size={13} className="animate-spin" /> : <ShieldQuestion size={13} />} Verify
      </button>
      {state && (
        state.ok && state.status ? (
          <div className="font-mono" style={{ fontSize: 12, color: STATUS_TONE[state.status] ?? "var(--k-sub)", display: "flex", flexDirection: "column", gap: 3 }}>
            <span style={{ display: "flex", alignItems: "center", gap: 7 }}><span style={{ width: 7, height: 7, borderRadius: 9, background: STATUS_TONE[state.status] ?? "var(--k-faint)" }} />{state.status.toUpperCase()}</span>
            <span style={{ color: "var(--k-sub)", fontSize: 11 }}>{state.reason}</span>
            {state.pqStatus && <span style={{ color: "var(--k-faint)", fontSize: 10.5 }}>{state.pqStatus}</span>}
          </div>
        ) : (
          <span className="font-mono" style={{ fontSize: 11, color: "var(--k-amber)" }}>{state.message}</span>
        )
      )}
    </form>
  );
}
