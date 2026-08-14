"use client";

import * as React from "react";
import { useActionState } from "react";
import { PenLine, CheckCircle2, FileText, X } from "lucide-react";

import { InlineLoader } from "@/components/loader/inline-loader";
import { signAuthorizationAction, type SignState } from "./actions";

const field = { background: "var(--k-hair)", border: "1px solid var(--k-line)", color: "var(--k-text)", padding: "8px 10px", fontSize: 13, width: "100%" } as const;

type Consent = { version: string; text: string; hash: string };

// The client e-signature form, gated by the online consent modal. No login, no account. The client
// must open the consent, acknowledge the versioned authorization-and-protection text, and only then
// can they e-sign with name and title. The sign button stays disabled until consent is acknowledged.
// On success it is replaced by an honest confirmation that the signature was recorded and is
// awaiting the Korrith team's countersignature.
export function SignForm({ token, consent }: { token: string; consent: Consent }) {
  const [state, formAction, isPending] = useActionState<SignState, FormData>(signAuthorizationAction, null);
  const [consentOpen, setConsentOpen] = React.useState(false);
  const [acknowledged, setAcknowledged] = React.useState(false);

  if (state?.ok) {
    return (
      <div data-sign-confirmed className="font-mono" style={{ display: "flex", flexDirection: "column", gap: 8, padding: "18px 20px", border: "1px solid var(--k-green)", background: "var(--k-hair)" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8, color: "var(--k-green)", fontSize: 14 }}>
          <CheckCircle2 size={16} /> Signed
        </div>
        <div style={{ fontSize: 12.5, color: "var(--k-sub)", lineHeight: 1.6 }}>{state.reason}</div>
        <div style={{ fontSize: 11, color: "var(--k-faint)", lineHeight: 1.6 }}>You can close this page. This signing link is now used and cannot be signed again.</div>
      </div>
    );
  }

  return (
    <form action={formAction} className="font-mono" data-sign-form style={{ display: "flex", flexDirection: "column", gap: 12, padding: "18px 20px", border: "1px solid var(--k-line)" }}>
      <input type="hidden" name="token" value={token} />
      <input type="hidden" name="consentVersion" value={consent.version} />
      <input type="hidden" name="consentHash" value={consent.hash} />
      {/* The acknowledgment is only submitted (and only checkable) once the consent has been read. */}
      <input type="hidden" name="consentAck" value={acknowledged ? "1" : ""} />
      <div style={{ fontSize: 12.5, color: "var(--k-text)" }}>Sign to authorize</div>

      {/* Step 1: the consent gate. */}
      <div data-consent-gate style={{ display: "flex", flexDirection: "column", gap: 8, border: "1px solid var(--k-line)", padding: "10px 12px", background: "var(--k-hair)" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 11.5, color: "var(--k-sub)" }}>
          <FileText size={13} style={{ color: "var(--k-blue)" }} />
          <span>Step 1: review and acknowledge the authorization consent.</span>
        </div>
        <button type="button" data-open-consent onClick={() => setConsentOpen(true)} style={{ alignSelf: "flex-start", background: "transparent", border: "1px solid var(--k-blue)", color: "var(--k-blue)", padding: "5px 12px", fontSize: 11.5, cursor: "pointer" }}>
          read the authorization consent
        </button>
        <label style={{ display: "flex", alignItems: "flex-start", gap: 8, fontSize: 11.5, color: acknowledged ? "var(--k-text)" : "var(--k-faint)", lineHeight: 1.5 }}>
          <input type="checkbox" data-consent-ack checked={acknowledged} onChange={(e) => { if (e.target.checked) setConsentOpen(true); setAcknowledged(e.target.checked); }} style={{ accentColor: "var(--k-blue)", marginTop: 2 }} />
          <span>I have read the full authorization agreement above and acknowledge the authorization and data-protection consent (version <span className="mono" style={{ color: "var(--k-sub)" }}>{consent.version}</span>).</span>
        </label>
      </div>

      {/* Step 2: e-sign. Disabled until the consent is acknowledged. */}
      <div style={{ opacity: acknowledged ? 1 : 0.55, pointerEvents: acknowledged ? "auto" : "none", display: "flex", flexDirection: "column", gap: 12 }}>
        <div style={{ fontSize: 11.5, color: "var(--k-sub)" }}>Step 2: e-sign with your name and title.</div>
        <label style={{ display: "flex", flexDirection: "column", gap: 5 }}>
          <span style={{ fontSize: 11, color: "var(--k-faint)" }}>your full name</span>
          <input name="name" required autoComplete="off" placeholder="Jordan Rivera" style={field} />
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 5 }}>
          <span style={{ fontSize: 11, color: "var(--k-faint)" }}>your title</span>
          <input name="title" required autoComplete="off" placeholder="Chief Information Security Officer" style={field} />
        </label>
        <label style={{ display: "flex", alignItems: "flex-start", gap: 8, fontSize: 11.5, color: "var(--k-sub)", lineHeight: 1.5 }}>
          <input type="checkbox" name="confirm" style={{ accentColor: "var(--k-blue)", marginTop: 2 }} />
          <span>I am authorized to sign on behalf of my organization, and I authorize the read-only, outbound-only Korrith agent within the scope, hosts and validity window shown above.</span>
        </label>
      </div>

      <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
        <button type="submit" data-sign-submit disabled={isPending || !acknowledged} style={{ background: "transparent", border: "1px solid var(--k-blue)", color: "var(--k-blue)", padding: "8px 16px", fontSize: 12.5, display: "inline-flex", alignItems: "center", gap: 7, cursor: acknowledged ? "pointer" : "not-allowed", opacity: isPending || !acknowledged ? 0.5 : 1 }}>
          {isPending ? <InlineLoader size={12} /> : <PenLine size={13} />} {isPending ? "signing" : "e-sign this authorization"}
        </button>
        {state && !state.ok && !isPending ? <span style={{ fontSize: 11, color: "var(--k-red)" }}>{state.reason}</span> : null}
        {!acknowledged ? <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>acknowledge the consent to enable signing</span> : null}
      </div>
      <div style={{ fontSize: 10.5, color: "var(--k-faint)", lineHeight: 1.6 }}>
        Your name, title, the consent you acknowledged (with its version and content hash), the time, and this request&apos;s technical metadata are recorded as the signature of record. We never ask for any other personal information.
      </div>

      {consentOpen ? <ConsentModal consent={consent} onClose={() => setConsentOpen(false)} onAcknowledge={() => { setAcknowledged(true); setConsentOpen(false); }} /> : null}
    </form>
  );
}

// The versioned consent presented before signing. Acknowledging here checks the gate's checkbox.
function ConsentModal({ consent, onClose, onAcknowledge }: { consent: Consent; onClose: () => void; onAcknowledge: () => void }) {
  return (
    <div data-consent-modal role="dialog" aria-modal="true" style={{ position: "fixed", inset: 0, background: "rgba(0,0,0,0.6)", display: "flex", alignItems: "center", justifyContent: "center", padding: 16, zIndex: 50 }}>
      <div className="font-mono" style={{ background: "var(--k-app-bg)", border: "1px solid var(--k-line)", maxWidth: 640, width: "100%", maxHeight: "85vh", display: "flex", flexDirection: "column" }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "12px 16px", borderBottom: "1px solid var(--k-line)" }}>
          <span style={{ fontSize: 12.5, color: "var(--k-text)" }}>Authorization and data-protection consent</span>
          <button type="button" data-close-consent onClick={onClose} aria-label="close" style={{ background: "transparent", border: "none", color: "var(--k-faint)", cursor: "pointer" }}><X size={16} /></button>
        </div>
        <div style={{ padding: "14px 16px", overflowY: "auto", fontSize: 12, color: "var(--k-sub)", lineHeight: 1.7, whiteSpace: "pre-wrap" }}>{consent.text}</div>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, padding: "10px 16px", borderTop: "1px solid var(--k-line)", flexWrap: "wrap" }}>
          <span style={{ fontSize: 9.5, color: "var(--k-faint)" }}>version {consent.version}</span>
          <div style={{ display: "flex", gap: 8 }}>
            <button type="button" onClick={onClose} style={{ background: "transparent", border: "1px solid var(--k-line)", color: "var(--k-sub)", padding: "6px 12px", fontSize: 11.5, cursor: "pointer" }}>close</button>
            <button type="button" data-acknowledge-consent onClick={onAcknowledge} style={{ background: "transparent", border: "1px solid var(--k-blue)", color: "var(--k-blue)", padding: "6px 12px", fontSize: 11.5, cursor: "pointer" }}>I acknowledge</button>
          </div>
        </div>
      </div>
    </div>
  );
}
