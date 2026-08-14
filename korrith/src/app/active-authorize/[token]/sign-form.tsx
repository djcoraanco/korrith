"use client";

import * as React from "react";
import { useActionState } from "react";
import { PenLine, CheckCircle2, FileText, X } from "lucide-react";

import { InlineLoader } from "@/components/loader/inline-loader";
import { signActiveAuthorizationAction, type SignState } from "./actions";

const field = { background: "var(--k-hair)", border: "1px solid var(--k-line)", color: "var(--k-text)", padding: "8px 10px", fontSize: 13, width: "100%" } as const;

type Consent = { version: string; text: string; hash: string };

// The client e-signature form for active testing, gated by the STRONGER active-testing consent modal
// (the client acknowledges active and potentially disruptive testing). No login, no account. The
// sign button stays disabled until the consent is acknowledged.
export function ActiveSignForm({ token, consent }: { token: string; consent: Consent }) {
  const [state, formAction, isPending] = useActionState<SignState, FormData>(signActiveAuthorizationAction, null);
  const [consentOpen, setConsentOpen] = React.useState(false);
  const [acknowledged, setAcknowledged] = React.useState(false);

  if (state?.ok) {
    return (
      <div data-active-sign-confirmed className="font-mono" style={{ display: "flex", flexDirection: "column", gap: 8, padding: "18px 20px", border: "1px solid var(--k-green)", background: "var(--k-hair)" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8, color: "var(--k-green)", fontSize: 14 }}><CheckCircle2 size={16} /> Signed</div>
        <div style={{ fontSize: 12.5, color: "var(--k-sub)", lineHeight: 1.6 }}>{state.reason}</div>
        <div style={{ fontSize: 11, color: "var(--k-faint)", lineHeight: 1.6 }}>You can close this page. This signing link is now used and cannot be signed again.</div>
      </div>
    );
  }

  return (
    <form action={formAction} className="font-mono" data-active-sign-form style={{ display: "flex", flexDirection: "column", gap: 12, padding: "18px 20px", border: "1px solid var(--k-line)" }}>
      <input type="hidden" name="token" value={token} />
      <input type="hidden" name="consentVersion" value={consent.version} />
      <input type="hidden" name="consentHash" value={consent.hash} />
      <input type="hidden" name="consentAck" value={acknowledged ? "1" : ""} />
      <div style={{ fontSize: 12.5, color: "var(--k-text)" }}>Sign to authorize active testing</div>

      <div data-active-consent-gate style={{ display: "flex", flexDirection: "column", gap: 8, border: "1px solid var(--k-amber)", padding: "10px 12px", background: "var(--k-hair)" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 11.5, color: "var(--k-sub)" }}>
          <FileText size={13} style={{ color: "var(--k-amber)" }} />
          <span>Step 1: review and acknowledge the active-testing consent (active and potentially disruptive testing).</span>
        </div>
        <button type="button" data-open-active-consent onClick={() => setConsentOpen(true)} style={{ alignSelf: "flex-start", background: "transparent", border: "1px solid var(--k-amber)", color: "var(--k-amber)", padding: "5px 12px", fontSize: 11.5, cursor: "pointer" }}>read the active-testing consent</button>
        <label style={{ display: "flex", alignItems: "flex-start", gap: 8, fontSize: 11.5, color: acknowledged ? "var(--k-text)" : "var(--k-faint)", lineHeight: 1.5 }}>
          <input type="checkbox" data-active-consent-ack checked={acknowledged} onChange={(e) => { if (e.target.checked) setConsentOpen(true); setAcknowledged(e.target.checked); }} style={{ accentColor: "var(--k-amber)", marginTop: 2 }} />
          <span>I have read the full agreement above and acknowledge the active-testing consent, including that this is active and potentially disruptive testing (version <span className="mono" style={{ color: "var(--k-sub)" }}>{consent.version}</span>).</span>
        </label>
      </div>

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
          <input type="checkbox" name="confirm" style={{ accentColor: "var(--k-amber)", marginTop: 2 }} />
          <span>I am authorized to sign on behalf of my organization, and I authorize the active testing within the targets, test types, intensity, environment and time window shown above.</span>
        </label>
      </div>

      <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
        <button type="submit" data-active-sign-submit disabled={isPending || !acknowledged} style={{ background: "transparent", border: "1px solid var(--k-amber)", color: "var(--k-amber)", padding: "8px 16px", fontSize: 12.5, display: "inline-flex", alignItems: "center", gap: 7, cursor: acknowledged ? "pointer" : "not-allowed", opacity: isPending || !acknowledged ? 0.5 : 1 }}>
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

function ConsentModal({ consent, onClose, onAcknowledge }: { consent: Consent; onClose: () => void; onAcknowledge: () => void }) {
  return (
    <div data-active-consent-modal role="dialog" aria-modal="true" style={{ position: "fixed", inset: 0, background: "rgba(0,0,0,0.6)", display: "flex", alignItems: "center", justifyContent: "center", padding: 16, zIndex: 50 }}>
      <div className="font-mono" style={{ background: "var(--k-app-bg)", border: "1px solid var(--k-amber)", maxWidth: 640, width: "100%", maxHeight: "85vh", display: "flex", flexDirection: "column" }}>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", padding: "12px 16px", borderBottom: "1px solid var(--k-line)" }}>
          <span style={{ fontSize: 12.5, color: "var(--k-text)" }}>Active-testing consent</span>
          <button type="button" onClick={onClose} aria-label="close" style={{ background: "transparent", border: "none", color: "var(--k-faint)", cursor: "pointer" }}><X size={16} /></button>
        </div>
        <div style={{ padding: "14px 16px", overflowY: "auto", fontSize: 12, color: "var(--k-sub)", lineHeight: 1.7, whiteSpace: "pre-wrap" }}>{consent.text}</div>
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 10, padding: "10px 16px", borderTop: "1px solid var(--k-line)", flexWrap: "wrap" }}>
          <span style={{ fontSize: 9.5, color: "var(--k-faint)" }}>version {consent.version}</span>
          <div style={{ display: "flex", gap: 8 }}>
            <button type="button" onClick={onClose} style={{ background: "transparent", border: "1px solid var(--k-line)", color: "var(--k-sub)", padding: "6px 12px", fontSize: 11.5, cursor: "pointer" }}>close</button>
            <button type="button" data-acknowledge-active-consent onClick={onAcknowledge} style={{ background: "transparent", border: "1px solid var(--k-amber)", color: "var(--k-amber)", padding: "6px 12px", fontSize: 11.5, cursor: "pointer" }}>I acknowledge</button>
          </div>
        </div>
      </div>
    </div>
  );
}
