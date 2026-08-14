"use client";

import { useActionState } from "react";

import { verifyPasted, type PublicVerifyState, type PublicVerifyProof } from "./actions";

const initial: PublicVerifyState = null;

function flagColor(ok: boolean | null): string {
  return ok === true ? "#0c9568" : ok === false ? "#d6454d" : "#9aa3b4";
}
function Flag({ ok, label }: { ok: boolean | null; label: string }) {
  return <span style={{ color: flagColor(ok), fontFamily: "monospace", fontSize: 12 }}>{ok === true ? "✓" : ok === false ? "✗" : "—"} {label}</span>;
}
function ProofRow({ p }: { p: PublicVerifyProof }) {
  const tone = p.verdict === "valid" ? "#0c9568" : p.verdict === "invalid" ? "#d6454d" : "#b06f06";
  return (
    <div style={{ display: "flex", flexWrap: "wrap", gap: 12, padding: "6px 0", borderTop: "1px solid #1c2330", fontFamily: "monospace", fontSize: 12 }}>
      <span style={{ color: tone, minWidth: 90 }}>{p.label}: {p.verdict}</span>
      <Flag ok={p.contentHashOk} label="content hash" />
      <Flag ok={p.chainLinkOk} label="chain link" />
      <Flag ok={p.signatureOk} label="signature" />
      <Flag ok={p.keyPinOk} label="pinned key" />
    </div>
  );
}

export function PublicVerifier() {
  const [state, action, pending] = useActionState(verifyPasted, initial);
  const overallColor = state?.overall === "genuine" ? "#0c9568" : state?.overall === "invalid" ? "#d6454d" : "#b06f06";
  return (
    <form action={action} style={{ display: "flex", flexDirection: "column", gap: 12 }}>
      <label style={{ fontFamily: "monospace", fontSize: 12, color: "#9aa3b4" }}>
        Paste a Korrith Trust Bundle, an attestation, or a proof artifact:
        <textarea name="payload" spellCheck={false} required style={{ width: "100%", minHeight: 200, marginTop: 6, fontFamily: "monospace", fontSize: 11, color: "#c9d3e0", background: "#0c1017", border: "1px solid #1c2330", borderRadius: 6, padding: "10px 12px", resize: "vertical", whiteSpace: "pre" }} />
      </label>
      <label style={{ fontFamily: "monospace", fontSize: 12, color: "#9aa3b4", display: "flex", flexDirection: "column", gap: 4 }}>
        Pin Korrith&rsquo;s published signing-key fingerprint (recommended):
        <input name="expectedPublicKeyId" placeholder="sha256 fingerprint of the expected key (optional but recommended)" style={{ fontFamily: "monospace", fontSize: 11, color: "#c9d3e0", background: "#0c1017", border: "1px solid #1c2330", borderRadius: 6, padding: "8px 10px" }} />
      </label>
      <button type="submit" disabled={pending} style={{ alignSelf: "flex-start", fontFamily: "monospace", fontSize: 13, color: "#fff", background: "#1e2b3a", border: "1px solid #2a3a4d", borderRadius: 6, padding: "8px 16px", cursor: pending ? "default" : "pointer", opacity: pending ? 0.6 : 1 }}>{pending ? "Verifying…" : "Verify"}</button>

      {state ? (
        <div data-verify-result data-overall={state.overall ?? ""} style={{ marginTop: 8, border: "1px solid #1c2330", borderRadius: 8, padding: "14px 16px", display: "flex", flexDirection: "column", gap: 10 }}>
          <div style={{ fontFamily: "monospace", fontSize: 14, color: overallColor }}>{state.overall ? state.overall.toUpperCase() : "—"}{state.kind ? ` · ${state.kind}` : ""}</div>
          <div style={{ fontFamily: "monospace", fontSize: 12, color: "#9aa3b4", lineHeight: 1.6 }}>{state.message}</div>
          {state.attestation ? (
            <div style={{ fontFamily: "monospace", fontSize: 12, color: state.attestation.genuine ? "#0c9568" : "#d6454d" }}>attestation: {state.attestation.status} — {state.attestation.reason}</div>
          ) : null}
          {state.proofs.length ? <div>{state.proofs.map((p, i) => <ProofRow key={i} p={p} />)}</div> : null}
          <div style={{ display: "flex", flexWrap: "wrap", gap: 12 }}>
            {state.reliance ? <Flag ok={state.reliance.hashOk} label={`reliance language intact (${state.reliance.version})`} /> : null}
            {state.kind ? <Flag ok={state.keyPinned} label={state.keyPinned ? "signed by the pinned key" : "no key pinned (pin the expected key to prove identity)"} /> : null}
          </div>
          {state.agentSafety ? (
            <div data-verify-agent-safety style={{ display: "flex", flexDirection: "column", gap: 4, borderTop: "1px solid #1c2330", paddingTop: 8 }}>
              <div style={{ fontFamily: "monospace", fontSize: 11.5, color: "#9aa3b4" }}>Agent-safety self-attestation (OWASP Agentic Top 10): <span style={{ color: "#0c9568" }}>{state.agentSafety.addressed} addressed</span> · <span style={{ color: "#b06f06" }}>{state.agentSafety.partial} partial</span> · <span style={{ color: "#d6454d" }}>{state.agentSafety.notAddressed} not addressed</span> of {state.agentSafety.total}</div>
              <Flag ok={state.agentSafety.evidenceIntact} label="every addressed/partial item carries a linked evidence reference" />
              <div style={{ fontFamily: "monospace", fontSize: 10, color: "#5b6577", lineHeight: 1.6 }}>This block is checkable by opening the linked source files and tests in Korrith&rsquo;s own code — it is a posture statement bounded to that evidence, not an Ed25519-signed claim like the attestation and proofs above. The gaps travel with it, shown in full.</div>
            </div>
          ) : null}
          <div style={{ fontFamily: "monospace", fontSize: 10.5, color: "#5b6577", lineHeight: 1.6 }}>Verified in your browser session against public cryptography (Ed25519 + hash chain). No Korrith account, no Korrith lookup: the verdict is derived from the bundle&rsquo;s own proof, not from Korrith&rsquo;s word.</div>
        </div>
      ) : null}
    </form>
  );
}
