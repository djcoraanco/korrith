"use client";

import { useActionState, useState } from "react";

import { issueTrustAttestation, addSupplyChainLink, type IssueState, type AddLinkState } from "./actions";

const issueInitial: IssueState = null;
const addLinkInitial: AddLinkState = null;

// Issue / refresh the shareable attestation (holder-controlled). Reuses the existing attestation capability.
export function IssueAttestationButton() {
  const [state, action, pending] = useActionState(issueTrustAttestation, issueInitial);
  return (
    <form action={action} style={{ display: "flex", flexDirection: "column", gap: 8, padding: "12px 16px" }}>
      <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>Issue (or refresh) the signed attestation for this scope. The shareable, independently-verifiable bundle is assembled from it.</span>
      <button type="submit" disabled={pending} className="font-mono" style={{ alignSelf: "flex-start", fontSize: 12, color: "var(--k-on-blue)", background: "var(--k-blue)", border: "1px solid var(--k-blue)", borderRadius: 4, padding: "6px 12px", cursor: pending ? "default" : "pointer", opacity: pending ? 0.6 : 1 }}>{pending ? "Issuing…" : "Issue / refresh attestation"}</button>
      {state ? <span data-issue-result className="font-mono" style={{ fontSize: 11, color: state.ok ? "var(--k-green)" : "var(--k-red)" }}>{state.message}</span> : null}
    </form>
  );
}

// The shareable bundle: a copyable JSON the holder hands to a relying party, who verifies it at /verify with
// no Korrith account. Holder-controlled disclosure: only what is in this bundle is ever shared.
export function BundleShare({ bundleJson }: { bundleJson: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(bundleJson);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopied(false);
    }
  };
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 8, padding: "12px 16px" }}>
      <div className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap" }}>
        <span>Share this bundle with a relying party. They verify it independently at</span>
        <a href="/verify" target="_blank" rel="noreferrer" className="font-mono" style={{ color: "var(--k-cyan)" }}>/verify</a>
        <span>— no Korrith account needed.</span>
        <button type="button" onClick={copy} data-copy-bundle className="font-mono" style={{ fontSize: 11, color: "var(--k-text)", background: "transparent", border: "1px solid var(--k-line)", borderRadius: 4, padding: "3px 9px", cursor: "pointer" }}>{copied ? "copied ✓" : "copy bundle"}</button>
      </div>
      <textarea readOnly value={bundleJson} data-bundle-json spellCheck={false} className="font-mono" style={{ width: "100%", minHeight: 150, fontSize: 10, color: "var(--k-faint)", background: "var(--k-panel-2, rgba(255,255,255,0.02))", border: "1px solid var(--k-line)", borderRadius: 4, padding: "8px 10px", resize: "vertical", whiteSpace: "pre" }} />
    </div>
  );
}

// Phase 5.3: add a supply-chain link (persistence only). internal-client points at a managed client; external
// pastes the supplier's shared attestation/bundle + its pinned key. Its posture is re-verified on every render
// (nothing cached). Holder-controlled; operator-only server-side.
export function AddSupplyChainLinkForm({ clients }: { clients: { id: string; name: string }[] }) {
  const [state, action, pending] = useActionState(addSupplyChainLink, addLinkInitial);
  const [kind, setKind] = useState<"internal-client" | "external-attestation">("internal-client");
  const inputStyle = { fontSize: 11, color: "var(--k-text)", background: "var(--k-panel-2, rgba(255,255,255,0.02))", border: "1px solid var(--k-line)", borderRadius: 4, padding: "5px 8px" } as const;
  return (
    <details data-sca-add>
      <summary className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", cursor: "pointer", padding: "4px 0" }}>Add a supply-chain link</summary>
      <form action={action} style={{ display: "flex", flexDirection: "column", gap: 8, paddingTop: 8 }}>
        <input name="label" required placeholder="Link label (the supplier's name)" className="font-mono" style={{ ...inputStyle }} />
        <div className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", display: "flex", gap: 14, flexWrap: "wrap" }}>
          <label style={{ display: "flex", alignItems: "center", gap: 5, cursor: "pointer" }}>
            <input type="radio" name="kind" value="internal-client" defaultChecked onChange={() => setKind("internal-client")} /> internal (a managed client)
          </label>
          <label style={{ display: "flex", alignItems: "center", gap: 5, cursor: "pointer" }}>
            <input type="radio" name="kind" value="external-attestation" onChange={() => setKind("external-attestation")} /> external (paste an attestation)
          </label>
        </div>
        {kind === "internal-client" ? (
          <select name="linkedClientId" className="font-mono" style={{ ...inputStyle }} defaultValue="">
            <option value="" disabled>Select a managed client…</option>
            {clients.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
          </select>
        ) : (
          <>
            <textarea name="sharedAttestation" spellCheck={false} placeholder="Paste the supplier's attestation or bundle JSON" className="font-mono" style={{ ...inputStyle, minHeight: 90, resize: "vertical", whiteSpace: "pre" }} />
            <input name="expectedPublicKeyId" placeholder="the supplier's pinned signing-key fingerprint (recommended)" className="font-mono" style={{ ...inputStyle }} />
          </>
        )}
        <button type="submit" disabled={pending} className="font-mono" style={{ alignSelf: "flex-start", fontSize: 12, color: "var(--k-on-blue)", background: "var(--k-blue)", border: "1px solid var(--k-blue)", borderRadius: 4, padding: "6px 12px", cursor: pending ? "default" : "pointer", opacity: pending ? 0.6 : 1 }}>{pending ? "Adding…" : "Add link"}</button>
        {state ? <span data-add-link-result className="font-mono" style={{ fontSize: 11, color: state.ok ? "var(--k-green)" : "var(--k-red)" }}>{state.message}</span> : null}
      </form>
    </details>
  );
}
