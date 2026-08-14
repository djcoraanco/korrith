"use client";

import { useActionState } from "react";
import { Save } from "lucide-react";

import { InlineLoader } from "@/components/loader/inline-loader";
import { updateClientSettingsAction, type SettingsState } from "@/app/(dashboard)/settings/actions";

/*
 * The per-client settings form. It edits ONLY the active client's settings; the action is
 * scoped and audited, so one client's settings can never affect another. Every control
 * shows the client's real current value, never a fabricated default.
 */
export function ClientSettingsForm({ commerce, euMarket, criticality, credentialTestAuthorized, alertContact, assetValueUsd, annualRevenueUsd, sensitiveRecordCount }: { commerce: boolean; euMarket: boolean; criticality: string; credentialTestAuthorized: boolean; alertContact: string | null; assetValueUsd: number | null; annualRevenueUsd: number | null; sensitiveRecordCount: number | null }) {
  const [state, formAction, pending] = useActionState<SettingsState, FormData>(updateClientSettingsAction, null);
  const row = { display: "flex", alignItems: "flex-start", gap: 8, fontSize: 12, color: "var(--k-sub)", lineHeight: 1.6 } as const;
  return (
    <form action={formAction} className="font-mono" style={{ display: "flex", flexDirection: "column", gap: 12, padding: "14px 16px" }}>
      <label style={row}>
        <input type="checkbox" name="commerce" defaultChecked={commerce} style={{ accentColor: "var(--k-blue)", marginTop: 2 }} />
        <span><b>Commerce client</b> (takes card payments). Enables the PCI DSS readiness lens.</span>
      </label>
      <label style={row}>
        <input type="checkbox" name="euMarket" defaultChecked={euMarket} style={{ accentColor: "var(--k-blue)", marginTop: 2 }} />
        <span><b>EU-market product</b> (places a digital product on the EU market). Enables the CRA readiness assessment.</span>
      </label>
      <label style={row}>
        <input type="checkbox" name="credentialTestAuthorized" defaultChecked={credentialTestAuthorized} style={{ accentColor: "var(--k-red)", marginTop: 2 }} />
        <span><b>Authorize the weak-credential test</b> on this client's exposed services. This is ACTIVE testing (a Layer 3 boundary): off by default, and the exposed-service check only attempts credentials when this is explicitly authorized.</span>
      </label>
      <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
        <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>business criticality (folds into Argus risk ranking only, never the posture score)</span>
        <select name="criticality" defaultValue={criticality} style={{ background: "var(--k-hair)", border: "1px solid var(--k-line)", color: "var(--k-text)", padding: "5px 8px", fontSize: 12 }}>
          <option value="standard">standard</option>
          <option value="elevated">elevated</option>
          <option value="critical">critical</option>
        </select>
      </label>
      <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
        <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>alert contact (email or webhook for this client's alerts)</span>
        <input name="alertContact" defaultValue={alertContact ?? ""} placeholder="security@client.example" style={{ background: "var(--k-hair)", border: "1px solid var(--k-line)", color: "var(--k-text)", padding: "5px 8px", fontSize: 12 }} />
      </label>
      <div style={{ display: "flex", flexDirection: "column", gap: 8, borderTop: "1px solid var(--k-line)", paddingTop: 10 }}>
        <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>financial-exposure inputs (a bounded overlay only, never the posture score). Leave blank to read honest-unavailable rather than a fabricated number.</span>
        <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>sensitive records held (PII / payment / health count)</span>
          <input name="sensitiveRecordCount" defaultValue={sensitiveRecordCount ?? ""} inputMode="numeric" placeholder="e.g. 50000" style={{ background: "var(--k-hair)", border: "1px solid var(--k-line)", color: "var(--k-text)", padding: "5px 8px", fontSize: 12 }} />
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>annual revenue (whole USD)</span>
          <input name="annualRevenueUsd" defaultValue={annualRevenueUsd ?? ""} inputMode="numeric" placeholder="e.g. 10000000" style={{ background: "var(--k-hair)", border: "1px solid var(--k-line)", color: "var(--k-text)", padding: "5px 8px", fontSize: 12 }} />
        </label>
        <label style={{ display: "flex", flexDirection: "column", gap: 4 }}>
          <span style={{ fontSize: 10.5, color: "var(--k-faint)" }}>in-scope asset value (whole USD)</span>
          <input name="assetValueUsd" defaultValue={assetValueUsd ?? ""} inputMode="numeric" placeholder="e.g. 2000000" style={{ background: "var(--k-hair)", border: "1px solid var(--k-line)", color: "var(--k-text)", padding: "5px 8px", fontSize: 12 }} />
        </label>
      </div>
      <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
        <button type="submit" disabled={pending} data-save-client-settings style={{ display: "inline-flex", alignItems: "center", gap: 6, background: "transparent", border: "1px solid var(--k-blue)", color: "var(--k-blue)", padding: "5px 12px", fontSize: 12, cursor: pending ? "default" : "pointer", opacity: pending ? 0.7 : 1 }}>
          {pending ? <InlineLoader size={11} /> : <Save size={12} />} {pending ? "saving" : "save settings"}
        </button>
        {state && !pending ? <span style={{ fontSize: 10.5, color: state.ok ? "var(--k-green)" : "var(--k-red)" }}>{state.message}</span> : null}
      </div>
    </form>
  );
}
