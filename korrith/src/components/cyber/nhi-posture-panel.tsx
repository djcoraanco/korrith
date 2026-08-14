import { Fingerprint } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import type { NhiPosture, NhiDimension } from "@/lib/agents/nhi-posture";

/*
 * C3 -- Non-human-identity (NHI) + secrets-sprawl posture, a Layer 2 panel. THE HONEST-UNAVAILABLE RENDERING IS
 * THE PRIMARY SURFACE TODAY: on current data most dimensions are not wired, so each must read as a CREDIBLE,
 * INFORMATIVE "not wired yet -- would assess X once an IdP/cloud-IAM producer is connected", NEVER a broken/empty
 * page, a "0", or a "locked feature". The THREE-WAY distinction renders visibly and apart:
 *   - ASSESSED (a real observed count) -- amber when > 0 (act on it), green "none found" when 0 (honest-empty);
 *   - NOT WIRED (honest-unavailable) -- dashed amber, states WHAT IT WOULD ASSESS once connected (ready-and-
 *     waiting for a data source, an honest capability statement, not "upgrade to unlock");
 *   - the two are typed apart, so a not-wired dimension can never render as a count. Moves no posture score.
 */

const mono = "font-mono";

// One dimension row. AVAILABLE with count>0 => a real finding to act on (amber). AVAILABLE with count 0 =>
// honest-empty (assessed, none found -- green/faint). UNAVAILABLE => "not wired yet" + its would-assess reason
// (dashed amber), distinct from a 0.
function DimensionRow({ label, dim }: { label: string; dim: NhiDimension }) {
  if (dim.state === "available") {
    const present = dim.count > 0;
    return (
      <div className={`${mono} flex flex-wrap items-baseline gap-3 px-5 py-2.5`} data-nhi-dim data-nhi-state="available" style={{ borderTop: "1px solid var(--k-line)" }}>
        <span style={{ fontSize: 11, color: "var(--k-sub)", flex: "1 1 220px" }}>{label}</span>
        <span style={{ fontSize: 15, color: present ? "var(--k-amber)" : "var(--k-green)" }}>{dim.count}</span>
        <span style={{ fontSize: 10, color: "var(--k-faint)", flexBasis: "100%" }}>{present ? dim.detail : `assessed — none found (${dim.detail})`}</span>
      </div>
    );
  }
  return (
    <div className={`${mono} px-5 py-2.5`} data-nhi-dim data-nhi-state="unavailable" style={{ borderTop: "1px solid var(--k-line)", borderLeft: "3px dashed var(--k-amber)" }}>
      <div className="flex flex-wrap items-baseline gap-3">
        <span style={{ fontSize: 11, color: "var(--k-sub)", flex: "1 1 220px" }}>{label}</span>
        <span style={{ fontSize: 10.5, color: "var(--k-amber)", fontStyle: "italic" }}>not wired yet</span>
      </div>
      <div style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3, lineHeight: 1.6 }}>{dim.reason}</div>
    </div>
  );
}

export function NhiPanel({ nhi }: { nhi: NhiPosture }) {
  const groundedCount = [nhi.exposedKeysAndCreds, nhi.oauthApps].filter((d) => d.state === "available").length;
  return (
    <Panel
      icon={Fingerprint}
      title={`Non-human identity & secrets-sprawl posture${nhi.scope === "client" ? ` · ${nhi.scopeLabel}` : ""}`}
      right={<span className={mono} style={{ fontSize: 11, color: groundedCount > 0 ? "var(--k-sub)" : "var(--k-faint)" }}>{groundedCount}/2 grounded signals</span>}
    >
      <div className={`${mono} px-5 py-3`} style={{ fontSize: 11, color: "var(--k-faint)", lineHeight: 1.7 }} data-nhi data-scope={nhi.scope}>
        Machine identities — service accounts, API keys, OAuth apps, tokens. Composes secret-scan + the IdP/IAM
        signals. Each dimension reads <span style={{ color: "var(--k-text)" }}>assessed</span> (a real observed count),
        <span style={{ color: "var(--k-amber)" }}> not wired yet</span> (no producer connected — with exactly what it
        would assess once it is), or <span style={{ color: "var(--k-green)" }}>assessed — none found</span>. It never
        fabricates a machine-identity inventory it did not observe. A separate posture lens; it moves no posture score.
      </div>

      {/* Grounded signals (real observed data today). */}
      <DimensionRow label="Exposed API keys / hardcoded credentials (secret-scan)" dim={nhi.exposedKeysAndCreds} />
      <DimensionRow label="OAuth application grants (non-AI)" dim={nhi.oauthApps} />

      {/* Honest-unavailable dimensions -- the primary surface today: credible "would assess X once connected". */}
      <DimensionRow label="Dormant / stale machine accounts" dim={nhi.dormantMachineAccounts} />
      <DimensionRow label="Over-privileged machine identities" dim={nhi.overPrivilegedMachineIdentities} />
      <DimensionRow label="Blast radius of a machine-credential compromise" dim={nhi.blastRadius} />
      <DimensionRow label="Full machine-identity inventory" dim={nhi.machineIdentityInventory} />

      {/* The C3/X1 seam, stated. */}
      <div className={`${mono} px-5 py-2`} style={{ fontSize: 9.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", lineHeight: 1.6 }} data-nhi-seam>
        {nhi.aiIdentitySeam}
      </div>
    </Panel>
  );
}
