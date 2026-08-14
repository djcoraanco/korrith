import { Network } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import type { SupplyChainScopeState } from "@/lib/agents/supply-chain";

/*
 * Web supply-chain monitor (supply-chain), a Layer 2 panel shared by BOTH profiles.
 * Outside-in (Magecart-class skimming): it inventories the third-party scripts a domain's
 * pages load and flags missing Subresource Integrity, known-bad origins, and any change in
 * the script set since the last sweep (drift is the skimming signal). Honest states:
 * not-applicable where domains loaded no third-party scripts, unavailable where no page
 * could be fetched. PII-free: only public page markup is read, never user data.
 */

const mono = "font-mono";

export function SupplyChainPanel({ supply }: { supply: SupplyChainScopeState }) {
  if (supply.state === "available") {
    return (
      <Panel icon={Network} title="Web supply-chain (third-party scripts)">
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
          ready. the next sweep fetches the in-scope domains&apos; primary and checkout pages outside-in and inventories the third-party scripts they load, flagging missing Subresource Integrity, known-bad origins, and any change in the script set since the last sweep (drift is the Magecart signal). reads only the public page markup, never user data.
        </div>
      </Panel>
    );
  }
  if (supply.state === "unavailable") {
    return (
      <Panel icon={Network} title="Web supply-chain (third-party scripts)" right={<span className={mono} style={{ fontSize: 10, color: "var(--k-amber)" }}>unavailable</span>}>
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-amber)", lineHeight: 1.6 }}>
          no in-scope domain page could be fetched, so the loaded scripts could not be inventoried outside-in. no supply-chain posture is asserted (no clean bill implied).
        </div>
      </Panel>
    );
  }
  if (supply.state === "not-applicable") {
    return (
      <Panel icon={Network} title="Web supply-chain (third-party scripts)" right={<span className={mono} style={{ fontSize: 10, color: "var(--k-faint)" }}>not applicable</span>}>
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
          the {supply.sitesScanned} scanned domain{supply.sitesScanned === 1 ? "" : "s"} loaded no third-party scripts, so there is nothing to monitor here. an honest not-applicable, never a fake clean or finding.
        </div>
      </Panel>
    );
  }
  return (
    <Panel
      icon={Network}
      title="Web supply-chain (third-party scripts)"
      right={<span className={mono} style={{ fontSize: 10, color: supply.knownBadCount > 0 ? "var(--k-red)" : supply.flaggedCount > 0 || supply.driftCount > 0 ? "var(--k-amber)" : "var(--k-green)" }}>{supply.thirdPartyCount} third-party</span>}
    >
      <div className={`${mono} px-5 py-3`} style={{ fontSize: 11, color: "var(--k-sub)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
        {supply.thirdPartyCount} third-party script{supply.thirdPartyCount === 1 ? "" : "s"} inventoried outside-in across {supply.sitesScanned} domain{supply.sitesScanned === 1 ? "" : "s"}. {supply.knownBadCount} known-bad, {supply.flaggedCount} flagged (missing SRI or known-bad){supply.driftCount > 0 ? `, ${supply.driftCount} changed since last sweep` : ""}.{supply.knownBadAvailable ? "" : " no known-bad list configured, so origin-match is skipped."}
      </div>
      {supply.sites.filter((s) => s.thirdParty > 0).map((s) => (
        <div key={s.domain} className={`${mono} flex flex-wrap items-baseline gap-x-3 px-5 py-1.5`} style={{ fontSize: 11 }}>
          <span style={{ color: "var(--k-text)", flex: "1 1 200px" }}>{s.domain}</span>
          <span style={{ color: "var(--k-faint)" }}>{s.thirdParty} third-party</span>
          <span style={{ color: s.missingSri > 0 ? "var(--k-amber)" : "var(--k-faint)" }}>{s.missingSri} no SRI</span>
          <span style={{ color: s.knownBad > 0 ? "var(--k-red)" : "var(--k-faint)" }}>{s.knownBad} known-bad</span>
          <span style={{ color: s.drift > 0 ? "var(--k-amber)" : "var(--k-faint)" }}>{s.drift} drifted</span>
        </div>
      ))}
      <div className={`${mono} px-5 py-3`} style={{ fontSize: 10, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", lineHeight: 1.6 }}>
        each known-bad script, drift and missing-SRI signal is listed individually in the findings list with its remediation. PII-free: only the public page markup is read, never user data.
      </div>
    </Panel>
  );
}
