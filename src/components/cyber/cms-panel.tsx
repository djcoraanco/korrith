import { Puzzle } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import type { CmsScopeState } from "@/lib/agents/cms-scan";

/*
 * CMS plugins/components outdated (cms-scan), a Layer 2 panel shared by BOTH profiles.
 * Outside-in, so it is live on a client domain (and the estate's own domains) where a CMS
 * is detected: the detected CMS, the outdated components against the upstream latest, and
 * the known-vulnerable count when a vuln DB is configured. Honest states: not-applicable
 * when no CMS is found (never a fake clean or finding), unavailable when no domain could
 * be fetched. The enumeration is explicitly PARTIAL (outside-in traces only); the full
 * inventory arrives with the host agent. PII-free: only versions and public slugs.
 */

const mono = "font-mono";

export function CmsPanel({ cms }: { cms: CmsScopeState }) {
  if (cms.state === "available") {
    return (
      <Panel icon={Puzzle} title="CMS plugins and components">
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
          ready. the next sweep fingerprints the in-scope domains outside-in for a CMS (starting with WordPress), reads the core version, enumerates the plugins and themes that leave public traces, and flags outdated versions against WordPress.org and known vulnerabilities against a vuln DB when configured. outside-in and partial; the full inventory arrives with the host agent.
        </div>
      </Panel>
    );
  }
  if (cms.state === "unavailable") {
    return (
      <Panel icon={Puzzle} title="CMS plugins and components" right={<span className={mono} style={{ fontSize: 10, color: "var(--k-amber)" }}>unavailable</span>}>
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-amber)", lineHeight: 1.6 }}>
          no in-scope domain could be fetched, so the CMS could not be assessed outside-in. no CMS posture is asserted (no clean bill implied).
        </div>
      </Panel>
    );
  }
  if (cms.state === "not-applicable") {
    return (
      <Panel icon={Puzzle} title="CMS plugins and components" right={<span className={mono} style={{ fontSize: 10, color: "var(--k-faint)" }}>not applicable</span>}>
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
          no CMS detected on the {cms.sitesScanned} scanned domain{cms.sitesScanned === 1 ? "" : "s"} (the estate&apos;s own Next.js app, for example), so CMS scanning is not applicable here. an honest not-applicable, never a fake clean or a fake finding. detection is outside-in and partial.
        </div>
      </Panel>
    );
  }
  return (
    <Panel
      icon={Puzzle}
      title="CMS plugins and components"
      right={<span className={mono} style={{ fontSize: 10, color: cms.outdatedCount > 0 || cms.vulnCount > 0 ? "var(--k-amber)" : "var(--k-green)" }}>{cms.detectedCount} with CMS</span>}
    >
      <div className={`${mono} px-5 py-3`} style={{ fontSize: 11, color: "var(--k-sub)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
        CMS detected outside-in on {cms.detectedCount} domain{cms.detectedCount === 1 ? "" : "s"}. {cms.outdatedCount} component{cms.outdatedCount === 1 ? "" : "s"} behind the upstream latest{cms.vulnDbAvailable ? `, ${cms.vulnCount} known-vulnerable (prioritized through KEV + EPSS)` : "; no vuln DB configured, so outdated-only"}. outside-in and partial, never a complete inventory.
      </div>
      {cms.sites.filter((s) => s.status === "detected").map((s) => (
        <div key={s.domain} className={`${mono} flex flex-wrap items-baseline gap-x-3 px-5 py-1.5`} style={{ fontSize: 11 }}>
          <span style={{ color: "var(--k-text)", flex: "1 1 200px" }}>{s.domain}</span>
          <span style={{ color: "var(--k-faint)" }}>{s.cms ?? "wordpress"}{s.coreVersion ? ` ${s.coreVersion}` : ""}</span>
          <span style={{ color: s.coreOutdated ? "var(--k-amber)" : "var(--k-faint)" }}>{s.coreOutdated ? `core outdated (latest ${s.coreLatest ?? "?"})` : s.coreLatest ? "core current" : "core version not disclosed"}</span>
          <span style={{ color: s.outdated > 0 ? "var(--k-amber)" : "var(--k-faint)" }}>{s.outdated} outdated</span>
          <span style={{ color: s.vulns > 0 ? "var(--k-red)" : "var(--k-faint)" }}>{s.vulns} vuln</span>
        </div>
      ))}
      <div className={`${mono} px-5 py-3`} style={{ fontSize: 10, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", lineHeight: 1.6 }}>
        each outdated component and known vulnerability is listed individually in the findings list with its remediation. CIS Control 7, NIST SI-2. PII-free: versions and public slugs only.
      </div>
    </Panel>
  );
}
