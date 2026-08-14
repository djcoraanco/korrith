import { ScanSearch } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import type { NucleiScopeState } from "@/lib/agents/nuclei-scan";

/*
 * Passive Nuclei web scan (nuclei-scan), a Layer 2 panel shared by BOTH profiles.
 * Outside-in and PASSIVE: a curated template set that OBSERVES the response (exposed
 * admin/login panels, default install pages, exposed config and backup files, version-CVE
 * fingerprints, security.txt), never sending an exploit payload. Honest states:
 * not-applicable where nothing matched, unavailable where nothing was reachable.
 */

const mono = "font-mono";

export function NucleiPanel({ nuclei }: { nuclei: NucleiScopeState }) {
  if (nuclei.state === "available") {
    return (
      <Panel icon={ScanSearch} title="Passive web scan (Nuclei)">
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
          ready. the next sweep runs a curated PASSIVE Nuclei template set against the in-scope domains (exposed admin/login panels, default install pages, exposed config and backup files, version-CVE fingerprints, security.txt). observe-only: active or intrusive templates are a Layer 3 boundary and excluded.
        </div>
      </Panel>
    );
  }
  if (nuclei.state === "unavailable") {
    return (
      <Panel icon={ScanSearch} title="Passive web scan (Nuclei)" right={<span className={mono} style={{ fontSize: 10, color: "var(--k-amber)" }}>unavailable</span>}>
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-amber)", lineHeight: 1.6 }}>
          no in-scope domain was reachable, so the passive scan could not run. no posture is asserted (no clean bill implied).
        </div>
      </Panel>
    );
  }
  if (nuclei.state === "not-applicable") {
    return (
      <Panel icon={ScanSearch} title="Passive web scan (Nuclei)" right={<span className={mono} style={{ fontSize: 10, color: "var(--k-green)" }}>no matches</span>}>
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
          the {nuclei.sitesScanned} scanned domain{nuclei.sitesScanned === 1 ? "" : "s"} matched no passive template. a real all-clear from a scan that ran, not an absence of scanning.
        </div>
      </Panel>
    );
  }
  return (
    <Panel
      icon={ScanSearch}
      title="Passive web scan (Nuclei)"
      right={<span className={mono} style={{ fontSize: 10, color: nuclei.findingCount > 0 ? "var(--k-amber)" : "var(--k-green)" }}>{nuclei.findingCount} finding{nuclei.findingCount === 1 ? "" : "s"}</span>}
    >
      <div className={`${mono} px-5 py-3`} style={{ fontSize: 11, color: "var(--k-sub)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
        {nuclei.findingCount} passive template match{nuclei.findingCount === 1 ? "" : "es"} across {nuclei.sitesScanned} domain{nuclei.sitesScanned === 1 ? "" : "s"}{nuclei.cveCount > 0 ? `, ${nuclei.cveCount} version-CVE prioritized through KEV + EPSS` : ""}. observe-only; each match is listed individually in the findings list with its template id and remediation.
      </div>
      {nuclei.sites.filter((s) => s.findings > 0).map((s) => (
        <div key={s.domain} className={`${mono} flex flex-wrap items-baseline gap-x-3 px-5 py-1.5`} style={{ fontSize: 11 }}>
          <span style={{ color: "var(--k-text)", flex: "1 1 220px" }}>{s.domain}</span>
          <span style={{ color: "var(--k-amber)" }}>{s.findings} match{s.findings === 1 ? "" : "es"}</span>
        </div>
      ))}
    </Panel>
  );
}
