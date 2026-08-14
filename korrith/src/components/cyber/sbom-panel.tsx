import { Boxes, Download } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import { sbomSurfaceState, type SbomSummary, type VexStatus } from "@/lib/agents/sbom";

/*
 * The SBOM + VEX readout, a presentational panel shared by both profiles. The
 * estate sees its real inventory (component counts by type, license posture, and the
 * VEX-annotated vulnerability list) and can export the real CycloneDX artifact; a
 * client sees the honest roadmap framing (the client-host inventory agent is not
 * built), never any estate inventory data. No fabrication: every number is read from
 * the real SBOM summary, and the unavailable state is shown honestly, never as a
 * clean empty inventory.
 */

const VEX_LABEL: Record<VexStatus, string> = {
  affected: "affected",
  under_investigation: "under investigation",
  fixed: "fixed",
  not_affected: "not affected",
};

const sevColor = (s: string): string => {
  if (s === "critical" || s === "high") return "var(--k-red)";
  if (s === "medium") return "var(--k-amber)";
  if (s === "low") return "var(--k-blue)";
  return "var(--k-faint)";
};

const faint = { fontSize: 11, color: "var(--k-faint)" } as const;
const mono = "font-mono";

function StatTile({ value, label, color }: { value: string; label: string; color: string }) {
  return (
    <div className={mono} style={{ padding: "10px 12px", border: "1px solid var(--k-line)", borderRadius: 6, minWidth: 96 }}>
      <div style={{ fontSize: 20, fontWeight: 700, color }}>{value}</div>
      <div style={{ fontSize: 9, color: "var(--k-faint)", textTransform: "uppercase", letterSpacing: ".08em", marginTop: 2 }}>{label}</div>
    </div>
  );
}

// The KEV + EPSS prioritization summary for the SCA readout (estate only). Honest
// availability; the real reason when a feed was unavailable. Never fabricated.
export type ScaKevSummary = { attempted: boolean; cveCount: number; kevCount: number; kevAvailable: boolean; epssAvailable: boolean; reason: string | null };

export function SbomPanel({ sbom, roadmap, exportHref, scaKev }: { sbom?: SbomSummary | null; roadmap?: boolean; exportHref?: string; scaKev?: ScaKevSummary | null }) {
  // Client profile: the honest roadmap framing, never estate inventory data.
  if (roadmap) {
    return (
      <Panel icon={Boxes} title="Software bill of materials (SBOM + VEX)">
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
          no host linked. a software bill of materials for this site needs the installable client-host inventory agent, which is on the roadmap. once a host is linked, its components, licenses and VEX status appear here.
        </div>
      </Panel>
    );
  }

  // The single canonical SBOM surface state, the SAME classifier (and the same
  // sbomState read upstream) the agents catalog card uses, so this tile and that card
  // can never contradict.
  const surface = sbomSurfaceState(sbom ?? null);

  // Estate, never run yet.
  if (!sbom || surface === "available") {
    return (
      <Panel icon={Boxes} title="Software bill of materials (SBOM + VEX)">
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
          ready on the estate. the component inventory runs on the next sweep and lists every component, its license, and the VEX status of any known CVEs.
        </div>
      </Panel>
    );
  }

  // Estate, scanner could not run: honest unavailable, never a clean empty inventory.
  if (surface === "unavailable") {
    return (
      <Panel icon={Boxes} title="Software bill of materials (SBOM + VEX)">
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-amber)", lineHeight: 1.6 }}>
          inventory unavailable: the scanner (Trivy) could not run in this environment, so no component inventory or VEX status is asserted. no clean inventory is implied. {sbom.notScanned[0] ? `(${sbom.notScanned[0]})` : ""}
        </div>
      </Panel>
    );
  }

  // Estate, real inventory.
  const vexOrder: VexStatus[] = ["affected", "under_investigation", "fixed", "not_affected"];
  const presentVex = vexOrder.filter((k) => sbom.vex[k] > 0);
  return (
    <Panel
      icon={Boxes}
      title="Software bill of materials (SBOM + VEX)"
      right={
        exportHref ? (
          <a
            href={exportHref}
            className={`${mono} flex items-center gap-1.5`}
            style={{ fontSize: 10, color: "var(--k-blue)", textDecoration: "none" }}
          >
            <Download size={12} /> export CycloneDX
          </a>
        ) : null
      }
    >
      {/* Inventory summary: component counts by type. */}
      <div className="flex flex-wrap gap-2 px-5 py-4">
        <StatTile value={String(sbom.componentCount)} label="components" color="var(--k-text)" />
        <StatTile value={String(sbom.byType.library)} label="language deps" color="var(--k-text)" />
        <StatTile value={String(sbom.byType.os)} label="os packages" color="var(--k-text)" />
        <StatTile value={String(sbom.withCves)} label="with known cves" color={sbom.withCves > 0 ? "var(--k-amber)" : "var(--k-green)"} />
      </div>

      {/* License posture over the RESOLVED subset only: the scanner resolves a license
          for a subset of components, so the distribution and the copyleft assessment
          are labelled as covering N of M, never the full inventory. */}
      <div className="px-5 py-3" style={{ borderTop: "1px solid var(--k-line)" }}>
        <div className={mono} style={{ fontSize: 9, color: "var(--k-faint)", textTransform: "uppercase", letterSpacing: ".08em", marginBottom: 6 }}>
          license posture · resolved for {sbom.licensedCount} of {sbom.componentCount} components
        </div>
        {sbom.licenses.length === 0 ? (
          <div className={mono} style={faint}>no license resolved by the scanner for the inventoried components</div>
        ) : (
          <>
            <div className="flex flex-wrap gap-x-4 gap-y-1">
              {sbom.licenses.slice(0, 12).map((l) => (
                <span key={l.name} className={mono} style={{ fontSize: 11, color: "var(--k-sub)" }}>
                  {l.name} <span style={{ color: "var(--k-faint)" }}>{l.count}</span>
                </span>
              ))}
            </div>
            <div className={mono} style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 4 }}>
              distribution and copyleft assessment cover the {sbom.licensedCount} resolved licenses only, not the full {sbom.componentCount}-component inventory.
            </div>
          </>
        )}
        {sbom.copyleft.length > 0 ? (
          <div className={mono} style={{ fontSize: 11, color: "var(--k-amber)", marginTop: 6, lineHeight: 1.5 }}>
            copyleft/restrictive present among the resolved subset: {sbom.copyleft.join(", ")}. Context: a dual-licensed component (MIT OR GPL) can elect the permissive license; an LGPL native library is fine for a self-hosted deployment that does not redistribute the binary; a data license (CC-BY) needs attribution only. Review redistribution obligations where redistribution applies.
          </div>
        ) : (
          <div className={mono} style={{ fontSize: 11, color: "var(--k-green)", marginTop: 6 }}>no copyleft/restrictive licenses among the resolved subset</div>
        )}
      </div>

      {/* Dependency reachability context: is the package even used (from the real
          dependency tree and a static import scan), NOT an exploitability verdict. */}
      <div className="px-5 py-3" style={{ borderTop: "1px solid var(--k-line)" }}>
        <div className={mono} style={{ fontSize: 9, color: "var(--k-faint)", textTransform: "uppercase", letterSpacing: ".08em", marginBottom: 6 }}>
          dependency reachability · is the package even used (not exploitability)
        </div>
        {sbom.reachability.available ? (
          <>
            <div className="flex flex-wrap gap-x-4 gap-y-1">
              <span className={mono} style={{ fontSize: 11, color: "var(--k-green)" }}>{sbom.reachability.directImported} direct, imported</span>
              <span className={mono} style={{ fontSize: 11, color: "var(--k-sub)" }}>{sbom.reachability.transitive} transitive</span>
              <span className={mono} style={{ fontSize: 11, color: "var(--k-amber)" }}>{sbom.reachability.presentNotImported} present but not imported</span>
              <span className={mono} style={{ fontSize: 11, color: "var(--k-faint)" }}>{sbom.reachability.unknown} reachability unknown</span>
            </div>
            <div className={mono} style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 4, lineHeight: 1.5 }}>
              over {sbom.reachability.npmLibraries} npm library components. {sbom.reachability.directCount} direct dependencies declared, {sbom.reachability.importedCount} distinct packages imported by our source. {sbom.withCves === 0 ? "no reachable vulnerabilities: the inventory carries no known CVEs, so this is context, not a finding." : "when a component carries a CVE the priority queue leads with the reachable ones."}
            </div>
          </>
        ) : (
          <div className={mono} style={{ fontSize: 11, color: "var(--k-faint)", lineHeight: 1.5 }}>
            reachability context could not be read in this environment, so every component is reachability unknown. no direct-versus-transitive split is asserted.
          </div>
        )}
        {scaKev && scaKev.attempted && scaKev.cveCount > 0 ? (
          <div className={mono} style={{ fontSize: 10, marginTop: 6, lineHeight: 1.55, color: scaKev.kevCount > 0 ? "var(--k-red)" : "var(--k-sub)" }}>
            {!scaKev.kevAvailable && !scaKev.epssAvailable
              ? `exploitation prioritization (KEV + EPSS): feeds unavailable this sweep, the ${scaKev.cveCount} base CVE finding${scaKev.cveCount === 1 ? "" : "s"} stand unchanged. reason: ${scaKev.reason ?? "feed unreachable"}.`
              : `exploitation prioritization (KEV + EPSS): ${scaKev.kevAvailable ? `${scaKev.kevCount} of ${scaKev.cveCount} CVE${scaKev.cveCount === 1 ? "" : "s"} on the CISA KEV catalog (exploited in the wild)` : `KEV feed unavailable (${scaKev.reason ?? "feed unreachable"})`}, ${scaKev.epssAvailable ? "each CVE carries its EPSS probability" : `EPSS feed unavailable (${scaKev.reason ?? "feed unreachable"})`}. the roadmap leads with KEV-listed CVEs, then severity and EPSS within a tier.`}
          </div>
        ) : null}
      </div>

      {/* VEX-annotated vulnerability list. */}
      <div className="px-5 py-3" style={{ borderTop: "1px solid var(--k-line)" }}>
        <div className={mono} style={{ fontSize: 9, color: "var(--k-faint)", textTransform: "uppercase", letterSpacing: ".08em", marginBottom: 6 }}>
          vex status {presentVex.length ? `· ${presentVex.map((k) => `${sbom.vex[k]} ${VEX_LABEL[k]}`).join(" · ")}` : ""}
        </div>
        {sbom.vexList.length === 0 ? (
          <div className={mono} style={{ fontSize: 11, color: "var(--k-green)" }}>no known CVEs across the inventoried components on the last run</div>
        ) : (
          <div className="flex flex-col gap-1.5">
            {sbom.vexList.slice(0, 12).map((c) => (
              <div key={`${c.name}@${c.version}`} className={`${mono} flex flex-wrap items-baseline gap-x-2`} style={{ fontSize: 11 }}>
                <span style={{ color: "var(--k-sub)" }}>{c.name} {c.version}</span>
                <span style={{ color: "var(--k-faint)" }}>{c.kind === "os" ? "os" : "lib"}</span>
                <span style={{ color: "var(--k-faint)" }}>{c.reachability}</span>
                {c.cves.slice(0, 4).map((v) => (
                  <span key={v.id} style={{ color: sevColor(v.severity) }}>
                    {v.id} <span style={{ color: "var(--k-faint)" }}>{VEX_LABEL[v.vex]}</span>
                  </span>
                ))}
                {c.cves.length > 4 ? <span style={{ color: "var(--k-faint)" }}>+{c.cves.length - 4} more</span> : null}
              </div>
            ))}
          </div>
        )}
        <div className={mono} style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 8, lineHeight: 1.5 }}>
          CVEs are owned by vuln-scan; the SBOM annotates them with VEX. Unproven exploitability defaults to under investigation, never not affected.
        </div>
      </div>
    </Panel>
  );
}
