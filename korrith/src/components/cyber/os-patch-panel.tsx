import { PackageCheck } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import type { OsPatchStateInfo, OsEolContext } from "@/lib/agents/os-patch";

const mono2 = "font-mono";

// The end-of-life (EOL) context block (Part C), rendered inside the os-patch panel on
// BOTH profiles: estate = the box OS + Node runtime; client = outside-in domain header
// services. Honest: not-disclosed is never a guess; a feed outage reads unavailable.
function EolBlock({ eol, scope }: { eol: OsEolContext | null; scope: "estate" | "client" }) {
  const lead = scope === "estate" ? "the box's own OS release and Node runtime" : "the service versions this client's domains disclose in their headers (outside-in)";
  return (
    <div className={`${mono2} px-5 py-3`} style={{ fontSize: 10, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", lineHeight: 1.6 }}>
      <div style={{ color: "var(--k-sub)", marginBottom: 4 }}>end-of-life (EOL) context</div>
      {!eol || !eol.assessed ? (
        <span>not yet checked this sweep. the next sweep checks {lead} against endoflife.date and flags any end-of-life or behind. a version not disclosed reads &quot;version not disclosed&quot;, never a guess.</span>
      ) : !eol.available ? (
        <span style={{ color: "var(--k-amber)" }}>the endoflife.date feed was unavailable this sweep, so no EOL comparison is asserted (the os-patch result stands). reason: {eol.reason ?? "feed unreachable"}.</span>
      ) : eol.items.length === 0 ? (
        <span>{scope === "estate" ? "no OS release or Node runtime version could be read." : "no service version was disclosed in the in-scope domains' headers."}</span>
      ) : (
        <>
          <span style={{ color: eol.eolCount > 0 ? "var(--k-red)" : eol.outdatedCount > 0 ? "var(--k-amber)" : "var(--k-green)" }}>
            {eol.eolCount} end-of-life, {eol.outdatedCount} outdated, {eol.notDisclosedCount} not disclosed
          </span>{" "}
          across {eol.items.length} component(s), checked against endoflife.date.
          <div className="flex flex-col gap-0.5" style={{ marginTop: 4 }}>
            {eol.items.slice(0, 10).map((i, j) => (
              <span key={j} style={{ color: i.status === "eol" ? "var(--k-red)" : i.status === "outdated" ? "var(--k-amber)" : "var(--k-faint)" }}>
                {i.product}{i.version ? ` ${i.version}` : ""}{i.domain ? ` (${i.domain})` : ""}: {i.status === "eol" ? `END OF LIFE${i.eolDate ? ` since ${i.eolDate}` : ""}` : i.status === "outdated" ? `outdated (latest ${i.latestCycle ?? "?"})` : i.status === "not-disclosed" ? "version not disclosed" : i.status === "unknown" ? "no EOL data" : "current"}
              </span>
            ))}
          </div>
        </>
      )}
    </div>
  );
}

/*
 * OS patch posture (os-patch), a Layer 2 panel shared by both profiles. The estate
 * sees the real readout of its deployed container image's OS package layer: the OS
 * family, total OS packages, and which packages have an available security update. A
 * client sees the honest roadmap state (the image is host-internal). No fabrication:
 * an image that cannot be read reads unavailable, never a clean bill, and this is
 * patch posture (package update status), never the CVEs (vuln-scan owns those).
 */

const mono = "font-mono";

export function OsPatchPanel({ state, roadmap, eol }: { state?: OsPatchStateInfo | null; roadmap?: boolean; eol?: OsEolContext | null }) {
  // roadmap means the client profile; the EOL context for a client is OUTSIDE-IN (its
  // domains' headers), so it is shown even while the OS package layer stays roadmap.
  const scope = roadmap ? "client" : "estate";
  if (roadmap) {
    return (
      <Panel icon={PackageCheck} title="OS patch posture">
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
          the deployed container image is internal to the host, so its OS package patch posture needs the installable client-host agent, which is on the roadmap. once that host connects, this lights up live for this client automatically. no OS patch posture is asserted until then.
        </div>
        <EolBlock eol={eol ?? null} scope={scope} />
      </Panel>
    );
  }

  if (!state) {
    return (
      <Panel icon={PackageCheck} title="OS patch posture">
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
          ready on the estate. the next sweep scans the running container OS package layer (or TRIVY_IMAGE_REF if set) and reports which OS packages have an available security update. this is patch posture, not the CVEs (owned by vuln-scan).
        </div>
        <EolBlock eol={eol ?? null} scope={scope} />
      </Panel>
    );
  }

  if (state.status === "unavailable") {
    return (
      <Panel icon={PackageCheck} title="OS patch posture">
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-amber)", lineHeight: 1.6 }}>
          OS patch posture unavailable: {state.error ?? "the deployed image OS layer could not be read"}. no clean bill is implied.
        </div>
        <EolBlock eol={eol ?? null} scope={scope} />
      </Panel>
    );
  }

  if (state.status === "clean") {
    return (
      <Panel icon={PackageCheck} title="OS patch posture">
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-green)", lineHeight: 1.6 }}>
          OS packages current: the deployed {state.osFamily ?? "OS"} image was scanned ({state.totalOsPackages} OS packages) and no package has an available security update. a real all-clear from a scan that read the OS layer, not an absence of scanning.
        </div>
        <EolBlock eol={eol ?? null} scope={scope} />
      </Panel>
    );
  }

  return (
    <Panel icon={PackageCheck} title="OS patch posture" right={<span className={mono} style={{ fontSize: 10, color: state.patchLag ? "var(--k-red)" : "var(--k-amber)" }}>{state.updateCount} updates{state.patchLag ? " · patch lag" : ""}</span>}>
      <div className={`${mono} px-5 py-3`} style={{ fontSize: 11, color: "var(--k-sub)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
        {state.updateCount} of {state.totalOsPackages} OS package{state.totalOsPackages === 1 ? "" : "s"} in the deployed {state.osFamily ?? "OS"} image have an available security update. patch posture only; the specific CVEs are owned by vuln-scan.
      </div>
      {state.updates.slice(0, 16).map((u) => (
        <div key={u.name} className={`${mono} flex flex-wrap items-baseline gap-x-3 px-5 py-1.5`} style={{ fontSize: 11 }}>
          <span style={{ color: "var(--k-text)", flex: "1 1 160px" }}>{u.name}</span>
          <span style={{ color: "var(--k-faint)" }}>{u.installed}</span>
          <span style={{ color: "var(--k-blue)" }}>{u.fixed}</span>
        </div>
      ))}
      {state.updateCount > 16 ? (
        <div className={`${mono} px-5 py-2`} style={{ fontSize: 10, color: "var(--k-faint)" }}>+{state.updateCount - 16} more packages with updates</div>
      ) : null}
      <div className={`${mono} px-5 py-3`} style={{ fontSize: 10, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", lineHeight: 1.6 }}>
        apply the OS security updates or rebuild from an updated base image, then re-scan. CIS Control 7, NIST SI-2. a separate hygiene dimension that does not move the security posture score.
      </div>
      <EolBlock eol={eol ?? null} scope={scope} />
    </Panel>
  );
}
