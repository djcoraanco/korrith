import { Layers } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import { coverageStateLabel, type CapabilityCoverage, type CoverageState } from "@/lib/agents/coverage";
import { crowdsecBreakdownLines } from "@/lib/agents/crowdsec";

/*
 * Layer 2 capability coverage panel, shared by BOTH profiles. It renders every
 * external / Layer 2 capability with its true, scope-aware state: live where the
 * capability is honestly assessable for the caller today, ready where it is set
 * up but has not run, unavailable where a scan could not complete (never a clean
 * bill), and roadmap where it is host-gated behind the installable client-host
 * agent that is not built yet. The section is always present on both profiles, so
 * a client sees the same capability map as the estate, with the host-gated rows
 * honestly marked roadmap rather than hidden. No fabrication: every row's state
 * and detail come from the real catalog readout (capabilityCoverageForScope).
 */

const stateColor = (s: CoverageState): string => {
  if (s === "live") return "var(--k-green)";
  if (s === "available") return "var(--k-blue)";
  if (s === "unavailable") return "var(--k-amber)";
  return "var(--k-faint)"; // roadmap or not-applicable
};

export function Layer2CoveragePanel({ coverage }: { coverage: CapabilityCoverage[] }) {
  return (
    <Panel icon={Layers} title="Layer 2 capability coverage">
      <div className="px-5 py-3 font-mono" style={{ fontSize: 10, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
        every external and Layer 2 capability, with its true state for this view. live where assessable today, roadmap where it needs the installable client-host agent. nothing here is a clean bill from a scan that did not run.
      </div>
      {coverage.map((c, i) => (
        <div key={c.id} className="flex flex-wrap items-start gap-3 px-5 py-3" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
          <div style={{ flex: "2 1 240px", minWidth: 0 }}>
            <div className="font-mono" style={{ fontSize: 13, color: "var(--k-text)" }}>{c.name}</div>
            <div className="font-mono" style={{ fontSize: 10, color: "var(--k-sub)", marginTop: 3, lineHeight: 1.5 }}>
              {c.watches}{c.via ? ` · ${c.via}` : ""}
            </div>
            {c.detail ? (
              <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 2, lineHeight: 1.5 }}>{c.detail}</div>
            ) : null}
            {c.crowdsec ? (
              <div className="font-mono" style={{ marginTop: 4, lineHeight: 1.55 }}>
                {crowdsecBreakdownLines(c.crowdsec).map((line, j) => (
                  <div
                    key={j}
                    style={{
                      fontSize: 10,
                      // The non-zero local-detection line is the meaningful signal, so it
                      // reads in the text tone; the rest is faint operational context.
                      color: j === 1 && c.crowdsec!.localDetections > 0 ? "var(--k-amber)" : "var(--k-sub)",
                    }}
                  >
                    {line}
                  </div>
                ))}
              </div>
            ) : null}
          </div>
          <span
            className="font-mono"
            style={{ fontSize: 10, color: stateColor(c.state), border: "1px solid var(--k-line)", padding: "4px 9px", whiteSpace: "nowrap" }}
          >
            {coverageStateLabel(c.state)}
          </span>
        </div>
      ))}
    </Panel>
  );
}
