import { Share2, Boxes } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import { toneColor } from "@/components/instrument/instrument";
import { severityColor } from "@/lib/insights";
import type { ExposureGraph, AssetExtension } from "@/lib/exposure-graph";

/*
 * Exposure-graph / attack-path view (CTEM prioritization made visual). The open findings
 * modelled as RANKED attack paths, not a flat list: each path is a real chain of related
 * findings, ordered by combined severity (break the cheapest link first). Honest empty
 * graph when no path correlates; never a fabricated path. Scope-bound by the caller.
 */

const mono = "font-mono";

// Phase C2b: a path can extend into a non-website asset that is grounded-edged BEHIND a Site the path
// touches. Each extension carries its honest edge grade (operator-declared = candidate, evidence-observed
// = stronger observed), never inflated. A client profile passes the per-path detail; the estate passes a
// counts-only total (no single client's asset detail), honouring the boundary.
export function ExposureGraphPanel({
  graph,
  assetExtensionsByPath,
  assetExtensionTotal,
}: {
  graph: ExposureGraph;
  assetExtensionsByPath?: Record<string, AssetExtension[]>;
  assetExtensionTotal?: number;
}) {
  if (graph.empty) {
    return (
      <Panel icon={Share2} title="Exposure graph · attack paths">
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
          no attack path correlates from the current findings: there is no chain of two or more related findings (for example an internet-reachable exposed service plus a privileged account without MFA). an honest empty graph from the real findings, never a fabricated path.
        </div>
      </Panel>
    );
  }
  return (
    <Panel icon={Share2} title="Exposure graph · attack paths" right={<span className={mono} style={{ fontSize: 11, color: "var(--k-amber)" }}>{graph.paths.length} path{graph.paths.length === 1 ? "" : "s"}</span>}>
      <div className={`${mono} px-5 py-2`} style={{ fontSize: 10, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)" }}>ranked by combined severity; break the cheapest link first. every edge derives from a real finding.</div>
      {graph.paths.slice(0, 8).map((p, i) => {
        const exts = assetExtensionsByPath?.[p.id] ?? [];
        return (
        <div key={p.id} className="px-5 py-3" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <span style={{ width: 7, height: 7, borderRadius: 9, background: toneColor(severityColor(p.severity)), flex: "0 0 auto" }} />
            <span style={{ fontSize: 13, color: "var(--k-text)", flex: 1 }}>{p.title}</span>
            <span className={mono} style={{ fontSize: 10, color: toneColor(severityColor(p.severity)), textTransform: "uppercase" }}>{p.severity}</span>
          </div>
          <div className={`${mono}`} style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 4, marginLeft: 17 }}>{p.steps.join("  ->  ")}</div>
          <div style={{ fontSize: 11, color: "var(--k-sub)", marginTop: 4, marginLeft: 17, lineHeight: 1.5 }}>{p.remediation}</div>
          {/* Grounded asset extensions: a non-website asset reached behind a Site on this path, shown
              with its honest edge grade. Real-edge-only; an isolated asset never appears here. */}
          {exts.map((x) => (
            <div key={x.assetId} className={mono} style={{ display: "flex", alignItems: "center", gap: 7, marginTop: 4, marginLeft: 17, fontSize: 10.5, color: "var(--k-sub)" }}>
              <Boxes size={11} color="var(--k-faint)" />
              <span>asset extension: {x.assetName} <span style={{ color: "var(--k-faint)" }}>({x.assetType}) behind {x.behindSiteLabel}</span></span>
              <span style={{ color: x.edgeGrade === "observed" ? "var(--k-cyan)" : "var(--k-amber)" }}>
                {x.edgeGrade === "observed" ? "observed reachability" : "operator-declared (candidate)"}
              </span>
            </div>
          ))}
        </div>
        );
      })}
      {assetExtensionTotal != null && assetExtensionTotal > 0 ? (
        <div className={`${mono} px-5 py-2`} style={{ fontSize: 10, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>
          {assetExtensionTotal} grounded asset extension{assetExtensionTotal === 1 ? "" : "s"} behind these paths (counts only; switch to a client to see them with their edge grade).
        </div>
      ) : null}
    </Panel>
  );
}
