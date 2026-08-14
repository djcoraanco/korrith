import { Layers } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import type { UnifiedView } from "@/lib/unified-view";

/*
 * Unified findings view (composition made visual). One place that presents the already-correlated
 * code / runtime / identity / data picture the exposure graph and the exploitability triage produce, folded
 * together with the pre-quantum-crypto dimension. It READS the existing correlation, it does not recompute
 * it, and it moves no score. The quantum line is honestly an assessment (with the PQC deadline overlay),
 * never a validated cryptographic break. Scope-bound by the caller (a client sees only its own picture).
 */

const mono = "font-mono";
const LAYERS: { key: keyof UnifiedView["layerCounts"]; label: string }[] = [
  { key: "code", label: "Code" },
  { key: "runtime", label: "Runtime" },
  { key: "identity", label: "Identity" },
  { key: "data", label: "Data" },
  { key: "quantum", label: "Quantum" },
];

export function UnifiedExposurePanel({ unified }: { unified: UnifiedView }) {
  if (unified.empty) {
    return (
      <Panel icon={Layers} title="Unified findings view">
        <div className={`${mono} px-5 py-6`} style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
          no correlated exposure and no documented pre-quantum-crypto exposure yet. the unified view is honestly empty, never a fabricated picture.
        </div>
      </Panel>
    );
  }
  return (
    <Panel
      icon={Layers}
      title="Unified findings view"
      right={<span className={mono} style={{ fontSize: 11, color: "var(--k-amber)" }}>{unified.paths.length} path{unified.paths.length === 1 ? "" : "s"}</span>}
    >
      <div className={`${mono} px-5 py-2`} style={{ fontSize: 10, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)" }}>
        one place: the already-correlated code/runtime/external picture plus the pre-quantum-crypto dimension. reads existing correlation, moves no score.
      </div>
      <div className={`${mono} px-5 pt-3`} style={{ fontSize: 11, color: "var(--k-sub)", lineHeight: 1.5 }} data-unified-head>
        {unified.exploitableHeadLabel}
      </div>
      <div style={{ display: "flex", flexWrap: "wrap", gap: 8, padding: "12px 20px" }}>
        {LAYERS.map((l) => (
          <div key={l.key} style={{ flex: "1 1 90px", border: "1px solid var(--k-line)", padding: "8px 10px" }}>
            <div className={mono} style={{ fontSize: 10, color: "var(--k-faint)", textTransform: "uppercase" }}>{l.label}</div>
            <div style={{ fontSize: 18, color: "var(--k-text)" }}>{unified.layerCounts[l.key]}</div>
          </div>
        ))}
      </div>
      <div style={{ fontSize: 11, color: "var(--k-sub)", padding: "0 20px 14px", lineHeight: 1.5 }}>
        {unified.quantum.status === "exposed"
          ? `Pre-quantum crypto: documented classical exposure (assessment, with the published PQC migration-deadline overlay). ${unified.quantum.headline} An assessment, never a validated cryptographic break.`
          : "Pre-quantum crypto: insufficient transport signal to assess yet (honest-unavailable, never a fabricated clean). An assessment, never a validated break."}
      </div>
    </Panel>
  );
}
