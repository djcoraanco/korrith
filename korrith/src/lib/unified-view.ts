import type { Severity } from "@prisma/client";

import type { ActiveScope } from "@/lib/profile";
import { buildExposureGraph, type NodeKind } from "@/lib/exposure-graph";
import { triageExploitability } from "@/lib/agents/exploitability-triage";
import { quantumReadinessForScope } from "@/lib/crypto-probe";

/*
 * Unified findings view (composition, not a new correlation engine). The exposure graph and the
 * exploitability triage ALREADY correlate the code, runtime and external findings into attack paths and a
 * proven-exploitability ranking. This view READS that existing correlation and presents it in one place,
 * and folds in the one dimension that is not in the graph today: the pre-quantum-crypto exposure from the
 * crypto-inventory / quantum-readiness assessment.
 *
 * Honest states (load-bearing): the view shows exactly what each layer found. The quantum dimension is
 * honestly an ASSESSMENT (with the PQC deadline overlay), never a validated cryptographic break; it reads
 * honest-unavailable when there is not enough transport signal yet. Nothing is recomputed and no certainty
 * is synthesized.
 *
 * SCORE-DISCIPLINE: this is a pure-read presentation. It composes existing readers (all reads) and moves no
 * score; the headline stays Layer-1-only.
 *
 * Boundary: the exposure graph it reads is already scope-bound (a client graph holds only that client's
 * nodes), so the unified view inherits the client boundary.
 */

// The SINGLE, shared, honest label for the exposure-graph exploitable head. PROOF-HONESTY (load-bearing):
// "proven" is reserved for Layer 3 validated; the head is the internet-reachable / actively-exploited set,
// and the proven count is stated separately, never conflated. EVERY surface that shows the head (the PDF
// report, the PPTX deck, the one-pager and both dashboard profiles) renders THIS exact string, computed
// once from the triage, so the label can never drift between surfaces.
export function exploitableHeadLabel(exploitableCount: number, provenCount: number): string {
  return `${exploitableCount} on the exploitable head (internet-reachable or actively-exploited), ${provenCount} proven (Layer 3 validated)`;
}

// The layer of the unified picture a node belongs to. Quantum is its own dimension, folded in.
export type UnifiedLayer = "code" | "runtime" | "identity" | "data" | "quantum";

function layerOfKind(kind: NodeKind): UnifiedLayer {
  switch (kind) {
    case "code": return "code";
    case "service": case "surface": case "host": return "runtime";
    case "privilege": return "identity";
    case "data": return "data";
  }
}

export type UnifiedNode = {
  findingId: string | null;
  layer: UnifiedLayer;
  kind: NodeKind;
  label: string;
  severity: Severity | null;
  // The triage exploitability tier label for this finding, when the triage covers it; null otherwise.
  exploitability: string | null;
  exploitable: boolean; // proven exploitable or actively-exploited / internet-reachable (the act-now head)
};

export type UnifiedPath = { title: string; severity: Severity; steps: string[]; remediation: string; findingIds: string[] };

export type UnifiedQuantum = {
  // exposed = documented classical (pre-quantum) exposure on at least one assessed domain; insufficient =
  // not enough transport signal yet; unavailable = could not assess. NEVER "broken" - this is an assessment.
  status: "exposed" | "insufficient" | "unavailable";
  headline: string;
  assessedDomains: number;
  totalDomains: number;
  // The honest label that frames the quantum dimension: an assessment with the PQC deadline overlay.
  label: string;
};

export type UnifiedView = {
  scopeLabel: string;
  // The correlated attack paths the exposure graph already produced (read, never recomputed).
  paths: UnifiedPath[];
  // The graph nodes grouped under the unified layers, each tagged with its exploitability from the triage.
  nodes: UnifiedNode[];
  layerCounts: Record<UnifiedLayer, number>;
  // The exploitable head from the triage: the internet-reachable / actively-exploited set across code,
  // runtime and external (NOT the same as proven). exploitableCount is the head size; provenCount is the
  // Layer 3-validated subset of it. exploitableHeadLabel is the single honest sentence every surface
  // renders (PROOF-HONESTY: "proven" is reserved for Layer 3 validated, never the reachable head).
  exploitableCount: number;
  provenCount: number;
  exploitableHeadLabel: string;
  // The quantum / pre-quantum-crypto dimension, folded in and honestly labelled.
  quantum: UnifiedQuantum;
  // True when there is no correlated path AND no quantum exposure to show (honest-empty).
  empty: boolean;
};

// Build the unified view by COMPOSING the existing correlation (exposure graph + triage) and folding in the
// quantum dimension. Pure read; writes nothing; moves no score.
export async function buildUnifiedView(orgId: string, scope: ActiveScope): Promise<UnifiedView> {
  const [graph, triage, qr] = await Promise.all([
    buildExposureGraph(orgId, scope),
    triageExploitability(orgId, scope),
    quantumReadinessForScope(orgId, scope),
  ]);

  // Index the triage by finding so each graph node carries its honest exploitability.
  const triageById = new Map(triage.items.map((t) => [t.findingId, t]));
  const exploitableTiers = new Set(["proven", "internet-reachable", "actively-exploited"]);

  const nodes: UnifiedNode[] = graph.nodes.map((n) => {
    const t = n.findingId ? triageById.get(n.findingId) : undefined;
    return {
      findingId: n.findingId,
      layer: layerOfKind(n.kind),
      kind: n.kind,
      label: n.label,
      severity: n.severity,
      exploitability: t ? t.tierLabel : null,
      exploitable: t ? exploitableTiers.has(t.tier) : false,
    };
  });

  const layerCounts: Record<UnifiedLayer, number> = { code: 0, runtime: 0, identity: 0, data: 0, quantum: 0 };
  for (const n of nodes) layerCounts[n.layer] += 1;

  const paths: UnifiedPath[] = graph.paths.map((p) => ({ title: p.title, severity: p.severity, steps: p.steps, remediation: p.remediation, findingIds: p.findingIds }));

  const quantum: UnifiedQuantum = {
    status: !qr.enough ? "insufficient" : qr.status === "exposed" ? "exposed" : "insufficient",
    headline: qr.headline,
    assessedDomains: qr.assessedDomains,
    totalDomains: qr.totalDomains,
    label: "pre-quantum-crypto exposure: an assessment with the published PQC migration-deadline overlay, never a validated cryptographic break",
  };
  if (quantum.status === "exposed") layerCounts.quantum = qr.assessedDomains;

  const empty = paths.length === 0 && quantum.status !== "exposed";
  return { scopeLabel: graph.scopeLabel, paths, nodes, layerCounts, exploitableCount: triage.exploitableCount, provenCount: triage.provenCount, exploitableHeadLabel: exploitableHeadLabel(triage.exploitableCount, triage.provenCount), quantum, empty };
}
