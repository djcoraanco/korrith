import type { Severity } from "@prisma/client";

import type { ExposureGraph } from "@/lib/exposure-graph";

/*
 * Argus remediation intelligence (Part B). Computes the MINIMUM set of remediations that
 * collapses the most attack paths: a deterministic greedy set-cover / min-cut over the
 * exposure-graph edges (each edge already tied to its real finding). Closing one finding
 * breaks every path that runs through it (break the cheapest link first), so the optimizer
 * repeatedly picks the finding that closes the most still-open paths, producing a roadmap
 * ordered by paths-closed-per-fix: "fix these N and X of Y attack paths close."
 *
 * Grounded: every item is a real finding (from a real path), and cites the findings it
 * resolves and the paths it closes. Honest when there are no paths: the plan reads empty and
 * the logic never fires on an invented path.
 */

export type RemediationItem = {
  findingId: string; // the real finding id this fix resolves
  fid: string | null; // the report display id (F-NN), filled by the report model
  title: string;
  severity: Severity;
  remediation: string;
  pathsClosed: string[]; // the path titles this fix newly closes
  cumulativePathsClosed: number; // running total of paths closed through this item
};

export type RemediationPlan = {
  items: RemediationItem[];
  totalPaths: number;
  pathsClosed: number;
  // "Fix these N and X of Y attack paths close." Honest when there are no paths.
  summary: string;
  empty: boolean;
};

const SEV_WEIGHT: Record<Severity, number> = { critical: 100, high: 70, medium: 40, low: 15, info: 5 };

// Greedy min-set-cover over the attack paths by finding. Pure and deterministic: ties are
// broken by severity (higher first) then finding id, so the plan is stable for the same graph.
export function optimizeRemediation(graph: ExposureGraph): RemediationPlan {
  const paths = graph.paths;
  const totalPaths = paths.length;
  if (totalPaths === 0) {
    return { items: [], totalPaths: 0, pathsClosed: 0, summary: "No correlated attack path is open, so there is no path-collapsing remediation set to compute.", empty: true };
  }

  // Finding metadata (label + severity) from the real graph nodes.
  const meta = new Map<string, { label: string; severity: Severity }>();
  for (const n of graph.nodes) {
    if (n.findingId) meta.set(n.findingId, { label: n.label, severity: n.severity ?? "low" });
  }
  // A representative remediation per finding: the remediation of a path it appears in.
  const remediationOf = new Map<string, string>();
  // finding -> the set of path indices it covers.
  const covers = new Map<string, Set<number>>();
  paths.forEach((p, i) => {
    for (const fid of p.findingIds) {
      if (!covers.has(fid)) covers.set(fid, new Set());
      covers.get(fid)!.add(i);
      if (!remediationOf.has(fid)) remediationOf.set(fid, p.remediation);
    }
  });

  const uncovered = new Set<number>(paths.map((_, i) => i));
  const used = new Set<string>();
  const items: RemediationItem[] = [];
  let cumulative = 0;

  while (uncovered.size > 0) {
    let best: string | null = null;
    let bestCount = 0;
    let bestSev = -1;
    for (const [fid, set] of covers) {
      if (used.has(fid)) continue;
      let count = 0;
      for (const i of set) if (uncovered.has(i)) count++;
      if (count === 0) continue;
      const sev = SEV_WEIGHT[meta.get(fid)?.severity ?? "low"];
      // Most uncovered paths first; tie-break by severity, then finding id (deterministic).
      if (count > bestCount || (count === bestCount && (sev > bestSev || (sev === bestSev && best != null && fid < best)))) {
        best = fid;
        bestCount = count;
        bestSev = sev;
      }
    }
    if (!best) break; // no remaining finding closes any uncovered path

    const closedTitles: string[] = [];
    for (const i of covers.get(best)!) {
      if (uncovered.has(i)) {
        uncovered.delete(i);
        closedTitles.push(paths[i].title);
      }
    }
    cumulative += closedTitles.length;
    const m = meta.get(best);
    items.push({
      findingId: best,
      fid: null,
      title: m?.label ?? "finding",
      severity: m?.severity ?? "low",
      remediation: remediationOf.get(best) ?? "Remediate this finding to break the path.",
      pathsClosed: closedTitles,
      cumulativePathsClosed: cumulative,
    });
    used.add(best);
  }

  const pathsClosed = cumulative;
  const n = items.length;
  const summary = `Fix ${n === 1 ? "this 1 finding" : `these ${n} findings`} and ${pathsClosed} of ${totalPaths} attack path${totalPaths === 1 ? "" : "s"} close.`;
  return { items, totalPaths, pathsClosed, summary, empty: false };
}
