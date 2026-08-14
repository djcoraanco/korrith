import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { buildExposureGraph, assetExtensionsBehindSites, type ExposureGraph, type GraphNode, type NodeKind, type AssetExtension } from "@/lib/exposure-graph";
import { resolveAssetFindings } from "@/lib/asset-record";
import { isProvenStatus } from "@/lib/agents/continuous-validation";

/*
 * Blast-radius and impact assessment. A COMPOSITION on the existing exposure graph: from a finding (a
 * node), compute the set of assets and data an attacker would reach IF it were exploited, by walking
 * the graph forward over the edges that ALREADY exist in the data. It describes impact from the real
 * node kinds (a reachable service, a privilege, a data store) the graph already classifies.
 *
 * THE LINE (load-bearing honesty):
 *   - REACHABLE-IN-GRAPH, NOT PROVEN: this is an ASSESSMENT (assessment: true). Reaching a node in the
 *     graph is a modeled possibility, never a validated claim. An actual proof of a path is the gated
 *     Layer 3 attack-path validation, proposed through the autonomic safety governor where authorized.
 *   - ANTI-FUD: the blast radius is EXACTLY the graph-reachable set (a forward walk over the real
 *     edges), never inflated. A node with no onward edge reads honest-empty; no manufactured
 *     worst-case, no multiplier, no "everything is at risk".
 *   - OVERLAY, NO SCORE: it reads the graph and the findings' validation status, writes nothing, and
 *     moves no posture score. The posture only moves through the normal sweep.
 *   - GROUNDED + CLIENT-BOUNDARY-SAFE: the graph is built per scope (a client graph carries only the
 *     client's own findings), so the reachable set never crosses the client boundary.
 */

export type BlastReachNode = {
  nodeId: string;
  findingId: string | null;
  kind: NodeKind;
  label: string;
  severity: Severity | null;
  hops: number; // shortest number of modeled hops from the origin
  confirmed: boolean; // whether THIS reachable node is itself a Layer 3-confirmed exposure (honesty, not proof of reach)
  crownJewel: boolean; // whether this reachable node sits on an operator-designated sensitive (crown-jewel) asset
};

export type BlastRadius = {
  scopeLabel: string;
  originFindingId: string;
  originNodeId: string | null;
  originLabel: string | null;
  originKind: NodeKind | null;
  inGraph: boolean; // the origin is a real node in the scope's graph
  reachable: BlastReachNode[]; // the forward-reachable set (excludes the origin), exactly the graph edges
  byKind: Record<NodeKind, number>; // impact summary by real node kind
  reachesData: boolean;
  reachesPrivilege: boolean;
  reachesCrownJewel: boolean; // the reachable set touches an operator-designated sensitive asset
  assessment: true; // reachable-in-graph, NEVER proven
  empty: boolean; // honest-empty: no onward reach
  // The gated path to actually PROVE the reach: a Layer 3 attack-path validation, propose-only,
  // routed through the governor and denied without an active authorization. Null when honest-empty.
  proposedValidation: { findingIds: string[]; note: string } | null;
  // Phase C2b, ADDITIVE: non-website assets grounded-edged BEHIND the compromised origin or an in-radius
  // node. Each carries its honest edge grade (operator-declared = candidate, evidence-observed = stronger).
  // An asset with no grounded edge appears here NOT AT ALL (isolated = absent). This is impact reasoning
  // only and moves no score; the fields above are byte-identical to before this extension was added.
  assetExtensions: AssetExtension[];
};

const SEV_RANK: Record<Severity, number> = { critical: 5, high: 4, medium: 3, low: 2, info: 1 };
const emptyByKind = (): Record<NodeKind, number> => ({ surface: 0, service: 0, privilege: 0, data: 0, host: 0, code: 0 });

const PROPOSE_NOTE =
  "Reachable-in-graph is an ASSESSMENT, not proof. Proving a path is the gated Layer 3 attack-path validation, proposed through the autonomic safety governor and denied without an active authorization.";

// The forward-reachable set from one node, computed by a breadth-first walk over the REAL graph edges.
// Exactly the modeled reachable set, never inflated; honest-empty when the node has no onward edge.
function forwardReach(graph: ExposureGraph, originNodeId: string): Map<string, number> {
  const adj = new Map<string, string[]>();
  for (const e of graph.edges) {
    const a = adj.get(e.from) ?? [];
    a.push(e.to);
    adj.set(e.from, a);
  }
  const hopsById = new Map<string, number>();
  const queue: { id: string; hops: number }[] = [{ id: originNodeId, hops: 0 }];
  const visited = new Set<string>([originNodeId]);
  while (queue.length) {
    const { id, hops } = queue.shift()!;
    for (const to of adj.get(id) ?? []) {
      if (visited.has(to)) continue;
      visited.add(to);
      hopsById.set(to, hops + 1);
      queue.push({ id: to, hops: hops + 1 });
    }
  }
  return hopsById; // excludes the origin
}

// The blast radius from ONE finding: the set of assets, data and privilege an attacker would reach IF
// it were exploited, as graph-reachability. Assessment, never proven; honest-empty where the graph
// shows no onward reach; never inflated. Read-only (no probe, no governor, no score move). The graph is
// injectable so a caller (and a test) can reuse one built graph.
export async function blastRadiusForNode(
  orgId: string,
  scope: ActiveScope,
  findingId: string,
  opts: { graph?: ExposureGraph } = {}
): Promise<BlastRadius> {
  const graph = opts.graph ?? (await buildExposureGraph(orgId, scope));
  const originNodeId = `n:${findingId}`;
  const origin = graph.nodes.find((n) => n.id === originNodeId) ?? null;

  if (!origin) {
    // The finding is not a node in this scope's graph (not a graph-classified security finding, or out
    // of scope). Honest-empty: there is no modeled reach to assess, and nothing is fabricated.
    return { scopeLabel: graph.scopeLabel, originFindingId: findingId, originNodeId: null, originLabel: null, originKind: null, inGraph: false, reachable: [], byKind: emptyByKind(), reachesData: false, reachesPrivilege: false, reachesCrownJewel: false, assessment: true, empty: true, proposedValidation: null, assetExtensions: [] };
  }

  const hopsById = forwardReach(graph, originNodeId);
  const nodeById = new Map(graph.nodes.map((n) => [n.id, n]));
  const reachableNodes = [...hopsById.keys()].map((id) => nodeById.get(id)).filter((n): n is GraphNode => !!n);

  // Honest labelling of each reachable node: whether it is itself a Layer 3-confirmed exposure, and
  // whether it sits on an operator-designated crown-jewel asset. These label the nodes; they do NOT make
  // the reach proven (the reach stays an assessment).
  const reachableFindingIds = reachableNodes.map((n) => n.findingId).filter((x): x is string => !!x);
  const findingRows = reachableFindingIds.length ? await prisma.insight.findMany({ where: { orgId, id: { in: reachableFindingIds } }, select: { id: true, validationStatus: true, entityType: true, entityId: true } }) : [];
  const confirmedSet = new Set(findingRows.filter((r) => isProvenStatus(r.validationStatus)).map((r) => r.id));
  const siteIds = [...new Set(findingRows.filter((r) => r.entityType === "site").map((r) => r.entityId))];
  // PHASE E: a site finding's crown-jewel is resolved from its website AssetRecord (the source of truth),
  // not from Site.crownJewel. A stale Site.crownJewel is ignored: only a site whose website AssetRecord is
  // marked crown-jewel counts. sourceSiteId maps the AssetRecord back to its Site.
  const crownJewelSiteIds = siteIds.length
    ? new Set(
        (await prisma.assetRecord.findMany({ where: { orgId, type: "website", crownJewel: true, sourceSiteId: { in: siteIds } }, select: { sourceSiteId: true } })).map((a) => a.sourceSiteId as string)
      )
    : new Set<string>();
  // An asset-record-attributed finding resolves its crown-jewel from its AssetRecord (already the source of
  // truth). Both branches now read the AssetRecord: the mark writes only the AssetRecord (no Site dual-write).
  const assetFindingIds = [...new Set(findingRows.filter((r) => r.entityType === "asset-record").map((r) => r.entityId))];
  const assetResolutions = await resolveAssetFindings(orgId, assetFindingIds);
  const crownJewelAssetIds = new Set([...assetResolutions.values()].filter((a) => a.crownJewel).map((a) => a.assetId));
  const findingById = new Map(findingRows.map((r) => [r.id, r]));
  const isCrownJewel = (fid: string | null) => {
    if (!fid) return false;
    const f = findingById.get(fid);
    if (!f) return false;
    if (f.entityType === "site") return crownJewelSiteIds.has(f.entityId);
    if (f.entityType === "asset-record") return crownJewelAssetIds.has(f.entityId);
    return false;
  };

  const reachable: BlastReachNode[] = reachableNodes
    .map((n) => ({ nodeId: n.id, findingId: n.findingId, kind: n.kind, label: n.label, severity: n.severity, hops: hopsById.get(n.id) ?? 1, confirmed: n.findingId ? confirmedSet.has(n.findingId) : false, crownJewel: isCrownJewel(n.findingId) }))
    .sort((a, b) => a.hops - b.hops || SEV_RANK[b.severity ?? "info"] - SEV_RANK[a.severity ?? "info"] || a.nodeId.localeCompare(b.nodeId));

  const byKind = emptyByKind();
  for (const r of reachable) byKind[r.kind]++;
  const empty = reachable.length === 0;

  const proposedValidation = empty
    ? null
    : { findingIds: [findingId, ...reachable.map((r) => r.findingId).filter((x): x is string => !!x)], note: PROPOSE_NOTE };

  // Phase C2b: the non-website assets grounded-edged BEHIND the compromised origin or any in-radius node.
  // The Sites in the blast are the origin's Site (the compromised node) plus every reachable node's Site.
  // Real-edge-only and isolated=absent: an asset appears only along a real edge; this moves no score.
  const blastSiteIds = new Set<string>();
  for (const r of findingRows) if (r.entityType === "site") blastSiteIds.add(r.entityId);
  const originFinding = await prisma.insight.findFirst({ where: { orgId, id: findingId }, select: { entityType: true, entityId: true } });
  if (originFinding?.entityType === "site") blastSiteIds.add(originFinding.entityId);
  const assetExtensions = await assetExtensionsBehindSites(orgId, scope, blastSiteIds);

  return { scopeLabel: graph.scopeLabel, originFindingId: findingId, originNodeId, originLabel: origin.label, originKind: origin.kind, inGraph: true, reachable, byKind, reachesData: byKind.data > 0, reachesPrivilege: byKind.privilege > 0, reachesCrownJewel: reachable.some((r) => r.crownJewel), assessment: true, empty, proposedValidation, assetExtensions };
}

export type ScopeBlastRadius = { scopeLabel: string; entries: BlastRadius[]; empty: boolean };

// The blast radius from each HIGH-VALUE ENTRY in a scope: the internet-facing entries (surface and
// service nodes) that have real onward reach, ranked by the size and severity of what they reach. An
// entry with no onward reach is omitted (honest-empty contributes nothing). Read-only; moves no score.
export async function blastRadiusForScope(orgId: string, scope: ActiveScope, opts: { graph?: ExposureGraph } = {}): Promise<ScopeBlastRadius> {
  const graph = opts.graph ?? (await buildExposureGraph(orgId, scope));
  const entryNodes = graph.nodes.filter((n) => (n.kind === "surface" || n.kind === "service") && n.findingId);
  const radii: BlastRadius[] = [];
  for (const n of entryNodes) {
    const br = await blastRadiusForNode(orgId, scope, n.findingId!, { graph });
    if (!br.empty) radii.push(br);
  }
  radii.sort((a, b) => b.reachable.length - a.reachable.length || (b.reachesData ? 1 : 0) - (a.reachesData ? 1 : 0) || a.originFindingId.localeCompare(b.originFindingId));
  return { scopeLabel: graph.scopeLabel, entries: radii, empty: radii.length === 0 };
}
