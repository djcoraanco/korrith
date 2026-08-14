import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { buildExposureGraph, type ExposureGraph } from "@/lib/exposure-graph";
import { matchKevToFindings, extractCve } from "@/lib/agents/kev";
import { exploitedNowForScope } from "@/lib/agents/exploited-now";
import type { EvidenceAssessment } from "@/lib/argus/evidence-invariant";

/*
 * The read-time corroboration loader for the escalation invariant. ONE call per render: it COMPOSES the
 * existing batch engines (buildExposureGraph for reachability, matchKevToFindings + exploitedNowForScope for
 * active-exploitation) plus a cheap KevEntry-catalog-populated check and one scope-bounded findings query,
 * and returns a per-finding EvidenceAssessment map. No per-finding lookups (no N+1); the same composition the
 * exploitability triage and the report model already do.
 *
 * THE HONESTY CRUX -- corroboration UNKNOWN is not corroboration ABSENT:
 *  - proven (validationStatus) is read STANDALONE and checked FIRST, so a validated critical is never
 *    suppressed even when KEV/reachability are unknown.
 *  - actively-exploited = KEV or exploited-now. If NEITHER is present AND the KEV catalog is unavailable
 *    (the KevEntry table is empty -- distinct from "looked up, not on KEV"), the tier is UNKNOWN
 *    (kev-unavailable): we could not rule out exploitation, so the surface preserves the raw severity.
 *  - reachable = on a real exposure-graph path OR an outside-in SITE finding (a public asset is reachable).
 *    An actively-exploited finding whose reachability is undeterminable (a HOST finding with no exposure
 *    data -- NOT "not in graph = not reachable") is UNKNOWN (reachability-undeterminable): it could be a
 *    corroborated critical, so the surface preserves the raw severity.
 *  - Only a genuine determination of "not exploited" (catalog available, no match) earns DETECTED, which
 *    caps. Unknown never caps.
 */

const PROVEN = new Set(["confirmed_live", "emulated_benign_proof"]);

// hasCve: whether the finding carries a CVE id (in its title/recommendation). The active-exploitation lookup
// (KEV / EPSS / exploited-now) is CVE-keyed, so a finding with NO CVE cannot be matched -- its exploitation is
// UNDETERMINABLE (not a determination of "not exploited"), which the assessment must honor as unknown.
type FindingRow = { id: string; validationStatus: string | null; entityType: string; hasCve: boolean };

async function scopeFindingRows(orgId: string, scope: ActiveScope): Promise<FindingRow[]> {
  const select = { id: true, validationStatus: true, entityType: true, title: true, recommendation: true } as const;
  const rows = scope.kind === "client"
    ? await (async () => {
        const siteIds = (await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } })).map((s) => s.id);
        return prisma.insight.findMany({
          where: { orgId, status: { in: ["open", "acknowledged"] }, OR: [{ entityType: "client", entityId: scope.clientId }, { entityType: "site", entityId: { in: siteIds.length ? siteIds : ["__none__"] } }] },
          select,
        });
      })()
    : await prisma.insight.findMany({ where: { orgId, status: { in: ["open", "acknowledged"] } }, select });
  return rows.map((r) => ({ id: r.id, validationStatus: r.validationStatus, entityType: r.entityType, hasCve: extractCve(`${r.title} ${r.recommendation ?? ""}`) != null }));
}

// The pure assessment for one finding, given the batch corroboration context. Exported for tests: it is the
// same classifier the loader applies to every finding, so a test can force each tier without a DB.
//
// FIX B (single-finding path) -- NOT built, and unavoidable: `reachable` is a GRAPH-PATH property (a finding
// is reachable only if it is a node on a real attack PATH, which requires correlating it with the scope's
// OTHER findings). A single finding, in isolation, cannot know whether it is on a path without building the
// scope graph -- so a graph-less single-finding path would resolve a host-on-a-path finding to UNKNOWN where
// the full loader resolves CORROBORATED, a semantic divergence. The finding-detail therefore builds the full
// scope corroboration (one render, not a hot loop); equivalence is preserved because it is the SAME loader.
export function assessEvidence(row: FindingRow, ctx: { inPath: Set<string>; exploited: Set<string>; kevAvailable: boolean }): EvidenceAssessment {
  if (row.validationStatus != null && PROVEN.has(row.validationStatus)) return { tier: "proven" };
  const activelyExploited = ctx.exploited.has(row.id);
  if (activelyExploited) {
    const reachable = ctx.inPath.has(row.id) || row.entityType === "site";
    if (reachable) return { tier: "corroborated" };
    return { tier: "unknown", reason: "reachability-undeterminable" }; // a host finding with no exposure data
  }
  // NOT in the exploited set. Is that a real DETERMINATION, or could exploitation simply not be checked?
  // A finding with NO CVE (exposed service, misconfiguration, impersonation lookalike, missing-SRI, deprecated
  // protocol...) can never match the CVE-keyed KEV/EPSS/exploited-now lookup -- so its exploitation is
  // UNDETERMINABLE, NOT "determined not exploited". Honor it as unknown -> preserve RAW (never a fabricated
  // detected cap). This is the same "could not determine" vs "determined absent" distinction as kev-unavailable.
  if (!row.hasCve) return { tier: "unknown", reason: "exploitation-undeterminable" };
  if (!ctx.kevAvailable) return { tier: "unknown", reason: "kev-unavailable" }; // has a CVE but could not check the catalog
  return { tier: "detected" }; // CVE-keyed, catalog consulted, no active-exploitation match -> a real determination -> caps
}

export type CorroborationResult = { byFinding: Map<string, EvidenceAssessment>; graph: ExposureGraph };

// ONE call per render. Returns the per-finding assessment map AND the exposure graph, so a caller can REUSE
// the graph for its exposure panels and never build it twice.
export async function corroborationForScope(orgId: string, scope: ActiveScope, opts: { now?: Date } = {}): Promise<CorroborationResult> {
  const now = opts.now ?? new Date();
  const [graph, kevOverlays, exploited, kevCount, rows] = await Promise.all([
    buildExposureGraph(orgId, scope),
    matchKevToFindings(orgId, scope, { now }),
    exploitedNowForScope(orgId, scope, { now }),
    prisma.kevEntry.count(),
    scopeFindingRows(orgId, scope),
  ]);
  const kevAvailable = kevCount > 0;
  const inPath = new Set<string>();
  for (const p of graph.paths) for (const id of p.findingIds) inPath.add(id);
  const exploited_ = new Set<string>([...kevOverlays.map((k) => k.findingId), ...exploited.items.map((i) => i.findingId)]);
  const byFinding = new Map<string, EvidenceAssessment>();
  for (const r of rows) byFinding.set(r.id, assessEvidence(r, { inPath, exploited: exploited_, kevAvailable }));
  return { byFinding, graph };
}

// The assessment for a finding, defaulting to honest-UNKNOWN when it is not in the map (a finding the loader
// did not cover -- e.g. a status it did not fetch -- preserves raw, never silently capped by omission).
export function assessmentFor(result: CorroborationResult, findingId: string): EvidenceAssessment {
  return result.byFinding.get(findingId) ?? { tier: "unknown", reason: "reachability-undeterminable" };
}
