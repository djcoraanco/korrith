import { Prisma } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { VALIDATED_STATUSES } from "@/lib/agents/validated-exposure-assurance";

/*
 * C1 -- CTEM STAGE MAP. Names the five CTEM stages (Scope, Discover, Prioritize, Validate, Mobilize) over the
 * EXISTING Korrith capability that implements each -- positioning over data we already have, NOT new stage
 * logic and NOT a new scanner. Each stage carries an HONEST backing state: "active" when the stage has real
 * data/activity in scope, "unavailable" when the backing is thin or absent (a fabricated checkmark is NEVER
 * rendered -- an unbacked stage says so). Read-only; composes light scoped counts; moves no posture score.
 *
 * This is a cross-stage positioning reader (Scope..Mobilize span the whole pipeline), so it is its own small
 * module rather than a deepening of the assurance area (which owns only the Validate/closed-loop slice). The
 * threat-debt board (validated-exposure-assurance.ts::threatDebtForScope) is the companion data lens.
 */

export type CtemStageId = "scope" | "discover" | "prioritize" | "validate" | "mobilize";
// "active": the stage has real backing data/activity in scope. "unavailable": thin/no backing (honest, never a
// fabricated checkmark). There is deliberately no "complete"/"pass" state -- CTEM is continuous, not a checklist.
export type CtemStageState = "active" | "unavailable";
export type CtemStage = {
  id: CtemStageId;
  name: string;
  capability: string; // the EXISTING capability that implements this stage (named, not built here)
  state: CtemStageState;
  detail: string; // the honest backing signal (a real count, or why it is unavailable)
};
export type CtemStageMap = { scope: "estate" | "client"; scopeLabel: string; stages: CtemStage[] };

// Scope-aware Insight filter: a client reads its own site + client findings; the estate reads the whole org.
async function scopedInsightWhere(orgId: string, scope: ActiveScope): Promise<Prisma.InsightWhereInput> {
  if (scope.kind === "estate") return { orgId };
  const sites = await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } });
  const siteIds = sites.map((s) => s.id);
  return { orgId, OR: [{ entityType: "site", entityId: { in: siteIds.length ? siteIds : ["__none__"] } }, { entityType: "client", entityId: scope.clientId }] };
}

export async function ctemStageMap(orgId: string, scope: ActiveScope): Promise<CtemStageMap> {
  const isEstate = scope.kind === "estate";
  const scopeLabel = isEstate ? "estate" : scope.clientName;
  const insightWhere = await scopedInsightWhere(orgId, scope);

  const [clientCount, sweepCount, openCount, validatedCount, initiativeCount] = await Promise.all([
    prisma.client.count({ where: { orgId, status: "active" } }),
    prisma.sweepRun.count({ where: isEstate ? { orgId, scope: "estate", status: { not: "failed" } } : { orgId, scope: "client", clientId: scope.clientId, status: { not: "failed" } } }),
    prisma.insight.count({ where: { ...insightWhere, status: { in: ["open", "acknowledged"] } } }),
    prisma.insight.count({ where: { ...insightWhere, validationStatus: { in: [...VALIDATED_STATUSES] } } }),
    // Mobilize is SCOPE-AWARE: a client counts only initiatives on ITS OWN findings (via the linked insight),
    // so another client's / an unlinked initiative never makes this client's Mobilize read backed.
    prisma.initiative.count({ where: isEstate ? { orgId, status: { in: ["pending", "approved", "executing"] } } : { orgId, status: { in: ["pending", "approved", "executing"] }, insight: { is: insightWhere } } }),
  ]);

  const stages: CtemStage[] = [
    {
      id: "scope",
      name: "Scope",
      capability: "active-scope + client / site / asset records (getActiveScope, asset-record)",
      state: "active", // scoping always resolves (the estate, or the named client)
      detail: isEstate ? `${clientCount} active client${clientCount === 1 ? "" : "s"} in scope` : "this client's sites and asset records in scope",
    },
    {
      id: "discover",
      name: "Discover",
      capability: "attack-surface discovery + the sweep scanners (attack-surface-discovery, SweepRun)",
      state: sweepCount > 0 ? "active" : "unavailable",
      detail: sweepCount > 0 ? `${sweepCount} sweep${sweepCount === 1 ? "" : "s"} on record` : "no sweep has run in this scope yet",
    },
    {
      id: "prioritize",
      name: "Prioritize",
      capability: "exposure graph + exploitability triage + KEV/EPSS + unified view (buildExposureGraph, exploitability-triage, kev-epss, unified-view)",
      state: openCount > 0 ? "active" : "unavailable",
      detail: openCount > 0 ? `${openCount} open finding${openCount === 1 ? "" : "s"} ranked` : "no open findings to prioritize",
    },
    {
      id: "validate",
      name: "Validate",
      capability: "Layer 3 safe active validation, authorization-gated (active-testing, safe-validation, credential-validation, attack-path-validation)",
      state: validatedCount > 0 ? "active" : "unavailable",
      detail: validatedCount > 0 ? `${validatedCount} finding${validatedCount === 1 ? "" : "s"} validated (confirmed live)` : "authorization-gated; no Layer-3 validation has run yet (honest-unavailable, not broken)",
    },
    {
      id: "mobilize",
      name: "Mobilize",
      capability: "remediation initiatives + Argus min-cut remediation (initiatives, argus/remediation)",
      state: initiativeCount > 0 ? "active" : "unavailable",
      detail: initiativeCount > 0 ? `${initiativeCount} open remediation initiative${initiativeCount === 1 ? "" : "s"}` : "no remediation initiatives recorded yet",
    },
  ];

  return { scope: isEstate ? "estate" : "client", scopeLabel, stages };
}
