import type { Insight, Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { insightsForClient } from "@/lib/insights";
import { findingType, isSecurityFinding, isOperationalFinding, isHostLinkageFinding, type FindingType } from "@/lib/cyber";
import { isSuppressedConfigInsight } from "@/lib/agents/config-posture";
import { buildExposureGraph, type ExposureGraph } from "@/lib/exposure-graph";
import { postureTrend, type PostureTrend } from "@/lib/posture-trend";
import { layer2Trend, type Layer2Trend } from "@/lib/layer2-posture";
import { capabilityCoverageForScope, type CapabilityCoverage } from "@/lib/agents/coverage";
import { businessWeight, businessWeightLabel, longitudinalReasoning, type BusinessContext, type LongitudinalReasoning } from "@/lib/argus/prioritization";
import type { Scope } from "@/lib/report/model";

/*
 * Argus grounding spine: a TYPED data-access layer the reasoning engine queries directly
 * instead of a flattened text blob. Every store Argus reasons over (the real open findings,
 * the recorded sweep and posture history, the exposure graph, the capability catalog, and the
 * per-client business context) is read here, scope-aware and client-boundary-safe.
 *
 * No fabrication: this only reads real records. A client context contains only that client's
 * own findings (via insightsForClient and the client-scoped exposure graph), never estate
 * internals or another client; the estate context aggregates the portfolio. Every finding
 * carries its REAL id, so any Argus conclusion derived from it can cite that id and be checked
 * by the grounding guard.
 */

// One real open finding in typed form, carrying its real DB id and its classification.
export type ArgusFinding = {
  id: string; // the real Insight id, the grounding anchor
  title: string;
  severity: Severity;
  type: FindingType;
  sourceAgent: string;
  entityType: string;
  entityId: string;
  recommendation: string | null;
  createdAt: Date;
  security: boolean; // a real security finding (vs operational/onboarding)
  operational: boolean; // an operational/platform signal (estate only)
  hostLinkage: boolean; // a host-linkage finding (estate context only)
};

export type ArgusClientContext = {
  clientId: string;
  name: string;
  commerce: boolean;
  euMarket: boolean;
  criticality: string;
};

export type ArgusContext = {
  scope: "estate" | "client";
  scopeLabel: string;
  clientId: string | null;
  findings: ArgusFinding[];
  // The set of real finding ids in scope, the authoritative grounding allow-list.
  findingIds: Set<string>;
  exposure: ExposureGraph;
  trend: PostureTrend;
  layer2: Layer2Trend;
  capabilities: CapabilityCoverage[];
  client: ArgusClientContext | null; // null for the estate
  // Part C: the business-context weighting (prioritization only, never the score) and the
  // longitudinal reasoning over the recorded sweep history.
  business: { context: BusinessContext; weight: number; label: string };
  longitudinal: LongitudinalReasoning;
};

function toArgusFinding(i: Insight): ArgusFinding {
  return {
    id: i.id,
    title: i.title,
    severity: i.severity,
    type: findingType(i),
    sourceAgent: i.sourceAgent,
    entityType: i.entityType,
    entityId: i.entityId,
    recommendation: i.recommendation,
    createdAt: i.createdAt,
    security: isSecurityFinding(i),
    operational: isOperationalFinding(i),
    hostLinkage: isHostLinkageFinding(i),
  };
}

// Build the grounded Argus context for a scope. Reads the real stores directly; nothing is
// flattened to text and nothing is invented.
export async function buildArgusContext(orgId: string, scope: Scope): Promise<ArgusContext> {
  let rawFindings: Insight[];
  let client: ArgusClientContext | null = null;

  if (scope.kind === "client") {
    const sites = await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } });
    rawFindings = await insightsForClient(orgId, scope.clientId, sites.map((s) => s.id));
    const c = await prisma.client.findFirst({ where: { id: scope.clientId, orgId }, select: { id: true, name: true, commerce: true, euMarket: true, criticality: true } });
    if (c) client = { clientId: c.id, name: c.name, commerce: c.commerce, euMarket: c.euMarket, criticality: c.criticality };
  } else {
    rawFindings = await prisma.insight.findMany({ where: { orgId, status: { in: ["open", "acknowledged"] } }, orderBy: { createdAt: "desc" } });
  }

  // Grounding guard: a documented-suppressed config-posture finding (a confirmed false positive) must NOT
  // feed the correlation, the recommendation engine, or a severe narrative as if it were active. The scan
  // already filters it at the source and reconciliation resolves any prior insight on the next scan; this
  // also drops a stale pre-reconcile insight from the grounding so it can never be amplified.
  rawFindings = rawFindings.filter((f) => !isSuppressedConfigInsight(f.sourceAgent, f.title));

  const findings = rawFindings.map(toArgusFinding);
  const findingIds = new Set(findings.map((f) => f.id));

  const [exposure, trend, layer2, capabilities] = await Promise.all([
    buildExposureGraph(orgId, scope),
    postureTrend(orgId, scope),
    layer2Trend(orgId, scope),
    capabilityCoverageForScope(orgId, scope),
  ]);

  // Part C: the business weighting (a client's real flags; the estate is neutral, weight 1.0
  // so it never alters portfolio ranking) and the longitudinal reasoning from the recorded
  // sweep history. Prioritization only; the deterministic posture score is never touched here.
  const businessContext: BusinessContext = client
    ? { commerce: client.commerce, euMarket: client.euMarket, criticality: client.criticality }
    : { commerce: false, euMarket: false, criticality: "standard" };
  const business = { context: businessContext, weight: businessWeight(businessContext), label: businessWeightLabel(businessContext) };
  const longitudinal = longitudinalReasoning(trend, findings);

  return {
    scope: scope.kind,
    scopeLabel: scope.kind === "client" ? scope.clientName : "estate",
    clientId: scope.kind === "client" ? scope.clientId : null,
    findings,
    findingIds,
    exposure,
    trend,
    layer2,
    capabilities,
    client,
    business,
    longitudinal,
  };
}
