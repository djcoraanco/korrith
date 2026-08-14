import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { insightsForClient } from "@/lib/insights";
import { classifyScopeInsights } from "@/lib/cyber";
import {
  PLAN_ENTITLEMENTS,
  PLAN_LABELS,
  CAPABILITY_LABELS,
  CAPABILITY_READINESS,
  READINESS_NOTE,
  upsellCapabilities,
  type PlanTier,
  type CapabilityKey,
  type CapabilityReadiness,
} from "@/lib/entitlements";

/*
 * The plan-aware onboarding-journey model. This is the honesty-critical surface (onboarding + sales flow),
 * so the model is built from two clearly-separated sources:
 *
 *  - PRIMARY ("what your systems are missing"): REAL grounded findings from the client's own assessment
 *    (the same reconciled security findings the Cybersecurity page and the client report use). Never a
 *    fabricated finding. When the client has not been assessed yet, `scanned` is false and `findings` is
 *    empty -- the journey walks them to their first assessment instead of inventing gaps.
 *
 *  - SECONDARY (the capability menu): higher-tier capabilities as FACTUAL AVAILABLE OPTIONS, computed from
 *    the single entitlement source of truth, each carrying its honest product-readiness so a not-yet-live
 *    capability (e.g. Layer 3, "activating") is never dangled as ready. Informative, not FOMO.
 */

export type JourneyFinding = {
  id: string;
  title: string;
  severity: Severity;
  recommendation: string | null;
};

export type JourneyCapability = {
  capability: CapabilityKey;
  label: string;
  readiness: CapabilityReadiness;
  note: string;
};

export type JourneyUpsell = JourneyCapability & { tier: PlanTier; tierLabel: string };

export type JourneyModel = {
  clientName: string;
  plan: PlanTier | null;
  planLabel: string;
  // What THEIR tier includes (plan-aware), from the one source of truth.
  included: JourneyCapability[];
  // PRIMARY: real grounded findings about their own systems.
  scanned: boolean;
  findings: JourneyFinding[];
  findingsTotal: number;
  // SECONDARY: the honest higher-tier menu (factual options, never FOMO).
  upsell: JourneyUpsell[];
};

const SEV_ORDER: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

// How many real findings to surface as the primary "what you're missing" list.
const FINDING_LIMIT = 6;

function capabilityRow(cap: CapabilityKey): JourneyCapability {
  const readiness = CAPABILITY_READINESS[cap];
  return { capability: cap, label: CAPABILITY_LABELS[cap], readiness, note: READINESS_NOTE[readiness] };
}

export async function buildJourneyModel(
  orgId: string,
  clientId: string,
  clientName: string,
  plan: PlanTier | null
): Promise<JourneyModel> {
  const sites = await prisma.site.findMany({ where: { orgId, clientId }, select: { id: true } });
  const siteIds = sites.map((s) => s.id);

  // Real, reconciled security findings for this client (the SAME source as the Cybersecurity page). Never
  // fabricated; empty when nothing real is open.
  const insights = await insightsForClient(orgId, clientId, siteIds);
  const security = classifyScopeInsights(insights, "client").security;
  const ranked = [...security].sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity));
  const findings: JourneyFinding[] = ranked.slice(0, FINDING_LIMIT).map((f) => ({
    id: f.id,
    title: f.title,
    severity: f.severity,
    recommendation: f.recommendation ?? null,
  }));

  // Has this client actually been assessed? A real posture scan is the honest gate on showing "what we
  // found"; without one, the journey walks them to their first assessment rather than implying a clean bill
  // or inventing gaps.
  const scanned = siteIds.length
    ? (await prisma.event.count({
        where: {
          orgId,
          source: "site-posture",
          entityType: "site",
          entityId: { in: siteIds },
          type: "posture.checked",
        },
      })) > 0
    : false;

  const included = plan ? PLAN_ENTITLEMENTS[plan].map(capabilityRow) : [];
  const upsell: JourneyUpsell[] = upsellCapabilities(plan).map((u) => ({
    ...capabilityRow(u.capability),
    tier: u.tier,
    tierLabel: PLAN_LABELS[u.tier],
  }));

  return {
    clientName,
    plan,
    planLabel: plan ? PLAN_LABELS[plan] : "no plan set",
    included,
    scanned,
    findings,
    findingsTotal: security.length,
    upsell,
  };
}
