/**
 * The entitlement model: the single source of truth for "does this account have capability X".
 *
 * Foundational, greenfield. There is NO enforcement wired into any route here -- this module is a pure,
 * synchronous policy layer (no DB, no I/O) that answers one question honestly, so the eventual gate and
 * Upgrade affordance read from ONE place instead of scattering hardcoded plan checks through the app.
 *
 * Three things are load-bearing and must stay true:
 *
 *  1. The owner/estate account is UNGATED BY CONSTRUCTION. It is not "the highest plan" -- it is a distinct,
 *     unspoofable subject (`owner-ungated`) that carries no plan at all, and `resolveEntitlement` answers it
 *     before consulting any plan. See EntitlementSubject and the resolver's first branch. The estate has no
 *     Client row in the data model, so there is structurally no plan to gate it against; and a client user
 *     can never present role "owner", so the ungated state cannot be forged.
 *
 *  2. Entitlement (does your plan/subscription grant X) is kept DISTINCT from availability (is the producer
 *     for X actually built/wired). This module NEVER returns an "unavailable" state -- that is a separate
 *     concern each producer reports for itself (honest-unavailable). A capability is shown to a user only
 *     when BOTH are green, but the two are computed separately and must never be conflated: "not in your
 *     plan" and "not yet built" are different truths.
 *
 *  3. Gating is graceful. A capability the plan does not include reads `not-entitled` (a clean, honest gate
 *     with an honest upgrade path), never a broken page.
 *
 * The plan->capability map below is the ONE place the tier inclusions live. The capability keys are grounded
 * in the documented service layers (L1 external posture, L2 host assurance, L3 validation/tenancy/SLA/
 * residency, plus the MSSP portfolio and the Dev-Assistant add-on), not invented. NOTE: the five marketing
 * tiers are mapped onto the three documented capability layers as a strict superset ladder; the exact
 * Professional/Enterprise/Sovereign split is a business decision and is tuned HERE, in this single map.
 */

// The service-tier ladder. Mirrors the Prisma PlanTier enum. `sovereign` = Assurance-Sovereign; `mssp` =
// MSSP-Portfolio.
export type PlanTier = "essentials" | "professional" | "enterprise" | "sovereign" | "mssp";

// Whether a subscription is paying/live. Mirrors the Prisma SubscriptionStatus enum.
export type SubscriptionStatus = "inactive" | "trialing" | "active";

// The capability axis: what a plan can grant. Grounded in the documented L1/L2/L3 service layers plus the
// portfolio tier and the add-on. These are the keys the app asks about; a producer maps its own surface to
// one of these when (later) it wants to gate.
export type CapabilityKey =
  | "external-posture" // L1: outside-in assessment (TLS/headers/DNS/email-auth/attack-surface, score+grade, quantum readout, reports+alerting)
  | "host-assurance" // L2: the host agent (SBOM/VEX, CVEs, static analysis, CIS config, secrets, backup-restore verify, IAM posture, crypto inventory, intrusion signals, audit-ready compliance mapping)
  | "offensive-validation" // L3: pre-production + autonomous offensive validation (the gated Layer-3 active testing)
  | "dedicated-tenancy" // L3: dedicated or self-hosted tenancy
  | "service-level-agreement" // L3: contractual SLAs
  | "data-residency" // L3: data residency
  | "portfolio-management" // MSSP: cross-client book / portfolio management
  | "dev-assistant"; // add-on: the Dev-Assistant (orthogonal to the tier)

export const PLAN_TIERS: readonly PlanTier[] = [
  "essentials",
  "professional",
  "enterprise",
  "sovereign",
  "mssp",
] as const;

// Display labels for the tiers (the marketing names). The enum values stay hyphen-free for Prisma.
export const PLAN_LABELS: Record<PlanTier, string> = {
  essentials: "Essentials",
  professional: "Professional",
  enterprise: "Enterprise",
  sovereign: "Assurance-Sovereign",
  mssp: "MSSP-Portfolio",
};

export const CAPABILITY_LABELS: Record<CapabilityKey, string> = {
  "external-posture": "External Posture (Layer 1)",
  "host-assurance": "Host Assurance (Layer 2)",
  "offensive-validation": "Offensive Validation (Layer 3)",
  "dedicated-tenancy": "Dedicated / self-hosted tenancy",
  "service-level-agreement": "Service-level agreement",
  "data-residency": "Data residency",
  "portfolio-management": "Portfolio management",
  "dev-assistant": "Dev-Assistant add-on",
};

/**
 * THE SINGLE SOURCE OF TRUTH: which capabilities each tier includes, as a strict superset ladder.
 * `dev-assistant` is deliberately NOT here -- it is an add-on granted per-client via the `devAssistant`
 * flag, orthogonal to the tier, and handled explicitly in the resolver.
 *
 * Grounding (from the documented service layers): essentials = L1; professional adds L2; enterprise adds
 * the enterprise-grade operational commitments (SLA + data residency); sovereign adds the full L3 offensive
 * validation and sovereign/self-hosted tenancy; mssp adds cross-client portfolio management.
 */
export const PLAN_ENTITLEMENTS: Record<PlanTier, readonly CapabilityKey[]> = {
  essentials: ["external-posture"],
  professional: ["external-posture", "host-assurance"],
  enterprise: ["external-posture", "host-assurance", "service-level-agreement", "data-residency"],
  sovereign: [
    "external-posture",
    "host-assurance",
    "service-level-agreement",
    "data-residency",
    "offensive-validation",
    "dedicated-tenancy",
  ],
  mssp: [
    "external-posture",
    "host-assurance",
    "service-level-agreement",
    "data-residency",
    "offensive-validation",
    "dedicated-tenancy",
    "portfolio-management",
  ],
};

// A live subscription (paying access). `inactive` is not access; `trialing` and `active` are.
export function isSubscriptionLive(status: SubscriptionStatus): boolean {
  return status === "active" || status === "trialing";
}

// Whether a tier's own inclusions cover a capability (ignoring subscription state and the add-on). The
// `dev-assistant` add-on is never covered by a tier -- it is granted separately.
export function planIncludes(plan: PlanTier, capability: CapabilityKey): boolean {
  if (capability === "dev-assistant") return false;
  return PLAN_ENTITLEMENTS[plan].includes(capability);
}

// The tiers whose inclusions cover a capability, in ladder order -- the honest upgrade path for a clean
// `not-entitled` gate (e.g. "available on Enterprise and above"). Empty for the add-on capability.
export function plansOffering(capability: CapabilityKey): PlanTier[] {
  if (capability === "dev-assistant") return [];
  return PLAN_TIERS.filter((t) => PLAN_ENTITLEMENTS[t].includes(capability));
}

// The tier capabilities in display order (the add-on is handled separately, not a tier inclusion).
export const TIER_CAPABILITIES: readonly CapabilityKey[] = [
  "external-posture",
  "host-assurance",
  "service-level-agreement",
  "data-residency",
  "offensive-validation",
  "dedicated-tenancy",
  "portfolio-management",
] as const;

/**
 * The HONEST product-readiness of each capability, kept in the single source of truth so no sales surface
 * (the onboarding capability menu, the Upgrade comparison) can dangle a not-yet-real capability as if it
 * were ready now. This is factual product status, distinct from the plan axis: a capability can be included
 * in a higher tier AND still be "activating" (on the roadmap) -- the menu must say so, never imply it ships
 * today. `roadmap` here mirrors the same honest state the product surfaces render (e.g. Layer 3).
 */
export type CapabilityReadiness = "live" | "host-gated" | "roadmap" | "service-term" | "add-on";

export const CAPABILITY_READINESS: Record<CapabilityKey, CapabilityReadiness> = {
  "external-posture": "live",
  "host-assurance": "host-gated",
  "offensive-validation": "roadmap",
  "dedicated-tenancy": "service-term",
  "service-level-agreement": "service-term",
  "data-residency": "service-term",
  "portfolio-management": "live",
  "dev-assistant": "add-on",
};

// Plain, factual readiness phrasing -- neutral, never a pressure line.
export const READINESS_NOTE: Record<CapabilityReadiness, string> = {
  live: "available now",
  "host-gated": "available once the host agent is enrolled",
  roadmap: "activating (on the roadmap)",
  "service-term": "delivered as a service term",
  "add-on": "available as an add-on",
};

// The ladder position of a tier (higher index = higher tier).
export function tierRank(plan: PlanTier): number {
  return PLAN_TIERS.indexOf(plan);
}

// The tiers strictly above the given plan, in ladder order.
export function higherTiers(plan: PlanTier): PlanTier[] {
  return PLAN_TIERS.filter((t) => tierRank(t) > tierRank(plan));
}

/**
 * The honest "what a higher tier adds" menu, computed from the one source of truth: each tier capability the
 * given plan does NOT include, paired with the lowest tier that offers it and its factual readiness. A null
 * plan (no plan set) treats everything as an upsell. Ordered by TIER_CAPABILITIES. Used by the onboarding
 * "what you're missing" secondary menu and the Upgrade comparison -- factual options, never FOMO.
 */
export function upsellCapabilities(
  plan: PlanTier | null
): { capability: CapabilityKey; tier: PlanTier; readiness: CapabilityReadiness }[] {
  const rank = plan ? tierRank(plan) : -1;
  const out: { capability: CapabilityKey; tier: PlanTier; readiness: CapabilityReadiness }[] = [];
  for (const cap of TIER_CAPABILITIES) {
    const lowest = plansOffering(cap)[0];
    if (lowest && tierRank(lowest) > rank) {
      out.push({ capability: cap, tier: lowest, readiness: CAPABILITY_READINESS[cap] });
    }
  }
  return out;
}

/**
 * The subject an entitlement question is asked about. A discriminated union so the fabricated state is
 * unrepresentable:
 *  - `owner-ungated` carries NO plan. It is the Korrith owner/estate: ungated by construction, resolved
 *    before any plan is consulted. It is not "plan = highest".
 *  - `plan` carries the client's plan (or null = no plan set yet), its subscription status, and the add-on
 *    flag. This is the only variant a client scope produces.
 */
export type EntitlementSubject =
  | { kind: "owner-ungated" }
  | {
      kind: "plan";
      plan: PlanTier | null;
      subscriptionStatus: SubscriptionStatus;
      devAssistant: boolean;
    };

/**
 * The honest, closed result of an entitlement question. There is deliberately NO "unavailable" state here
 * (that is a separate producer concern -- see the module header):
 *  - `ungated`             -- the owner/estate, by construction; no plan was consulted.
 *  - `entitled`            -- a live plan (or add-on) grants it.
 *  - `subscription-inactive` -- the plan WOULD grant it, but the subscription is not live (unpaid).
 *  - `not-entitled`        -- a clean plan boundary. `reason` distinguishes "needs a higher tier" from
 *                             "needs the add-on"; `availableOn` is the honest upgrade path (empty for the
 *                             add-on).
 */
export type EntitlementResult =
  | { state: "ungated" }
  | { state: "entitled" }
  | { state: "subscription-inactive"; plan: PlanTier }
  | { state: "not-entitled"; reason: "higher-plan" | "add-on"; availableOn: PlanTier[] };

/**
 * The resolver. Pure and synchronous. The ONLY place an entitlement decision is made.
 *
 * Order is load-bearing and must not be reordered:
 *  1. owner-ungated -> ungated, ALWAYS, before any plan logic. Even if every plan's inclusions were emptied,
 *     the owner/estate stays ungated. This is the "ungated by construction" guarantee.
 *  2. the add-on capability -> granted iff the add-on flag is set AND the subscription is live.
 *  3. plan membership -> a capability not in the plan is `not-entitled` regardless of payment (the plan
 *     boundary wins: paying more of the wrong tier does not unlock it).
 *  4. subscription state -> in-plan but not live reads `subscription-inactive`, not entitled.
 */
export function resolveEntitlement(
  subject: EntitlementSubject,
  capability: CapabilityKey
): EntitlementResult {
  // 1. Owner/estate: ungated by construction. No plan is consulted.
  if (subject.kind === "owner-ungated") return { state: "ungated" };

  const live = isSubscriptionLive(subject.subscriptionStatus);

  // 2. The Dev-Assistant add-on: orthogonal to the tier, granted by the per-client flag.
  if (capability === "dev-assistant") {
    if (!subject.devAssistant) {
      return { state: "not-entitled", reason: "add-on", availableOn: [] };
    }
    if (!live) return { state: "subscription-inactive", plan: subject.plan ?? "essentials" };
    return { state: "entitled" };
  }

  // 3. Plan membership. No plan set, or the tier does not include it -> a clean, honest gate.
  if (subject.plan === null || !planIncludes(subject.plan, capability)) {
    return { state: "not-entitled", reason: "higher-plan", availableOn: plansOffering(capability) };
  }

  // 4. In the plan, but is the subscription live?
  if (!live) return { state: "subscription-inactive", plan: subject.plan };

  return { state: "entitled" };
}

// Convenience boolean: is the capability actively granted right now (entitled or ungated)? Callers that need
// to distinguish WHY it is not granted (upgrade path vs unpaid) read resolveEntitlement directly.
export function isEntitled(subject: EntitlementSubject, capability: CapabilityKey): boolean {
  const r = resolveEntitlement(subject, capability);
  return r.state === "entitled" || r.state === "ungated";
}

// The one canonical constructor for the ungated subject. Using this (rather than an object literal) keeps
// the ungated state produced in one place.
export function ownerUngatedSubject(): EntitlementSubject {
  return { kind: "owner-ungated" };
}

// The plan-subject constructor from a client's loaded entitlement fields.
export function planSubject(fields: {
  plan: PlanTier | null;
  subscriptionStatus: SubscriptionStatus;
  devAssistant: boolean;
}): EntitlementSubject {
  return {
    kind: "plan",
    plan: fields.plan,
    subscriptionStatus: fields.subscriptionStatus,
    devAssistant: fields.devAssistant,
  };
}

/**
 * Journey review-visibility (data/flag only at this stage; the journey SCREENS come later). The Korrith
 * owner/estate can access the onboarding journey for REVIEW at any time; a real client never gets it that
 * way -- for a client it only ever fires as the gated first-run. Modelled here as a pure predicate over the
 * subject: exactly the ungated (owner/estate) subject may review. Nothing renders the journey yet.
 */
export function canReviewJourney(subject: EntitlementSubject): boolean {
  return subject.kind === "owner-ungated";
}

/**
 * The policy that maps an authenticated context to a subject -- the ONE place owner/estate exemption is
 * decided, so it cannot be accidentally removed elsewhere. Two independent exemptions, either sufficient:
 *  - the owner ROLE is ungated in ANY scope (so the owner reviewing a client is never gated), and
 *  - the estate SCOPE is ungated for any role (the operator's own infrastructure has no plan).
 * Only a non-owner viewing a CLIENT scope produces a plan-subject gated by that client's plan. `clientPlan`
 * is required in that case; passing null there is treated as a no-plan client (honest pre-subscription).
 */
export function subjectFor(
  role: "owner" | "admin" | "member",
  scopeKind: "estate" | "client",
  clientPlan: {
    plan: PlanTier | null;
    subscriptionStatus: SubscriptionStatus;
    devAssistant: boolean;
  } | null
): EntitlementSubject {
  if (role === "owner") return ownerUngatedSubject();
  if (scopeKind === "estate") return ownerUngatedSubject();
  return planSubject(
    clientPlan ?? { plan: null, subscriptionStatus: "inactive", devAssistant: false }
  );
}
