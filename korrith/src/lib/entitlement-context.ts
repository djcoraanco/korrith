import { requireTenant, type Tenant } from "@/lib/tenant";
import { getActiveScope, type ActiveScope, type ScopePrincipal } from "@/lib/profile";
import { prisma } from "@/lib/prisma";
import {
  subjectFor,
  planSubject,
  ownerUngatedSubject,
  resolveEntitlement,
  PLAN_LABELS,
  type CapabilityKey,
  type EntitlementResult,
  type EntitlementSubject,
  type PlanTier,
} from "@/lib/entitlements";

/**
 * Injectable dependencies. Production callers pass nothing (the real requireTenant/getActiveScope are used).
 * Tests supply their own so the owner/estate short-circuit ORDER is lockable: a getScope that throws proves
 * the owner path returns exempt WITHOUT ever calling it. This locks the prod regression (digest 1045819427)
 * where getActiveScope was awaited BEFORE the owner exemption, so a throwing scope resolution skipped it.
 */
type EntitlementDeps = {
  getTenant?: () => Promise<Tenant>;
  getScope?: (principal: ScopePrincipal) => Promise<ActiveScope>;
};

/**
 * The enforcement-layer bridge: the ONE place the app turns the current request's authenticated context
 * into an entitlement subject, so every capability check resolves from the single source of truth
 * (src/lib/entitlements.ts) rather than a hand-rolled plan check.
 *
 * The owner/estate exemption is enforced HERE, against the real session -- not merely in the pure resolver.
 * When the caller is the owner ROLE (in any scope) or is on the estate SCOPE (any role), we return the
 * owner-ungated subject WITHOUT loading any plan at all: there is no plan read to gate against, so the
 * exemption cannot be defeated by plan data. Only a non-owner viewing a CLIENT loads that client's plan.
 */
export async function currentSubject(deps: EntitlementDeps = {}): Promise<EntitlementSubject> {
  const getTenant = deps.getTenant ?? requireTenant;
  const getScope = deps.getScope ?? getActiveScope;
  const t = await getTenant();
  const role = t.role as "owner" | "admin" | "member";

  // PRINCIPAL-TYPED (client-login S1): a CLIENT principal (clientId set) is ALWAYS gated to its OWN client
  // and can NEVER reach the ungated owner/estate path -- checked BEFORE the owner/estate exemption, so no
  // forged cookie/scope value can make a client ungated. Its scope is its identity, not a selection. This
  // makes "a client can never resolve as owner/estate" structural, not a check after a forgeable value.
  if (t.clientId) {
    const client = await prisma.client.findFirst({
      where: { id: t.clientId, orgId: t.orgId },
      select: { plan: true, subscriptionStatus: true, devAssistant: true },
    });
    return planSubject(client ?? { plan: null, subscriptionStatus: "inactive", devAssistant: false });
  }

  // OWNER exemption FIRST -- role-only, BEFORE any scope/DB read. The owner is ungated by construction, so
  // it never needs its scope resolved; resolving it first (as before) let a failure there skip the exemption.
  if (role === "owner") return ownerUngatedSubject();

  const scope = await getScope(t);
  // ESTATE-scope exemption for a non-owner OPERATOR: safe now that scope has resolved.
  if (scope.kind === "estate") return ownerUngatedSubject();

  // Non-owner OPERATOR viewing a client scope: gate against THAT client's plan fields (honest
  // pre-subscription when the client row is gone or carries no plan).
  const client = await prisma.client.findFirst({
    where: { id: scope.clientId, orgId: t.orgId },
    select: { plan: true, subscriptionStatus: true, devAssistant: true },
  });
  return subjectFor(
    role,
    "client",
    client
      ? { plan: client.plan, subscriptionStatus: client.subscriptionStatus, devAssistant: client.devAssistant }
      : null
  );
}

// The entitlement state for a capability in the current request. A thin convenience over the resolver so a
// surface can gate with one call. Returns the honest four-state EntitlementResult; it NEVER reports whether
// the producer is wired (that stays each producer's own honest-unavailable concern).
export async function capabilityState(capability: CapabilityKey): Promise<EntitlementResult> {
  return resolveEntitlement(await currentSubject(), capability);
}

/**
 * The first-login journey gate (the trigger). It fires ONLY for a real client whose subscription is
 * strictly `active` (paid -- not merely trialing) and who has not yet been through the journey (the per-user
 * onboardedAt is null). The owner/estate is NEVER gated (it returns owner-ungated before any client is read).
 * It reads the exact Stage-1 signals: Client.subscriptionStatus/subscriptionActivatedAt + User.onboardedAt.
 */
export type JourneyGate =
  | { fire: false; reason: "owner-ungated" | "no-active-subscription" | "already-onboarded" }
  | { fire: true; clientId: string; clientName: string; plan: PlanTier | null };

export async function resolveJourneyGate(deps: EntitlementDeps = {}): Promise<JourneyGate> {
  const getTenant = deps.getTenant ?? requireTenant;
  const getScope = deps.getScope ?? getActiveScope;
  const t = await getTenant();
  const role = t.role as "owner" | "admin" | "member";

  // PRINCIPAL-TYPED (client-login S1): a CLIENT principal gates on its OWN client, from the session, before
  // any owner/estate exemption -- so the journey is evaluated on the client's identity, never a cookie.
  if (t.clientId) {
    const client = await prisma.client.findFirst({
      where: { id: t.clientId, orgId: t.orgId },
      select: { name: true, plan: true, subscriptionStatus: true, subscriptionActivatedAt: true },
    });
    if (!client || client.subscriptionStatus !== "active" || !client.subscriptionActivatedAt) {
      return { fire: false, reason: "no-active-subscription" };
    }
    const user = await prisma.user.findUnique({ where: { id: t.userId }, select: { onboardedAt: true } });
    if (user?.onboardedAt) return { fire: false, reason: "already-onboarded" };
    return { fire: true, clientId: t.clientId, clientName: client.name, plan: client.plan };
  }

  // OWNER exemption FIRST -- role-only, BEFORE getActiveScope or any client read. This is the fix for the
  // prod exception (digest 1045819427): the owner is never forced through the client journey, and its
  // exemption no longer depends on scope resolution succeeding.
  if (role === "owner") return { fire: false, reason: "owner-ungated" };

  const scope = await getScope(t);
  // ESTATE-scope exemption for a non-owner OPERATOR: safe now that scope has resolved.
  if (scope.kind === "estate") return { fire: false, reason: "owner-ungated" };

  const client = await prisma.client.findFirst({
    where: { id: scope.clientId, orgId: t.orgId },
    select: { plan: true, subscriptionStatus: true, subscriptionActivatedAt: true },
  });
  // Strictly active + a real activation timestamp. Not before payment; a trial does not trigger it.
  if (!client || client.subscriptionStatus !== "active" || !client.subscriptionActivatedAt) {
    return { fire: false, reason: "no-active-subscription" };
  }

  const user = await prisma.user.findUnique({ where: { id: t.userId }, select: { onboardedAt: true } });
  if (user?.onboardedAt) return { fire: false, reason: "already-onboarded" };

  return { fire: true, clientId: scope.clientId, clientName: scope.clientName, plan: client.plan };
}

/**
 * The sidebar Upgrade affordance. Client-only: it is HIDDEN for the owner/estate (you own the platform, you
 * are not a subscriber upgrading). Plan-aware: it carries the current plan label so the button can read
 * calmly (e.g. "Essentials -- see plans"). A door, computed here; the honest comparison lives at /upgrade.
 */
export type UpgradeAffordance = { show: false } | { show: true; planLabel: string | null };

export async function currentUpgradeAffordance(deps: EntitlementDeps = {}): Promise<UpgradeAffordance> {
  const getTenant = deps.getTenant ?? requireTenant;
  const getScope = deps.getScope ?? getActiveScope;
  const t = await getTenant();
  const role = t.role as "owner" | "admin" | "member";

  // PRINCIPAL-TYPED (client-login S1): a CLIENT principal always sees the Upgrade affordance for its OWN
  // plan, from the session, before any owner/estate exemption.
  if (t.clientId) {
    const client = await prisma.client.findFirst({
      where: { id: t.clientId, orgId: t.orgId },
      select: { plan: true },
    });
    return { show: true, planLabel: client?.plan ? PLAN_LABELS[client.plan] : null };
  }

  // OWNER exemption FIRST -- role-only, BEFORE getActiveScope. This runs in the layout on EVERY dashboard
  // route, so the same ordering bug here would have thrown on every page; the owner short-circuits before
  // any scope/client read.
  if (role === "owner") return { show: false };

  const scope = await getScope(t);
  if (scope.kind === "estate") return { show: false };

  const client = await prisma.client.findFirst({
    where: { id: scope.clientId, orgId: t.orgId },
    select: { plan: true },
  });
  return { show: true, planLabel: client?.plan ? PLAN_LABELS[client.plan] : null };
}
