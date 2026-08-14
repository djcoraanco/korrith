/*
 * Entitlement model: the pure resolver, the honest states, and -- the regression lock -- the owner/estate
 * short-circuit ORDER in the enforcement bridge.
 *
 * PROVENANCE: written for the entitlement model (Stages 1-3) and hardened after the prod /dashboard exception
 * (digest 1045819427), whose root cause was resolveJourneyGate()/currentUpgradeAffordance() awaiting
 * getActiveScope() BEFORE the owner exemption, so a throwing scope resolution skipped the exemption. The
 * ordering-lock section below fails if that ordering is ever reintroduced.
 *
 * Harness: `npx tsx test/entitlements.test.mts` (the gate globs test/*.test.mts).
 */
import type { Tenant } from "@/lib/tenant";
import type { ActiveScope } from "@/lib/profile";
import { prisma } from "@/lib/prisma";
import {
  resolveEntitlement,
  isEntitled,
  planSubject,
  ownerUngatedSubject,
  canReviewJourney,
  upsellCapabilities,
  CAPABILITY_READINESS,
  PLAN_ENTITLEMENTS,
  TIER_CAPABILITIES,
  type CapabilityKey,
  type EntitlementSubject,
} from "@/lib/entitlements";
import { resolveJourneyGate, currentUpgradeAffordance, currentSubject } from "@/lib/entitlement-context";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const ALL_CAPS: CapabilityKey[] = [...TIER_CAPABILITIES, "dev-assistant"];

async function main() {
  // ===== PURE RESOLVER: honest states =====

  // Owner is ungated BY CONSTRUCTION -- it beats an empty/absent plan and every capability, including ones
  // no plan grants. This is not "plan = highest".
  const owner = ownerUngatedSubject();
  for (const cap of ALL_CAPS) {
    assert(resolveEntitlement(owner, cap).state === "ungated", `owner is ungated for ${cap} (beats any plan, by construction)`);
  }
  assert(isEntitled(owner, "offensive-validation"), "owner isEntitled to a top-tier capability");

  // not-entitled (higher-plan) is DISTINCT from subscription-inactive is DISTINCT from entitled.
  const essentialsActive = planSubject({ plan: "essentials", subscriptionStatus: "active", devAssistant: false });
  const rHigher = resolveEntitlement(essentialsActive, "host-assurance"); // above Essentials
  assert(rHigher.state === "not-entitled" && rHigher.reason === "higher-plan", "a capability above the tier -> not-entitled (higher-plan), a clean gate");
  assert(rHigher.state === "not-entitled" && rHigher.availableOn.includes("professional"), "not-entitled carries the honest upgrade path (availableOn names the tier)");

  const proInactive = planSubject({ plan: "professional", subscriptionStatus: "inactive", devAssistant: false });
  const rInactive = resolveEntitlement(proInactive, "host-assurance"); // in-plan but unpaid
  assert(rInactive.state === "subscription-inactive", "in-plan but not live -> subscription-inactive (unpaid is not access)");
  assert(rHigher.state !== rInactive.state, "not-entitled and subscription-inactive are DISTINCT states (a plan boundary is not an unpaid state)");

  const proActive = planSubject({ plan: "professional", subscriptionStatus: "active", devAssistant: false });
  assert(resolveEntitlement(proActive, "host-assurance").state === "entitled", "in-plan + live -> entitled");

  // The resolver NEVER returns an availability/"unavailable" state -- that is a separate producer concern.
  // not-entitled (plan) and honest-unavailable (producer not wired) must never be conflated.
  const subjectsToScan: EntitlementSubject[] = [owner, essentialsActive, proInactive, proActive, planSubject({ plan: null, subscriptionStatus: "inactive", devAssistant: false })];
  const validStates = new Set(["ungated", "entitled", "subscription-inactive", "not-entitled"]);
  for (const s of subjectsToScan) {
    for (const cap of ALL_CAPS) {
      const st = resolveEntitlement(s, cap).state;
      assert(validStates.has(st), `resolveEntitlement only returns honest entitlement states (never 'unavailable'): got ${st}`);
    }
  }

  // A no-plan client is honest-pre-subscription: not-entitled everywhere, never a fabricated inclusion.
  const noPlan = planSubject({ plan: null, subscriptionStatus: "inactive", devAssistant: false });
  assert(resolveEntitlement(noPlan, "external-posture").state === "not-entitled", "a no-plan client is not-entitled (never silently the lowest tier)");

  // The Dev-Assistant add-on is orthogonal to the tier.
  const rAddonOff = resolveEntitlement(proActive, "dev-assistant");
  assert(rAddonOff.state === "not-entitled" && rAddonOff.reason === "add-on", "dev-assistant without the flag -> not-entitled (add-on), distinct from a tier gap");
  const proAddon = planSubject({ plan: "professional", subscriptionStatus: "active", devAssistant: true });
  assert(resolveEntitlement(proAddon, "dev-assistant").state === "entitled", "dev-assistant with the flag + live -> entitled");

  // canReviewJourney: owner/estate ONLY.
  assert(canReviewJourney(owner) === true, "the owner/estate may review the journey");
  assert(canReviewJourney(proActive) === false, "a real client may NOT review the journey (it only fires as the gated first-run)");

  // Readiness is honest: a not-yet-live capability is never dangled as ready in the upsell menu.
  assert(CAPABILITY_READINESS["offensive-validation"] === "roadmap", "Layer 3 offensive-validation is honestly 'roadmap' (activating), never 'live'");
  const upsell = upsellCapabilities("essentials");
  const ov = upsell.find((u) => u.capability === "offensive-validation");
  assert(Boolean(ov) && ov!.readiness === "roadmap", "the upsell menu carries the honest roadmap readiness -- a still-activating capability is never presented as if it ships today");

  // ===== ORDERING LOCK (the exact prod regression, digest 1045819427) =====
  // The owner exemption must return BEFORE getActiveScope is ever awaited. We inject a getScope that throws:
  // if the owner path reaches it, these throw and the test goes red.
  const ownerTenant = async (): Promise<Tenant> => ({ userId: "t-owner", orgId: "t-org", orgName: "T", role: "owner", email: "o@t", name: null });
  const boomScope: (orgId: string) => Promise<ActiveScope> = async () => {
    throw new Error("getActiveScope must NOT be reached for the owner exemption");
  };

  const g = await resolveJourneyGate({ getTenant: ownerTenant, getScope: boomScope });
  assert(g.fire === false && g.reason === "owner-ungated", "resolveJourneyGate: owner short-circuits BEFORE getActiveScope (locks digest 1045819427)");

  const u = await currentUpgradeAffordance({ getTenant: ownerTenant, getScope: boomScope });
  assert(u.show === false, "currentUpgradeAffordance: owner short-circuits BEFORE getActiveScope (runs in the layout on every route)");

  const s = await currentSubject({ getTenant: ownerTenant, getScope: boomScope });
  assert(s.kind === "owner-ungated", "currentSubject: owner short-circuits BEFORE getActiveScope");

  // NOT swallowed: a non-owner still surfaces a real getActiveScope failure. The fix guards by ROLE; it does
  // not catch-and-hide errors (honest-states: a real failure must not masquerade as an exempt/estate state).
  const memberTenant = async (): Promise<Tenant> => ({ userId: "t-mem", orgId: "t-org", orgName: "T", role: "member", email: "m@t", name: null });
  let threw = false;
  try {
    await resolveJourneyGate({ getTenant: memberTenant, getScope: boomScope });
  } catch {
    threw = true;
  }
  assert(threw, "a non-owner still surfaces a real getActiveScope failure (the fix guards by role, it does NOT swallow errors)");

  // ===== REAL-CLIENT PATH (integration, DB) -- the fix did not break the fired journey =====
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const email = "journey-gate-test@example.test";
  await prisma.user.deleteMany({ where: { email } }); // idempotent pre-clean
  const client = await prisma.client.create({
    data: { name: "JourneyGate Test Co", orgId: org.id, plan: "professional", subscriptionStatus: "active", subscriptionActivatedAt: new Date() },
    select: { id: true, name: true },
  });
  const member = await prisma.user.create({ data: { email, role: "member", orgId: org.id }, select: { id: true } });
  try {
    const clientTenant = async (): Promise<Tenant> => ({ userId: member.id, orgId: org.id, orgName: "T", role: "member", email, name: null });
    const clientScope: (orgId: string) => Promise<ActiveScope> = async () => ({ kind: "client", clientId: client.id, clientName: client.name });

    const fired = await resolveJourneyGate({ getTenant: clientTenant, getScope: clientScope });
    assert(fired.fire === true, "real client + active subscription + not onboarded -> the journey FIRES (fix did not break the real path)");

    await prisma.user.update({ where: { id: member.id }, data: { onboardedAt: new Date() } });
    const done = await resolveJourneyGate({ getTenant: clientTenant, getScope: clientScope });
    assert(done.fire === false && done.reason === "already-onboarded", "after onboarding -> the gate no longer fires for this user (the one-shot)");

    await prisma.user.update({ where: { id: member.id }, data: { onboardedAt: null } });
    await prisma.client.update({ where: { id: client.id }, data: { subscriptionStatus: "inactive", subscriptionActivatedAt: null } });
    const inactive = await resolveJourneyGate({ getTenant: clientTenant, getScope: clientScope });
    assert(inactive.fire === false && inactive.reason === "no-active-subscription", "an inactive subscription -> the gate does not fire (not before payment)");

    const up2 = await currentUpgradeAffordance({ getTenant: clientTenant, getScope: clientScope });
    assert(up2.show === true, "a client member sees the Upgrade affordance (client-only)");
  } finally {
    await prisma.user.deleteMany({ where: { email } });
    await prisma.client.delete({ where: { id: client.id } }).catch(() => {});
  }

  await prisma.$disconnect();
  console.log(`\nENTITLEMENTS OK: ${passed} checks passed (pure resolver + ordering lock + real-client path)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
