import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { prisma } from "@/lib/prisma";
import { UpgradeComparison } from "@/components/journey/upgrade-comparison";
import type { PlanTier } from "@/lib/entitlements";

/*
 * The honest plan comparison — the target of the sidebar Upgrade affordance. Client-facing: it marks the
 * client's current plan and shows what each higher tier genuinely includes, from the one source of truth.
 * The owner/estate does not see the Upgrade button (it owns the platform), but the page renders neutrally if
 * opened directly — an honest catalogue, never an error.
 */
export default async function UpgradePage() {
  const t = await requireTenant();
  const scope = await getActiveScope(t);

  let currentPlan: PlanTier | null = null;
  if (scope.kind === "client") {
    const client = await prisma.client.findFirst({ where: { id: scope.clientId, orgId: t.orgId }, select: { plan: true } });
    currentPlan = client?.plan ?? null;
  }

  return <UpgradeComparison currentPlan={currentPlan} />;
}
