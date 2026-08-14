"use server";

import { redirect } from "next/navigation";

import { requireTenant } from "@/lib/tenant";
import { prisma } from "@/lib/prisma";
import { resolveJourneyGate } from "@/lib/entitlement-context";

/*
 * Complete the first-login journey: record the per-user onboarded marker so the gate never fires for this
 * user again, then return to the dashboard.
 *
 * It records completion ONLY when the journey gate would genuinely fire for this request (a real client, an
 * active subscription, not yet onboarded). In estate review/preview mode the gate does not fire, so this is
 * inert -- the owner/estate is never marked onboarded and is never gated regardless. Reuses the ONE gate
 * (resolveJourneyGate) rather than re-deriving the condition.
 */
export async function completeJourneyAction() {
  const t = await requireTenant();
  const gate = await resolveJourneyGate();
  if (gate.fire) {
    await prisma.user.update({ where: { id: t.userId }, data: { onboardedAt: new Date() } });
  }
  redirect("/dashboard");
}
