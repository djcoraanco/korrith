import { redirect } from "next/navigation";

import { requireTenant } from "@/lib/tenant";
import { prisma } from "@/lib/prisma";
import { currentSubject, resolveJourneyGate } from "@/lib/entitlement-context";
import { canReviewJourney, PLAN_TIERS, type PlanTier } from "@/lib/entitlements";
import { buildJourneyModel } from "@/lib/journey";
import { journeySteps } from "@/components/journey/journey-steps";
import { JourneyWalkthrough } from "@/components/journey/journey-walkthrough";

/*
 * The first-login onboarding journey. Two entry paths, one honest surface:
 *  - ESTATE REVIEW: the owner/estate opens it from the sidebar to inspect that it is clean. Read-only, with
 *    a tier switcher (?plan=), previewed against a representative client's REAL findings. Never records
 *    anything, never gates.
 *  - REAL CLIENT FIRST-RUN: reached via the dashboard gate (subscription active + not yet onboarded). Shows
 *    the client's own plan and real findings. If this is not a valid gate state, fall back to the dashboard.
 */
export default async function JourneyPage({
  searchParams,
}: {
  searchParams: Promise<{ plan?: string; client?: string; step?: string }>;
}) {
  const t = await requireTenant();
  const subject = await currentSubject();
  const sp = await searchParams;

  // The paged shell's initial step. View-state only (used so the review tier switcher preserves position);
  // it does NOT touch the model/data logic. Clamped in the shell.
  const initialStep = Number.isFinite(Number(sp.step)) ? Math.max(0, Math.trunc(Number(sp.step))) : 0;

  // Estate review/preview mode.
  if (canReviewJourney(subject)) {
    const plan = (PLAN_TIERS as readonly string[]).includes(sp.plan ?? "")
      ? (sp.plan as PlanTier)
      : "professional";
    const client = sp.client
      ? await prisma.client.findFirst({ where: { id: sp.client, orgId: t.orgId }, select: { id: true, name: true } })
      : await prisma.client.findFirst({ where: { orgId: t.orgId }, orderBy: { name: "asc" }, select: { id: true, name: true } });
    const model = client ? await buildJourneyModel(t.orgId, client.id, client.name, plan) : null;
    return <JourneyWalkthrough steps={journeySteps(model, true, plan)} review plan={plan} initialStep={initialStep} />;
  }

  // Real client first-run: only a valid, fired gate state may render the journey.
  const gate = await resolveJourneyGate();
  if (!gate.fire) redirect("/dashboard");
  const model = await buildJourneyModel(t.orgId, gate.clientId, gate.clientName, gate.plan);
  return <JourneyWalkthrough steps={journeySteps(model, false, gate.plan)} review={false} plan={gate.plan} initialStep={initialStep} />;
}
