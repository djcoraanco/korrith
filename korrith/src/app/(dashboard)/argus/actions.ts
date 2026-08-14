"use server";

import { revalidatePath } from "next/cache";

import { requireOperator } from "@/lib/tenant";
import { prisma } from "@/lib/prisma";
import { transitionInsight } from "@/lib/insights";
import { createInitiative, decideInitiative } from "@/lib/initiatives";

/*
 * Insights inbox and approvals inbox actions. The human half of the loop:
 * acknowledge and resolve findings, propose a fix as an initiative, and approve
 * or dismiss it. Every transition is audited by the underlying lifecycle
 * functions. Org scoped.
 *
 * Client-login S3d: OPERATOR-ONLY (requireOperator). These load/mutate an insight or initiative by
 * (orgId, id); the /argus + /approvals pages are already operator-only, but the ACTIONS were
 * requireTenant, so a client principal could POST directly and acknowledge/resolve/approve ANOTHER
 * client's finding by id. requireOperator denies a client (the operator drives the insight/initiative
 * lifecycle for the client; a client never does).
 */

function revalidateInsightSurfaces() {
  revalidatePath("/argus");
  revalidatePath("/dashboard");
  revalidatePath("/clients", "layout");
  revalidatePath("/websites", "layout");
}

export async function acknowledgeInsightAction(formData: FormData) {
  const t = await requireOperator();
  await transitionInsight(t.orgId, String(formData.get("id")), "acknowledged", {
    actorType: "user",
    actorId: t.userId,
  });
  revalidateInsightSurfaces();
}

export async function resolveInsightAction(formData: FormData) {
  const t = await requireOperator();
  await transitionInsight(t.orgId, String(formData.get("id")), "resolved", {
    actorType: "user",
    actorId: t.userId,
  });
  revalidateInsightSurfaces();
}

export async function proposeInitiativeAction(formData: FormData) {
  const t = await requireOperator();
  const insightId = String(formData.get("insightId"));
  const insight = await prisma.insight.findFirst({ where: { id: insightId, orgId: t.orgId } });
  if (!insight) return;
  await createInitiative({
    orgId: t.orgId,
    title: `Address: ${insight.title}`,
    proposedAction: insight.recommendation ?? "Review and remediate this finding.",
    insightId: insight.id,
    actorType: "user",
    actorId: t.userId,
  });
  revalidateInsightSurfaces();
}

export async function approveInitiativeAction(formData: FormData) {
  const t = await requireOperator();
  await decideInitiative(t.orgId, String(formData.get("id")), "approved", t.email || t.userId, {
    actorType: "user",
    actorId: t.userId,
  });
  revalidatePath("/argus");
  revalidatePath("/approvals");
}

export async function dismissInitiativeAction(formData: FormData) {
  const t = await requireOperator();
  await decideInitiative(t.orgId, String(formData.get("id")), "dismissed", t.email || t.userId, {
    actorType: "user",
    actorId: t.userId,
  });
  revalidatePath("/argus");
  revalidatePath("/approvals");
}
