"use server";

import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { revalidatePath } from "next/cache";

import { requireOperator } from "@/lib/tenant";
import { prisma } from "@/lib/prisma";
import { PROFILE_COOKIE } from "@/lib/profile";
import { createInitiative } from "@/lib/initiatives";
import { transitionInsight, reconcileFindings, acceptInsight } from "@/lib/insights";
import { getOrCreateEstateHostAsset } from "@/lib/platform";

/*
 * Open a client's cybersecurity view from the estate roll-up: set the active
 * profile to that client (validated against the org) and route to the page,
 * which then renders the client-scoped layout. Reuses the existing profile cookie
 * so it stays consistent with the top-bar selector.
 */
export async function openClientCyberAction(formData: FormData) {
  const t = await requireOperator();
  const id = String(formData.get("clientId") ?? "");
  const client = await prisma.client.findFirst({ where: { id, orgId: t.orgId }, select: { id: true } });
  if (client) {
    (await cookies()).set(PROFILE_COOKIE, client.id, {
      httpOnly: true,
      sameSite: "lax",
      path: "/",
      maxAge: 60 * 60 * 24 * 365,
    });
  }
  redirect("/cybersecurity");
}

/*
 * Approve a fix from the cybersecurity priority queue. This is approve-and-track,
 * not automated application: it queues the remediation in the Approvals queue as
 * an initiative tied to the source finding, and marks the finding acknowledged
 * (in progress) so the queue reflects that it is being worked. Idempotent: a
 * second click does not stack duplicate approvals. Returns a result for the
 * button so success and any error are surfaced, never a silent no-op.
 */
export type ApproveFixState = { ok: boolean; message: string } | null;

export async function approveFixAction(
  _prev: ApproveFixState,
  formData: FormData
): Promise<ApproveFixState> {
  try {
    const t = await requireOperator();
    const insightId = String(formData.get("insightId") ?? "");
    const insight = await prisma.insight.findFirst({ where: { id: insightId, orgId: t.orgId } });
    if (!insight) return { ok: false, message: "finding not found" };

    // Do not stack duplicate approvals for the same finding.
    const existing = await prisma.initiative.findFirst({
      where: { orgId: t.orgId, insightId: insight.id, status: { in: ["pending", "approved", "executing"] } },
      select: { id: true },
    });
    if (!existing) {
      await createInitiative({
        orgId: t.orgId,
        title: `Address: ${insight.title}`.slice(0, 200),
        proposedAction: insight.recommendation ?? "Review and remediate this finding.",
        severity: insight.severity,
        sourceAgent: insight.sourceAgent,
        insightId: insight.id,
        actorType: "user",
        actorId: t.userId,
      });
    }

    // Track on the finding itself: open -> acknowledged (in progress).
    if (insight.status === "open") {
      await transitionInsight(t.orgId, insight.id, "acknowledged", { actorType: "user", actorId: t.userId });
    }

    revalidatePath("/cybersecurity");
    revalidatePath("/approvals");
    revalidatePath("/argus");
    revalidatePath("/dashboard");
    return { ok: true, message: existing ? "already in approvals" : "tracked in approvals" };
  } catch (e) {
    return { ok: false, message: e instanceof Error ? e.message : "could not queue fix" };
  }
}

/*
 * Accept a finding as a documented risk. Requires a written rationale (the action
 * refuses without one); records the operator and timestamp. Accepted is a distinct
 * state: the finding leaves the open count and tiles but is never deleted or hidden,
 * staying in the accepted-risks view and fully auditable. Returns a result so the
 * button surfaces success or the validation error, never a silent no-op.
 */
export type AcceptRiskState = { ok: boolean; message: string } | null;

export async function acceptRiskAction(
  _prev: AcceptRiskState,
  formData: FormData
): Promise<AcceptRiskState> {
  try {
    const t = await requireOperator();
    const insightId = String(formData.get("insightId") ?? "");
    const rationale = String(formData.get("rationale") ?? "");
    const res = await acceptInsight(t.orgId, insightId, { rationale, actorId: t.userId });
    if (!res.ok) return { ok: false, message: res.error ?? "could not accept the risk" };
    revalidatePath("/cybersecurity");
    revalidatePath(`/cybersecurity/finding/${insightId}`);
    revalidatePath("/argus");
    revalidatePath("/dashboard");
    return { ok: true, message: "risk accepted and documented" };
  } catch (e) {
    return { ok: false, message: e instanceof Error ? e.message : "could not accept the risk" };
  }
}

/*
 * Assign a site's host to the estate VPS directly. IP matching fails when a site
 * is behind a proxy or CDN, so this links the site to the marked estate-host
 * asset by hand. Once assigned, the site's host posture reads from the real
 * estate telemetry and its "host unverifiable / no assigned host" findings are
 * reconciled away, the same outcome as the IP-match path.
 */
export async function assignEstateHostAction(formData: FormData) {
  const t = await requireOperator();
  const siteId = String(formData.get("siteId") ?? "");
  const site = await prisma.site.findFirst({ where: { id: siteId, orgId: t.orgId }, select: { id: true } });
  if (!site) return;
  const asset = await getOrCreateEstateHostAsset(t.orgId);
  await prisma.site.update({ where: { id: site.id }, data: { assetId: asset.id } });
  // Clear the host-unverifiable findings for this now-linked site.
  await reconcileFindings(t.orgId, { estateHostedSiteIds: [site.id] });
  revalidatePath("/cybersecurity");
  revalidatePath("/argus");
  revalidatePath("/dashboard");
}
