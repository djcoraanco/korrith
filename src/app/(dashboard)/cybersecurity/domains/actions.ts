"use server";

import { revalidatePath } from "next/cache";

import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { prisma } from "@/lib/prisma";
import { runDomainVerification, approveAdditionalRoot, type VerificationMethod } from "@/lib/domain-verify";

/*
 * Server actions behind the domain authorization gate. Every action is scoped to
 * the caller's org, and a client profile may only act on its own domains. The
 * verify action runs the real live check; it never reports a pass the backend did
 * not confirm.
 */

export type VerifyState = { ok: boolean; status?: string; reason: string } | null;

// Resolve a domain the caller is allowed to act on: it must belong to the org,
// and under a client profile it must belong to that client.
async function authorizedDomain(domainId: string) {
  const t = await requireTenant();
  const scope = await getActiveScope(t.orgId);
  const domain = await prisma.domain.findFirst({
    where: { id: domainId, orgId: t.orgId },
    include: { site: { select: { clientId: true } } },
  });
  if (!domain) return { t, scope, domain: null as null };
  if (scope.kind === "client" && domain.site.clientId !== scope.clientId) {
    return { t, scope, domain: null as null };
  }
  return { t, scope, domain };
}

export async function verifyDomainAction(_prev: VerifyState, formData: FormData): Promise<VerifyState> {
  const domainId = String(formData.get("domainId") ?? "");
  const method = (String(formData.get("method") ?? "dns-txt") === "file" ? "file" : "dns-txt") as VerificationMethod;
  const { t, domain } = await authorizedDomain(domainId);
  if (!domain) return { ok: false, reason: "That domain was not found." };
  try {
    const result = await runDomainVerification(t.orgId, domain.id, method, { actorType: "user", actorId: t.userId });
    revalidatePath("/cybersecurity/domains");
    revalidatePath("/cybersecurity");
    return { ok: result.ok, status: result.status, reason: result.ok ? `Verified by ${method === "file" ? "file" : "DNS TXT"} check.` : result.reason };
  } catch (e) {
    return { ok: false, reason: e instanceof Error ? e.message : "Verification could not run." };
  }
}

export type ApproveState = { ok: boolean; message: string } | null;

export async function approveRootAction(_prev: ApproveState, formData: FormData): Promise<ApproveState> {
  const domainId = String(formData.get("domainId") ?? "");
  const t = await requireTenant();
  const scope = await getActiveScope(t.orgId);
  // Only the operator (estate profile) approves additional roots.
  if (scope.kind !== "estate") return { ok: false, message: "Only the operator can approve additional roots." };
  const domain = await prisma.domain.findFirst({ where: { id: domainId, orgId: t.orgId } });
  if (!domain) return { ok: false, message: "That domain was not found." };
  try {
    await approveAdditionalRoot(t.orgId, domain.id, { actorId: t.userId });
    revalidatePath("/cybersecurity/domains");
    return { ok: true, message: "Additional root approved. The owner can now verify it." };
  } catch (e) {
    return { ok: false, message: e instanceof Error ? e.message : "Approval failed." };
  }
}
