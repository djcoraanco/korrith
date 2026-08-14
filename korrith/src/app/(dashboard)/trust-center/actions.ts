"use server";

import { revalidatePath } from "next/cache";

import { requireOperator } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { prisma } from "@/lib/prisma";
import { buildAttestation } from "@/lib/agents/posture-attestation";

/*
 * Trust Center actions (SURFACING ONLY). issueTrustAttestation calls the EXISTING attestation capability (the
 * normal issue operation) so the holder can assemble a shareable bundle. No capability logic changes, no score
 * moves. The relying-party VERIFY path is on the public /verify route and needs no action here.
 */

export type IssueState = { ok: boolean; message: string } | null;

export async function issueTrustAttestation(_prev: IssueState, _formData: FormData): Promise<IssueState> {
  const t = await requireOperator();
  if (t.role !== "owner" && t.role !== "admin") return { ok: false, message: "Only an operator can issue an attestation." };
  const scope = await getActiveScope(t);
  const att = await buildAttestation(t.orgId, scope);
  revalidatePath("/trust-center");
  return { ok: true, message: `Issued ${att.kind} attestation ${att.id.slice(0, 8)} (${att.empty ? "honest-empty: no validated state" : `${att.body.claims.length} claim(s)`}). The shareable bundle is ready below.` };
}

export type AddLinkState = { ok: boolean; message: string } | null;

// Phase 5.3: record a supply-chain link (persistence only; verification/freshness stay derive-on-read and are
// NOT computed here). internal-client -> a managed Client; external-attestation -> a pasted attestation/bundle
// + pinned key. The chain owner is the active scope (clientId = the client in a client scope; null = estate).
export async function addSupplyChainLink(_prev: AddLinkState, formData: FormData): Promise<AddLinkState> {
  const t = await requireOperator();
  if (t.role !== "owner" && t.role !== "admin") return { ok: false, message: "Only an operator can add a supply-chain link." };
  const scope = await getActiveScope(t);
  const label = String(formData.get("label") ?? "").trim();
  const kind = String(formData.get("kind") ?? "").trim();
  if (!label) return { ok: false, message: "A link needs a label." };
  if (kind !== "internal-client" && kind !== "external-attestation") return { ok: false, message: "Choose a link kind." };

  const clientId = scope.kind === "client" ? scope.clientId : null;

  if (kind === "internal-client") {
    const linkedClientId = String(formData.get("linkedClientId") ?? "").trim();
    if (!linkedClientId) return { ok: false, message: "Select the managed client this link points to." };
    const owned = await prisma.client.findFirst({ where: { id: linkedClientId, orgId: t.orgId }, select: { id: true } });
    if (!owned) return { ok: false, message: "That client is not in this organization." };
    await prisma.supplyChainAssuranceLink.create({ data: { orgId: t.orgId, clientId, label, kind, linkedClientId } });
  } else {
    const raw = String(formData.get("sharedAttestation") ?? "").trim();
    const expectedPublicKeyId = String(formData.get("expectedPublicKeyId") ?? "").trim() || null;
    if (!raw) return { ok: false, message: "Paste the supplier's attestation or bundle JSON." };
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return { ok: false, message: "That is not valid JSON." };
    }
    await prisma.supplyChainAssuranceLink.create({ data: { orgId: t.orgId, clientId, label, kind, sharedAttestation: parsed as object, expectedPublicKeyId } });
  }

  revalidatePath("/trust-center");
  return { ok: true, message: `Added the "${label}" link. Its posture is re-verified on every render (nothing cached).` };
}
