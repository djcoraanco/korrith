"use server";

import { revalidatePath } from "next/cache";

import { requireOperator } from "@/lib/tenant";
import { prisma } from "@/lib/prisma";
import {
  createActiveTestAuthorization,
  issueActiveTestSigningLink,
  countersignActiveTestAuthorization,
  rejectActiveTestAuthorization,
  revokeActiveTestAuthorization,
  armAuthorization,
  disarmAuthorization,
  tripKillSwitch,
  resetKillSwitch,
  ACTIVE_TEST_TYPES,
} from "@/lib/agents/active-testing";

/*
 * Server actions for the Layer 3 active-testing control surface. The operator drafts a Rules of
 * Engagement authorization (client path issues a signing link; the estate owned-asset path is
 * active immediately with the AUP attested), the client e-signs, the estate countersigns, and the
 * operator arms / disarms an active authorization or trips / resets the global kill-switch. Operator
 * only. Off by default and fail-closed; the gate (canRunActiveTest) is the only path to action.
 */
function splitList(v: FormDataEntryValue | null): string[] {
  return String(v ?? "").split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
}
async function operator() {
  const t = await requireOperator();
  return { t, isOp: t.role === "owner" || t.role === "admin" };
}

export type DraftState = { ok: boolean; reason: string; signToken?: string; signLinkExpiresAt?: string } | null;

export async function draftActiveTestAction(_prev: DraftState, formData: FormData): Promise<DraftState> {
  const { t, isOp } = await operator();
  if (!isOp) return { ok: false, reason: "Only an operator can draft an active-testing authorization." };
  const clientIdRaw = String(formData.get("clientId") ?? "").trim();
  const clientId = clientIdRaw && clientIdRaw !== "estate" ? clientIdRaw : null;
  if (clientId) {
    const client = await prisma.client.findFirst({ where: { id: clientId, orgId: t.orgId }, select: { id: true } });
    if (!client) return { ok: false, reason: "That client was not found." };
  }
  const engagementRef = String(formData.get("engagementRef") ?? "").trim();
  if (!engagementRef) return { ok: false, reason: "A SOW / engagement reference is required." };
  const targetHosts = splitList(formData.get("targetHosts"));
  const targetDomains = splitList(formData.get("targetDomains"));
  if (targetHosts.length === 0 && targetDomains.length === 0) return { ok: false, reason: "At least one target host or domain is required." };
  const testTypes = formData.getAll("testTypes").map((c) => String(c)).filter((c) => (ACTIVE_TEST_TYPES as readonly string[]).includes(c));
  if (testTypes.length === 0) return { ok: false, reason: "Select at least one authorized test type." };
  const intensity = String(formData.get("intensity") ?? "standard");
  const environment = String(formData.get("environment") ?? "staging");
  const authorizedBy = String(formData.get("authorizedBy") ?? "").trim();
  if (!authorizedBy) return { ok: false, reason: "The operator signatory (authorized by) is required." };
  const aupProvider = String(formData.get("aupProvider") ?? "").trim();
  const aupAttestedBy = String(formData.get("aupAttestedBy") ?? "").trim();
  if (!aupProvider || !aupAttestedBy) return { ok: false, reason: "The hosting-provider AUP attestation (provider and attestor) is required." };
  if (!(formData.get("aupConfirm") != null)) return { ok: false, reason: "You must attest that the hosting-provider AUP permits this testing." };
  const startsAt = new Date(String(formData.get("startsAt") ?? ""));
  const expiresAt = new Date(String(formData.get("expiresAt") ?? ""));
  if (Number.isNaN(startsAt.getTime()) || Number.isNaN(expiresAt.getTime())) return { ok: false, reason: "A valid window start and expiry are required." };
  if (expiresAt.getTime() <= startsAt.getTime()) return { ok: false, reason: "The window expiry must be after its start." };
  // Adversary emulation (the highest-instability capability) requires an explicit instability
  // acknowledgment recorded on the authorization; the gate refuses it otherwise.
  const wantsEmulation = testTypes.includes("adversary-emulation");
  const instabilityAck = formData.get("instabilityAck") != null;
  if (wantsEmulation && !instabilityAck) return { ok: false, reason: "Adversary emulation requires the instability acknowledgment (it can be disruptive and is staging-only). Acknowledge it to authorize this test type." };
  try {
    const res = await createActiveTestAuthorization(t.orgId, { clientId, engagementRef, targetHosts, targetDomains, testTypes, intensity, environment, startsAt, expiresAt, authorizedBy, aupProvider, aupAttestedBy, instabilityAck, instabilityAckBy: instabilityAck ? authorizedBy : null, createdBy: t.userId });
    revalidatePath("/active-testing");
    if (res.signToken) {
      return { ok: true, reason: "Authorization drafted. Send the client signing link below; the host stays locked until the client e-signs and the estate countersigns, then it must be armed.", signToken: res.signToken, signLinkExpiresAt: res.signLinkExpiresAt?.toISOString() };
    }
    return { ok: true, reason: "Estate owned-asset authorization created and active. It is OFF until you arm it." };
  } catch (e) {
    return { ok: false, reason: e instanceof Error ? e.message : "Could not draft the authorization." };
  }
}

export async function reissueActiveLinkAction(_prev: DraftState, formData: FormData): Promise<DraftState> {
  const { t, isOp } = await operator();
  if (!isOp) return { ok: false, reason: "Only an operator can issue a signing link." };
  const res = await issueActiveTestSigningLink(t.orgId, String(formData.get("authId") ?? ""), { actorId: t.userId });
  if (!res.ok) return { ok: false, reason: res.reason };
  revalidatePath("/active-testing");
  return { ok: true, reason: "A new single-use client signing link has been issued.", signToken: res.signToken, signLinkExpiresAt: res.signLinkExpiresAt.toISOString() };
}

export type ActState = { ok: boolean; message: string } | null;

export async function countersignActiveAction(_prev: ActState, formData: FormData): Promise<ActState> {
  const { t, isOp } = await operator();
  if (!isOp) return { ok: false, message: "Only an operator can countersign." };
  const res = await countersignActiveTestAuthorization(t.orgId, String(formData.get("authId") ?? ""), { countersignedBy: String(formData.get("countersignedBy") ?? "").trim() });
  revalidatePath("/active-testing");
  return { ok: res.ok, message: res.reason };
}

export async function rejectActiveAction(_prev: ActState, formData: FormData): Promise<ActState> {
  const { t, isOp } = await operator();
  if (!isOp) return { ok: false, message: "Only an operator can reject." };
  const res = await rejectActiveTestAuthorization(t.orgId, String(formData.get("authId") ?? ""), { reason: String(formData.get("rejectReason") ?? "").trim(), actorId: t.userId });
  revalidatePath("/active-testing");
  return { ok: res.ok, message: res.reason };
}

export async function revokeActiveAction(_prev: ActState, formData: FormData): Promise<ActState> {
  const { t, isOp } = await operator();
  if (!isOp) return { ok: false, message: "Only an operator can revoke." };
  const ok = await revokeActiveTestAuthorization(t.orgId, String(formData.get("authId") ?? ""), { actorId: t.userId });
  revalidatePath("/active-testing");
  return ok ? { ok: true, message: "Authorization revoked and disarmed." } : { ok: false, message: "That authorization was not found or is already revoked." };
}

export async function armAction(_prev: ActState, formData: FormData): Promise<ActState> {
  const { t, isOp } = await operator();
  if (!isOp) return { ok: false, message: "Only an operator can arm an authorization." };
  const armedBy = String(formData.get("armedBy") ?? "").trim();
  const res = await armAuthorization(t.orgId, String(formData.get("authId") ?? ""), { armedBy, actorId: t.userId });
  revalidatePath("/active-testing");
  return { ok: res.ok, message: res.reason };
}

export async function disarmAction(_prev: ActState, formData: FormData): Promise<ActState> {
  const { t, isOp } = await operator();
  if (!isOp) return { ok: false, message: "Only an operator can disarm." };
  const res = await disarmAuthorization(t.orgId, String(formData.get("authId") ?? ""), { actorId: t.userId });
  revalidatePath("/active-testing");
  return { ok: res.ok, message: res.reason };
}

export async function tripKillSwitchAction(_prev: ActState, formData: FormData): Promise<ActState> {
  const { t, isOp } = await operator();
  if (!isOp) return { ok: false, message: "Only an operator can trip the kill-switch." };
  const res = await tripKillSwitch(t.orgId, { trippedBy: String(formData.get("trippedBy") ?? "").trim(), reason: String(formData.get("reason") ?? "").trim() || undefined, actorId: t.userId });
  revalidatePath("/active-testing");
  return { ok: res.ok, message: res.reason };
}

export async function resetKillSwitchAction(_prev: ActState, formData: FormData): Promise<ActState> {
  const { t, isOp } = await operator();
  if (!isOp) return { ok: false, message: "Only an operator can reset the kill-switch." };
  const res = await resetKillSwitch(t.orgId, { resetBy: String(formData.get("resetBy") ?? "").trim(), actorId: t.userId });
  revalidatePath("/active-testing");
  return { ok: res.ok, message: res.reason };
}
