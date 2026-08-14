"use server";

import { revalidatePath } from "next/cache";

import { requireOperator } from "@/lib/tenant";
import { prisma } from "@/lib/prisma";
import { createEnrollmentToken, revokeAgent, createHostAuthorization, revokeHostAuthorization, issueSigningLink, countersignAuthorization, rejectAuthorization, HOST_AGENT_CAPABILITIES } from "@/lib/agents/host-agent";

/*
 * Server actions for the host-agent control plane. The operator drafts a per-client, per-host
 * scope authorization and a secure single-use client signing link is issued (the plaintext token
 * is shown ONCE so the operator can send the link); the client e-signs via the link with no
 * account; the estate reviews and countersigns (active) or rejects. Enrollment is GATED on a
 * current ACTIVE (client-signed AND countersigned) authorization. The operator also issues the
 * one-time enrollment token and can revoke an agent or an authorization. Revoking an authorization
 * revokes every agent under it.
 */

export type TokenState = { ok: boolean; token?: string; expiresAt?: string; reason: string } | null;

export async function createAgentTokenAction(_prev: TokenState, formData: FormData): Promise<TokenState> {
  const t = await requireOperator();
  if (t.role !== "owner" && t.role !== "admin") return { ok: false, reason: "Only an operator can enroll a host agent." };
  const host = String(formData.get("host") ?? "").trim();
  if (!host) return { ok: false, reason: "A host identifier is required." };
  const clientIdRaw = String(formData.get("clientId") ?? "").trim();
  const clientId = clientIdRaw && clientIdRaw !== "estate" ? clientIdRaw : null;
  if (clientId) {
    const client = await prisma.client.findFirst({ where: { id: clientId, orgId: t.orgId }, select: { id: true } });
    if (!client) return { ok: false, reason: "That client was not found." };
  }
  const caps = formData.getAll("capabilities").map((c) => String(c)).filter((c) => (HOST_AGENT_CAPABILITIES as readonly string[]).includes(c));
  if (caps.length === 0) return { ok: false, reason: "Select at least one capability the agent may report." };
  try {
    const { token, expiresAt } = await createEnrollmentToken(t.orgId, { clientId, host, capabilities: caps, createdBy: t.userId });
    revalidatePath("/host-agents");
    return { ok: true, token, expiresAt: expiresAt.toISOString(), reason: "Enrollment token issued. It is shown once and expires shortly." };
  } catch (e) {
    return { ok: false, reason: e instanceof Error ? e.message : "Could not issue the token." };
  }
}

export type RevokeState = { ok: boolean; message: string } | null;

export async function revokeAgentAction(_prev: RevokeState, formData: FormData): Promise<RevokeState> {
  const t = await requireOperator();
  if (t.role !== "owner" && t.role !== "admin") return { ok: false, message: "Only an operator can revoke a host agent." };
  const agentId = String(formData.get("agentId") ?? "");
  const ok = await revokeAgent(t.orgId, agentId, { actorId: t.userId });
  if (!ok) return { ok: false, message: "That agent was not found." };
  revalidatePath("/host-agents");
  revalidatePath("/cybersecurity");
  return { ok: true, message: "Agent revoked. Its credential is invalid and its capabilities are roadmap again." };
}

// The draft action returns the single-use client signing TOKEN once; the form builds the link
// (origin + /authorize/<token>) for the operator to send to the client.
export type AuthState = { ok: boolean; reason: string; signToken?: string; signLinkExpiresAt?: string } | null;

// Draft a per-client, per-host scope authorization and issue the client signing link. Operator
// only. The authorization starts in DRAFT (awaiting the client's e-signature); no enrollment is
// possible until the client signs AND the estate countersigns (active). This is the two-party gate.
export async function createAuthorizationAction(_prev: AuthState, formData: FormData): Promise<AuthState> {
  const t = await requireOperator();
  if (t.role !== "owner" && t.role !== "admin") return { ok: false, reason: "Only an operator can draft a scope authorization." };
  const clientId = String(formData.get("clientId") ?? "").trim();
  if (!clientId || clientId === "estate") return { ok: false, reason: "A client is required (the estate is the owned-asset path and needs no authorization)." };
  const client = await prisma.client.findFirst({ where: { id: clientId, orgId: t.orgId }, select: { id: true } });
  if (!client) return { ok: false, reason: "That client was not found." };
  const engagementRef = String(formData.get("engagementRef") ?? "").trim();
  if (!engagementRef) return { ok: false, reason: "A SOW / engagement reference is required." };
  const hosts = String(formData.get("hosts") ?? "").split(/[\s,]+/).map((h) => h.trim()).filter(Boolean);
  if (hosts.length === 0) return { ok: false, reason: "At least one authorized host is required." };
  const capabilities = formData.getAll("capabilities").map((c) => String(c)).filter((c) => (HOST_AGENT_CAPABILITIES as readonly string[]).includes(c));
  if (capabilities.length === 0) return { ok: false, reason: "Select at least one authorized capability." };
  const authorizedBy = String(formData.get("authorizedBy") ?? "").trim();
  if (!authorizedBy) return { ok: false, reason: "The operator signatory (authorized by) is required." };
  const startsAt = new Date(String(formData.get("startsAt") ?? ""));
  const expiresAt = new Date(String(formData.get("expiresAt") ?? ""));
  if (Number.isNaN(startsAt.getTime()) || Number.isNaN(expiresAt.getTime())) return { ok: false, reason: "A valid start and expiry date are required." };
  if (expiresAt.getTime() <= startsAt.getTime()) return { ok: false, reason: "The expiry must be after the start." };
  try {
    const { signToken, signLinkExpiresAt } = await createHostAuthorization(t.orgId, { clientId, engagementRef, hosts, capabilities, authorizedBy, startsAt, expiresAt, createdBy: t.userId });
    revalidatePath("/host-agents");
    return { ok: true, reason: "Authorization drafted. Send the client signing link below; it is single-use and expires. The host stays locked until the client signs and the estate countersigns.", signToken, signLinkExpiresAt: signLinkExpiresAt.toISOString() };
  } catch (e) {
    return { ok: false, reason: e instanceof Error ? e.message : "Could not draft the authorization." };
  }
}

// Re-issue a client signing link (after a rejection or an expired link). Returns a fresh token once.
export async function reissueSignLinkAction(_prev: AuthState, formData: FormData): Promise<AuthState> {
  const t = await requireOperator();
  if (t.role !== "owner" && t.role !== "admin") return { ok: false, reason: "Only an operator can issue a signing link." };
  const authId = String(formData.get("authId") ?? "");
  const res = await issueSigningLink(t.orgId, authId, { actorId: t.userId });
  if (!res.ok) return { ok: false, reason: res.reason };
  revalidatePath("/host-agents");
  return { ok: true, reason: "A new single-use client signing link has been issued. Send it to the client; the prior link is dead.", signToken: res.signToken, signLinkExpiresAt: res.signLinkExpiresAt.toISOString() };
}

// Estate review, countersign: moves a client-signed authorization to active (the gate opens).
export async function countersignAuthorizationAction(_prev: RevokeState, formData: FormData): Promise<RevokeState> {
  const t = await requireOperator();
  if (t.role !== "owner" && t.role !== "admin") return { ok: false, message: "Only an operator can countersign a scope authorization." };
  const authId = String(formData.get("authId") ?? "");
  const countersignedBy = String(formData.get("countersignedBy") ?? "").trim();
  const res = await countersignAuthorization(t.orgId, authId, { countersignedBy });
  if (!res.ok) return { ok: false, message: res.reason };
  revalidatePath("/host-agents");
  revalidatePath("/cybersecurity");
  return { ok: true, message: res.reason };
}

// Estate review, reject: declines a client-signed authorization (enrollment stays locked).
export async function rejectAuthorizationAction(_prev: RevokeState, formData: FormData): Promise<RevokeState> {
  const t = await requireOperator();
  if (t.role !== "owner" && t.role !== "admin") return { ok: false, message: "Only an operator can reject a scope authorization." };
  const authId = String(formData.get("authId") ?? "");
  const reason = String(formData.get("rejectReason") ?? "").trim();
  const res = await rejectAuthorization(t.orgId, authId, { reason, actorId: t.userId });
  if (!res.ok) return { ok: false, message: res.reason };
  revalidatePath("/host-agents");
  return { ok: true, message: res.reason };
}

export async function revokeAuthorizationAction(_prev: RevokeState, formData: FormData): Promise<RevokeState> {
  const t = await requireOperator();
  if (t.role !== "owner" && t.role !== "admin") return { ok: false, message: "Only an operator can revoke a scope authorization." };
  const authId = String(formData.get("authId") ?? "");
  const ok = await revokeHostAuthorization(t.orgId, authId, { actorId: t.userId });
  if (!ok) return { ok: false, message: "That authorization was not found or is already revoked." };
  revalidatePath("/host-agents");
  revalidatePath("/cybersecurity");
  return { ok: true, message: "Authorization revoked. Any agent under it is revoked and its capabilities are roadmap again." };
}
