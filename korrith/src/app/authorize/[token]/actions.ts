"use server";

import { headers } from "next/headers";

import { clientSignAuthorization } from "@/lib/agents/host-agent";

/*
 * The public client-signing server action. No login: the secure single-use token in the URL is
 * the credential. The client e-signs with their name and title only; the request metadata (ip,
 * user agent) is captured as e-signature provenance, not as signatory PII. Boundary-safe: a token
 * resolves only to its own authorization, never the estate or another client.
 */
export type SignState = { ok: boolean; reason: string } | null;

export async function signAuthorizationAction(_prev: SignState, formData: FormData): Promise<SignState> {
  const token = String(formData.get("token") ?? "");
  const name = String(formData.get("name") ?? "");
  const title = String(formData.get("title") ?? "");
  const confirmed = formData.get("confirm") != null;
  // The online consent gate: the client must have acknowledged the versioned consent. The version
  // and content hash they saw are submitted and re-checked server-side against the current consent.
  const consentAck = formData.get("consentAck") != null;
  const consentVersion = String(formData.get("consentVersion") ?? "");
  const consentHash = String(formData.get("consentHash") ?? "");
  if (!confirmed) return { ok: false, reason: "Please confirm you are authorized to sign on behalf of your organization." };
  if (!consentAck) return { ok: false, reason: "Please review and acknowledge the authorization consent before signing." };
  const h = await headers();
  const fwd = h.get("x-forwarded-for");
  const ip = fwd ? fwd.split(",")[0]!.trim() : (h.get("x-real-ip") ?? null);
  const userAgent = h.get("user-agent") ?? null;
  const res = await clientSignAuthorization(token, { name, title, consentAck, consentVersion, consentHash, meta: { ip, userAgent } });
  if (!res.ok) return { ok: false, reason: res.reason };
  return { ok: true, reason: "Signed. Your authorization has been recorded and sent to the Korrith team for countersignature." };
}
