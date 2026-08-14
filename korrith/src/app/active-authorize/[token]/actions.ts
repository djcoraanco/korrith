"use server";

import { headers } from "next/headers";

import { clientSignActiveTestAuthorization } from "@/lib/agents/active-testing";

/*
 * The public client-signing server action for active-testing Rules of Engagement. No login: the
 * secure single-use token in the URL is the credential. The client acknowledges the STRONGER
 * active-testing consent (active and potentially disruptive testing) and e-signs with name and
 * title only. Request metadata is captured as provenance, never as signatory PII. Boundary-safe.
 */
export type SignState = { ok: boolean; reason: string } | null;

export async function signActiveAuthorizationAction(_prev: SignState, formData: FormData): Promise<SignState> {
  const token = String(formData.get("token") ?? "");
  const name = String(formData.get("name") ?? "");
  const title = String(formData.get("title") ?? "");
  const confirmed = formData.get("confirm") != null;
  const consentAck = formData.get("consentAck") != null;
  const consentVersion = String(formData.get("consentVersion") ?? "");
  const consentHash = String(formData.get("consentHash") ?? "");
  if (!confirmed) return { ok: false, reason: "Please confirm you are authorized to sign on behalf of your organization." };
  if (!consentAck) return { ok: false, reason: "Please review and acknowledge the active-testing consent before signing." };
  const h = await headers();
  const fwd = h.get("x-forwarded-for");
  const ip = fwd ? fwd.split(",")[0]!.trim() : (h.get("x-real-ip") ?? null);
  const userAgent = h.get("user-agent") ?? null;
  const res = await clientSignActiveTestAuthorization(token, { name, title, consentAck, consentVersion, consentHash, meta: { ip, userAgent } });
  if (!res.ok) return { ok: false, reason: res.reason };
  return { ok: true, reason: "Signed. Your active-testing authorization has been recorded and sent to the Korrith team for countersignature. Nothing runs until it is countersigned and explicitly armed." };
}
