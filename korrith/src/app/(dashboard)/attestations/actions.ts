"use server";

import { revalidatePath } from "next/cache";

import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { buildAttestation } from "@/lib/agents/posture-attestation";
import { buildNonExposureAttestation } from "@/lib/agents/non-exposure-attestation";
import { buildRemediationAttestation } from "@/lib/agents/remediation-verification";
import { verifyAttestation, type SharedAttestation } from "@/lib/agents/attestation-verifier";

/*
 * Attestations page actions (SURFACING ONLY). issue* call the EXISTING capability functions (the normal
 * issue operation); verifyPastedAttestation runs the EXISTING verifier (1.2) against a pasted attestation
 * with the ledger cross-check. No capability logic is changed and no score is moved.
 */

export type IssueState = { ok: boolean; message: string } | null;

export async function issuePostureAttestation(_prev: IssueState, _formData: FormData): Promise<IssueState> {
  const t = await requireTenant();
  if (t.role !== "owner" && t.role !== "admin") return { ok: false, message: "Only an operator can issue an attestation." };
  const scope = await getActiveScope(t);
  const att = await buildAttestation(t.orgId, scope);
  revalidatePath("/attestations");
  return { ok: true, message: `Issued ${att.kind} attestation ${att.id.slice(0, 8)} (${att.empty ? "honest-empty: no validated state" : `${att.body.claims.length} claim(s)`}).` };
}

export async function issueNonExposureAttestation(_prev: IssueState, _formData: FormData): Promise<IssueState> {
  const t = await requireTenant();
  if (t.role !== "owner" && t.role !== "admin") return { ok: false, message: "Only an operator can issue an attestation." };
  const scope = await getActiveScope(t);
  const att = await buildNonExposureAttestation(t.orgId, scope);
  revalidatePath("/attestations");
  return { ok: true, message: `Issued non-exposure attestation ${att.id.slice(0, 8)} (${att.empty ? "honest-empty: no tested-absent claims" : `${att.body.claims.length} tested-absent claim(s)`}).` };
}

export async function issueRemediationAttestation(_prev: IssueState, _formData: FormData): Promise<IssueState> {
  const t = await requireTenant();
  if (t.role !== "owner" && t.role !== "admin") return { ok: false, message: "Only an operator can issue an attestation." };
  const scope = await getActiveScope(t);
  const att = await buildRemediationAttestation(t.orgId, scope);
  revalidatePath("/attestations");
  return { ok: true, message: `Issued proof-of-remediation ${att.id.slice(0, 8)} (${att.empty ? "honest-empty: nothing proven-closed" : `${att.body.claims.length} proven-closed claim(s)`}).` };
}

export type VerifyState = { ok: boolean; status?: string; reason?: string; genuine?: boolean; pqStatus?: string; message?: string } | null;

export async function verifyPastedAttestation(_prev: VerifyState, formData: FormData): Promise<VerifyState> {
  await requireTenant();
  const raw = String(formData.get("attestation") ?? "").trim();
  if (!raw) return { ok: false, message: "Paste an attestation JSON to verify." };
  let shared: SharedAttestation;
  try {
    const o = JSON.parse(raw) as Record<string, unknown>;
    if (!o.body || !o.signature || !o.publicKey) throw new Error("missing fields");
    shared = { attestationId: (o.attestationId as string) ?? (o.id as string), kind: o.kind as SharedAttestation["kind"], body: o.body as SharedAttestation["body"], contentHash: o.contentHash as string, signature: o.signature as string, algorithm: o.algorithm as string, postQuantum: Boolean(o.postQuantum), publicKey: o.publicKey as string, publicKeyId: o.publicKeyId as string };
  } catch {
    return { ok: false, message: "That is not a valid attestation JSON (it needs at least body, signature and publicKey)." };
  }
  const r = await verifyAttestation(shared, { ledger: true, context: "in-app verifier" });
  return { ok: true, status: r.status, reason: r.reason, genuine: r.genuine, pqStatus: r.pqStatus };
}
