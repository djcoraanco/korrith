"use server";

import { revalidatePath } from "next/cache";

import { requireOperator, type Tenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { authorizeTakedownSend, recordTakedownSubmission, recordTakedownOutcome, takedownRequestsForScope, type TakedownOutcome } from "@/lib/agents/takedown-request";

/*
 * D6 -- the takedown-request server actions. A takedown SEND is an outbound action in a client's name, so the
 * discipline is enforced here too: every action re-derives the caller's scope and REFUSES a target that is not
 * one of the caller's own takedown candidates (no authorizing an arbitrary target from a spoofed form). Korrith
 * transmits NOTHING; these record the human-authorized lifecycle transitions on the audit trail.
 *
 * Client-login S1: a takedown SEND is an outbound operator action -- requireOperator DENIES a client
 * principal outright (a client runs no outbound action in v1).
 */

export type TakedownActionState = { ok: boolean; message: string } | null;

// Confirm the target is one of the caller's own scoped takedown candidates before recording any transition.
async function targetInScope(t: Tenant, targetRef: string): Promise<boolean> {
  const scope = await getActiveScope(t);
  const wf = await takedownRequestsForScope(t.orgId, scope);
  return wf.requests.some((r) => r.targetRef === targetRef);
}

export async function authorizeTakedownAction(_prev: TakedownActionState, formData: FormData): Promise<TakedownActionState> {
  const t = await requireOperator();
  const targetRef = String(formData.get("targetRef") ?? "").trim();
  const authorizedBy = String(formData.get("authorizedBy") ?? "").trim();
  if (!(await targetInScope(t, targetRef))) return { ok: false, message: "That takedown target is not in your scope." };
  const r = await authorizeTakedownSend(t.orgId, targetRef, { authorizedBy });
  revalidatePath("/adversary-view");
  return { ok: r.ok, message: r.reason };
}

export async function submitTakedownAction(_prev: TakedownActionState, formData: FormData): Promise<TakedownActionState> {
  const t = await requireOperator();
  const targetRef = String(formData.get("targetRef") ?? "").trim();
  const submittedBy = String(formData.get("submittedBy") ?? "").trim();
  if (!(await targetInScope(t, targetRef))) return { ok: false, message: "That takedown target is not in your scope." };
  const r = await recordTakedownSubmission(t.orgId, targetRef, { submittedBy });
  revalidatePath("/adversary-view");
  return { ok: r.ok, message: r.reason };
}

export async function recordTakedownOutcomeAction(_prev: TakedownActionState, formData: FormData): Promise<TakedownActionState> {
  const t = await requireOperator();
  const targetRef = String(formData.get("targetRef") ?? "").trim();
  const outcome = String(formData.get("outcome") ?? "").trim() as TakedownOutcome;
  const confirmationRef = String(formData.get("confirmationRef") ?? "").trim() || null;
  const reason = String(formData.get("reason") ?? "").trim() || null;
  if (!(["acknowledged", "actioned", "rejected", "no-response"] as string[]).includes(outcome)) return { ok: false, message: "Unknown outcome." };
  if (!(await targetInScope(t, targetRef))) return { ok: false, message: "That takedown target is not in your scope." };
  const r = await recordTakedownOutcome(t.orgId, targetRef, { outcome, confirmationRef, reason });
  revalidatePath("/adversary-view");
  return { ok: r.ok, message: r.reason };
}
