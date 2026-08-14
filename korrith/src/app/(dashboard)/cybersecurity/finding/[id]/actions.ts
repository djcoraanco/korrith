"use server";

import { revalidatePath } from "next/cache";

import { requireTenant } from "@/lib/tenant";
import { validateFinding } from "@/lib/agents/safe-validation";
import { retestFinding } from "@/lib/agents/remediation-retest";

/*
 * Operator action: run a SAFE, gated, non-destructive validation probe for one finding. It calls
 * the Phase 1 gate first (canRunActiveTest) and probes ONLY on ALLOWED; on DENIED it reports the
 * refusal and does nothing. Owned-staging-first: the operator declares the target's environment
 * (default staging). It never exploits, disrupts, or attempts credentials.
 */
export type ValidateState = { ok: boolean; message: string } | null;

export async function validateFindingAction(_prev: ValidateState, formData: FormData): Promise<ValidateState> {
  const t = await requireTenant();
  if (t.role !== "owner" && t.role !== "admin") return { ok: false, message: "Only an operator can run a validation probe." };
  const insightId = String(formData.get("insightId") ?? "");
  const environment = String(formData.get("environment") ?? "staging") === "production" ? "production" : "staging";
  const res = await validateFinding(t.orgId, insightId, { environment, actorId: t.userId });
  revalidatePath(`/cybersecurity/finding/${insightId}`);
  revalidatePath("/active-testing");
  if (!res.ran) return { ok: false, message: `Denied by the gate: ${res.reason}. Nothing ran.` };
  return res.confirmed
    ? { ok: true, message: `Confirmed live: ${res.observation}` }
    : { ok: true, message: `Probe ran but could not confirm: ${res.observation}. The finding stays detected, not validated.` };
}

/*
 * Operator action: retest ONE finding on demand instead of waiting for the next sweep. It re-runs the
 * SAME real check now; a Layer 1/2 finding closes ONLY on a genuine clean re-scan (verifying scan as
 * evidence) and otherwise reports still-present. A Layer 3 proven finding is re-validated through the
 * gate and the governor (denied without authorization), never closed by a passive retest. Nothing
 * closes on the request itself.
 */
export type RetestState = { ok: boolean; message: string } | null;

export async function retestFindingAction(_prev: RetestState, formData: FormData): Promise<RetestState> {
  const t = await requireTenant();
  if (t.role !== "owner" && t.role !== "admin") return { ok: false, message: "Only an operator can retest a finding." };
  const insightId = String(formData.get("insightId") ?? "");
  const environment = String(formData.get("environment") ?? "staging") === "production" ? "production" : "staging";
  const res = await retestFinding(t.orgId, insightId, { environment, actorId: t.userId });
  revalidatePath(`/cybersecurity/finding/${insightId}`);
  if (!res.ran) {
    if (res.status === "denied") return { ok: false, message: `Denied by the gate: ${res.reason}` };
    return { ok: false, message: res.reason };
  }
  if (res.outcome === "closed") return { ok: true, message: res.reason };
  return { ok: true, message: res.reason };
}
