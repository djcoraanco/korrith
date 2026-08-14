import { canRunActiveTest, type GateInput, type GateDecision } from "@/lib/agents/active-testing";

/*
 * The no-op active-test execution harness. THIS PERFORMS NO OFFENSIVE ACTION. It exists only to
 * prove the execution-boundary gate decides correctly end to end: it asks canRunActiveTest for a
 * target and test type, and reports ALLOWED or DENIED with the reason. It is the contract every
 * later active phase follows: consult the gate FIRST, and act only inside the ALLOWED branch, which
 * here is a no-op. Argus may reason and plan, but only this execution boundary acts and it always
 * consults the gate before doing anything.
 */

export type HarnessResult = { decision: "ALLOWED" | "DENIED"; reason: string; performedAction: false; authorizationId?: string };

// Run the no-op harness for one (target, test type, environment). It calls the gate and returns the
// decision; on ALLOWED it does NOTHING (no active test runs), proving the boundary is wired without
// building any offensive capability.
export async function runNoOpActiveTest(orgId: string, input: GateInput, opts: { now?: Date; actorId?: string | null } = {}): Promise<HarnessResult> {
  const decision: GateDecision = await canRunActiveTest(orgId, input, opts);
  if (decision.allowed) {
    // ALLOWED branch: where a real later phase would act. Phase 1 performs NO action; the boundary
    // contract is proven, not exercised.
    return { decision: "ALLOWED", reason: decision.reason, performedAction: false, authorizationId: decision.authorizationId };
  }
  return { decision: "DENIED", reason: decision.reason, performedAction: false };
}
