"use server";

import { revalidatePath } from "next/cache";

import { requireOperator } from "@/lib/tenant";
import { setAgentEnabled, createCustomAgent, deleteCustomAgent, ProtectedAgentError } from "@/lib/agents/control";

/*
 * Agents console actions. Toggle an agent's enabled state (persisted on the
 * spine) and build a new custom agent (persisted as a real AgentDefinition with
 * a harmless heartbeat executor). Both actions are org scoped and audited by the
 * underlying control functions.
 *
 * Client-login S3d: OPERATOR-ONLY (requireOperator). Agents are ORG infrastructure; the /agents page
 * is operator-only, but the actions were requireTenant, so a client could toggle/delete/build org
 * agents (e.g. disable vuln-scan, create a rogue agent). requireOperator denies a client.
 */

function revalidateAgentSurfaces() {
  revalidatePath("/agents");
  revalidatePath("/dashboard");
}

export async function toggleAgentAction(formData: FormData) {
  const t = await requireOperator();
  const agentId = String(formData.get("agentId") ?? "");
  const enabled = String(formData.get("enabled") ?? "") === "true";
  if (!agentId) return;
  await setAgentEnabled(t.orgId, agentId, enabled, t.userId);
  revalidateAgentSurfaces();
}

export type DeleteAgentState = { ok: boolean; message?: string } | null;

// Delete a custom agent. Builtin protection is enforced in deleteCustomAgent
// (server-side), so a forged request targeting a builtin is refused here too.
export async function deleteAgentAction(_prev: DeleteAgentState, formData: FormData): Promise<DeleteAgentState> {
  const t = await requireOperator();
  const agentId = String(formData.get("agentId") ?? "");
  if (!agentId) return { ok: false, message: "missing agent id" };
  try {
    await deleteCustomAgent(t.orgId, agentId, t.userId);
  } catch (e) {
    if (e instanceof ProtectedAgentError) return { ok: false, message: "this agent cannot be deleted" };
    return { ok: false, message: "delete failed; try again" };
  }
  revalidateAgentSurfaces();
  return { ok: true };
}

export type BuildAgentState = { ok: boolean; error?: string; createdId?: string };

export async function buildAgentAction(
  _prev: BuildAgentState,
  formData: FormData
): Promise<BuildAgentState> {
  const t = await requireOperator();
  const name = String(formData.get("name") ?? "").trim();
  const description = String(formData.get("description") ?? "").trim();
  const target = String(formData.get("target") ?? "").trim();
  const cadenceRaw = String(formData.get("cadenceMinutes") ?? "").trim();

  if (!name) return { ok: false, error: "Give the agent a name." };
  const cadenceMinutes = Number(cadenceRaw);
  if (!Number.isFinite(cadenceMinutes) || cadenceMinutes < 5) {
    return { ok: false, error: "Cadence must be a number of minutes, at least 5." };
  }

  const createdId = await createCustomAgent(t.orgId, {
    name,
    description: description || null,
    target: target || null,
    cadenceMinutes,
    createdBy: t.userId,
  });
  revalidateAgentSurfaces();
  return { ok: true, createdId };
}
