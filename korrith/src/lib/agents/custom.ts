import { prisma } from "@/lib/prisma";
import { recordEvent } from "@/lib/events";
import type { Agent } from "@/lib/agents/types";

/*
 * Custom agents built from the UI. They have no logic yet, so their executor is
 * a harmless heartbeat: it emits a single agent.heartbeat event onto the spine
 * each run and changes nothing else. This makes the register, schedule and run
 * loop fully real while the agent does no harm until its logic is implemented.
 */
export async function loadCustomAgent(orgId: string, agentId: string): Promise<Agent | null> {
  const def = await prisma.agentDefinition.findUnique({
    where: { orgId_agentId: { orgId, agentId } },
  });
  if (!def || def.kind !== "custom") return null;

  return {
    id: def.agentId,
    label: def.name,
    watches: def.target ?? def.description ?? "not specified",
    cadenceMinutes: def.cadenceMinutes,
    async run({ orgId: runOrgId }) {
      await recordEvent({
        orgId: runOrgId,
        source: def.agentId,
        type: "agent.heartbeat",
        severity: "info",
        entityType: "agent",
        entityId: def.agentId,
        payload: { kind: "heartbeat", name: def.name, target: def.target ?? null },
      });
      return { events: 1, insights: 0, summary: `${def.name} heartbeat` };
    },
  };
}
