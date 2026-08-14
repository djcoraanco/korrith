import { recordAudit } from "@/lib/audit";
import type { Agent, AgentResult } from "@/lib/agents/types";

/*
 * Run one agent instance for one org and record the run in the immutable audit
 * log. Kept separate from the registry so the reasoning layer can run scanning
 * agents without importing the registry (which would form an import cycle).
 */
export async function runAgentInstance(agent: Agent, orgId: string): Promise<AgentResult> {
  const result = await agent.run({ orgId });
  await recordAudit({
    orgId,
    actorType: "system",
    action: "agent.ran",
    entityType: "agent",
    entityId: agent.id,
    after: { events: result.events, insights: result.insights, summary: result.summary },
  });
  return result;
}
