import { prisma } from "@/lib/prisma";
import type { Agent, AgentResult } from "@/lib/agents/types";
import { AgentNotFoundError } from "@/lib/agents/types";
import { certWatchAgent } from "@/lib/agents/cert-watch";
import { argusCoreAgent } from "@/lib/agents/argus-core";
import { sitePostureAgent } from "@/lib/agents/site-posture";
import { loadCustomAgent } from "@/lib/agents/custom";
import { runAgentInstance } from "@/lib/agents/run";

/*
 * The agent registry. Built-in agents live in code and are looked up by id. The
 * job runtime runs agents through this module. Custom agents built from the UI
 * are resolved per org from the spine. Each run is org scoped and recorded in
 * the audit log so there is a trail of what ran and what it produced.
 */

export const agents: Record<string, Agent> = {
  [certWatchAgent.id]: certWatchAgent,
  [argusCoreAgent.id]: argusCoreAgent,
  [sitePostureAgent.id]: sitePostureAgent,
};

export function getAgent(id: string): Agent | undefined {
  return agents[id];
}

export function isBuiltinAgent(id: string): boolean {
  return id in agents;
}

// Resolve an agent id to a runnable instance for an org: a built-in, or a custom
// definition stored for that org. Returns null when neither exists.
export async function resolveAgent(agentId: string, orgId: string): Promise<Agent | null> {
  return getAgent(agentId) ?? (await loadCustomAgent(orgId, agentId));
}

// Whether an agent is enabled for an org. Built-ins are enabled by default and
// only an explicit row can disable them; custom agents are enabled per their row.
export async function isAgentEnabled(agentId: string, orgId: string): Promise<boolean> {
  const def = await prisma.agentDefinition.findUnique({
    where: { orgId_agentId: { orgId, agentId } },
  });
  if (def) return def.enabled;
  return isBuiltinAgent(agentId);
}

// Run one agent for one org. Manual runs (run-now from the console) ignore the
// enabled flag; scheduled runs skip a disabled agent. Throws AgentNotFoundError
// when the id resolves to nothing for the org.
export async function runAgentForOrg(
  agentId: string,
  orgId: string,
  opts: { manual?: boolean } = {}
): Promise<AgentResult> {
  const agent = await resolveAgent(agentId, orgId);
  if (!agent) throw new AgentNotFoundError(agentId);

  if (!opts.manual) {
    const enabled = await isAgentEnabled(agentId, orgId);
    if (!enabled) {
      return { events: 0, insights: 0, summary: `skipped: ${agentId} is disabled`, skipped: true };
    }
  }

  return runAgentInstance(agent, orgId);
}

// Run one agent across every org for the scheduled (service-token) path. Orgs
// where the agent is missing or disabled are skipped, not errors.
export async function runAgentForAllOrgs(agentId: string) {
  const orgs = await prisma.org.findMany({ select: { id: true } });
  const results: { orgId: string; events: number; insights: number; skipped?: boolean }[] = [];
  for (const org of orgs) {
    try {
      const r = await runAgentForOrg(agentId, org.id);
      results.push({ orgId: org.id, events: r.events, insights: r.insights, skipped: r.skipped });
    } catch (e) {
      if (e instanceof AgentNotFoundError) {
        results.push({ orgId: org.id, events: 0, insights: 0, skipped: true });
        continue;
      }
      throw e;
    }
  }
  return results;
}
