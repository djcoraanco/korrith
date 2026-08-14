/*
 * Agent base abstraction. Every capability is an agent on the spine. An agent
 * reads what it needs for one org, writes to the unified event layer through
 * recordEvent, and optionally raises insights. The job runtime calls run on a
 * cadence; the agent does not know or care how it was scheduled.
 */

export type AgentContext = {
  orgId: string;
};

export type AgentResult = {
  events: number;
  insights: number;
  summary: string;
  // True when the run was skipped because the agent is disabled for the org.
  skipped?: boolean;
};

export interface Agent {
  id: string;
  label: string;
  // One line describing what the agent watches. Shown in the agents console.
  watches?: string;
  // Suggested cadence in minutes; the scheduler may override it.
  cadenceMinutes: number;
  run(ctx: AgentContext): Promise<AgentResult>;
}

// Thrown when an agent id resolves to neither a built-in nor a custom row for
// the org. Lets callers map to a 404 and the all-orgs path treat it as a skip.
export class AgentNotFoundError extends Error {
  constructor(agentId: string) {
    super(`unknown agent: ${agentId}`);
    this.name = "AgentNotFoundError";
  }
}
