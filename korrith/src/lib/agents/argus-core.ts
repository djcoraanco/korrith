import { runArgusInsights } from "@/lib/argus";
import type { Agent, AgentContext, AgentResult } from "@/lib/agents/types";

/*
 * argus-core: the reasoning agent on the spine. It runs an Argus sweep over the
 * org's platform state and persists the ranked insights. With ANTHROPIC_API_KEY
 * set it asks the model; without it, runArgusInsights falls back to running the
 * deterministic scanning agents. Either way the work is real and org scoped.
 */
export const argusCoreAgent: Agent = {
  id: "argus-core",
  label: "argus-core",
  watches: "platform state; ranks risks and drafts initiatives",
  cadenceMinutes: 360,

  async run(ctx: AgentContext): Promise<AgentResult> {
    const created = await runArgusInsights(ctx.orgId, {
      triggeredByType: "system",
      triggeredByLabel: "System (scheduled agent)",
    });
    return {
      events: 0,
      insights: created.length,
      summary: `argus-core produced ${created.length} insights`,
    };
  },
};
