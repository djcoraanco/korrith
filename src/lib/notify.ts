import type { Initiative, Insight } from "@prisma/client";

/*
 * Basic notifications. A human is reached off-screen on a new red insight (high
 * or critical) or a new pending initiative, by Slack webhook or a generic notify
 * webhook. Reads SLACK_WEBHOOK or NOTIFY_WEBHOOK from the environment and skips
 * silently when neither is set. Fail soft: a delivery error never affects the
 * caller.
 */

async function send(text: string, payload: Record<string, unknown>) {
  const slack = process.env.SLACK_WEBHOOK;
  const generic = process.env.NOTIFY_WEBHOOK;
  if (!slack && !generic) return;
  try {
    if (slack) {
      await fetch(slack, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ text }),
        signal: AbortSignal.timeout(4000),
      });
    }
    if (generic) {
      await fetch(generic, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(4000),
      });
    }
  } catch {
    // Delivery is best effort.
  }
}

export async function notifyHighInsight(insight: Insight): Promise<void> {
  if (insight.severity !== "high" && insight.severity !== "critical") return;
  await send(
    `Korrith ${insight.severity.toUpperCase()}: ${insight.title}${insight.recommendation ? `\n${insight.recommendation}` : ""}`,
    {
      kind: "insight",
      severity: insight.severity,
      title: insight.title,
      recommendation: insight.recommendation,
      sourceAgent: insight.sourceAgent,
      entityType: insight.entityType,
      entityId: insight.entityId,
    }
  );
}

export async function notifyPendingInitiative(initiative: Initiative): Promise<void> {
  await send(
    `Korrith approval needed (${initiative.severity}): ${initiative.title}\n${initiative.proposedAction}`,
    {
      kind: "initiative",
      severity: initiative.severity,
      title: initiative.title,
      proposedAction: initiative.proposedAction,
      sourceAgent: initiative.sourceAgent,
    }
  );
}
