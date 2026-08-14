import type { ActorType, InitiativeStatus, Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordAudit } from "@/lib/audit";
import { notifyPendingInitiative } from "@/lib/notify";

/*
 * Approvals. Argus proposes an action tied to an insight; a human approves or
 * dismisses. Approving dispatches the action, which moves the initiative through
 * approved to executing to done. The executor is stubbed in phase 1: states
 * transition and every step is logged; n8n dispatch arrives in phase 2. Org
 * scoped, every transition audited.
 */

export type CreateInitiativeInput = {
  orgId: string;
  title: string;
  proposedAction: string;
  rationale?: string | null;
  severity?: Severity;
  sourceAgent?: string | null;
  insightId?: string | null;
  playbookRef?: string | null;
  actorType?: ActorType;
  actorId?: string | null;
  // The real finding ids this remediation resolves (the Argus grounding spine).
  derivedFrom?: string[];
};

export async function createInitiative(input: CreateInitiativeInput) {
  const initiative = await prisma.initiative.create({
    data: {
      orgId: input.orgId,
      title: input.title,
      proposedAction: input.proposedAction,
      rationale: input.rationale ?? null,
      severity: input.severity ?? "medium",
      sourceAgent: input.sourceAgent ?? null,
      insightId: input.insightId ?? null,
      playbookRef: input.playbookRef ?? null,
      derivedFrom: input.derivedFrom ?? [],
      status: "pending",
    },
  });
  await recordAudit({
    orgId: input.orgId,
    actorType: input.actorType ?? "argus",
    actorId: input.actorId ?? null,
    action: "initiative.proposed",
    entityType: "initiative",
    entityId: initiative.id,
    after: { title: initiative.title, severity: initiative.severity, status: initiative.status },
  });

  // A new pending initiative needs a human. Reach them off-screen. Fail soft.
  void notifyPendingInitiative(initiative).catch(() => {});

  return initiative;
}

async function setStatus(
  orgId: string,
  id: string,
  from: InitiativeStatus,
  to: InitiativeStatus,
  actor: { actorType: ActorType; actorId?: string | null },
  extra?: { decidedBy?: string }
) {
  const updated = await prisma.initiative.update({
    where: { id },
    data: {
      status: to,
      ...(extra?.decidedBy ? { decidedBy: extra.decidedBy, decidedAt: new Date() } : {}),
    },
  });
  await recordAudit({
    orgId,
    actorType: actor.actorType,
    actorId: actor.actorId ?? null,
    action: `initiative.${to}`,
    entityType: "initiative",
    entityId: id,
    before: { status: from },
    after: { status: to, ...(extra?.decidedBy ? { decidedBy: extra.decidedBy } : {}) },
  });
  return updated;
}

// Approve: the human says yes. There is no remediation or verification engine
// yet, so approval stops at "approved" and the item stays visible as a tracked
// task awaiting remediation. It is never auto-advanced to executing or done,
// because nothing executes and nothing is verified. Dismiss: the proposal is
// declined. Phase 2 will dispatch approved initiatives through n8n here.
export async function decideInitiative(
  orgId: string,
  id: string,
  decision: "approved" | "dismissed",
  decidedBy: string,
  actor: { actorType: ActorType; actorId?: string | null }
) {
  const current = await prisma.initiative.findFirst({ where: { id, orgId } });
  if (!current || current.status !== "pending") return current ?? null;

  if (decision === "dismissed") {
    return setStatus(orgId, id, "pending", "dismissed", actor, { decidedBy });
  }
  return setStatus(orgId, id, "pending", "approved", actor, { decidedBy });
}

export async function listInitiatives(
  orgId: string,
  statuses?: InitiativeStatus[],
  limit = 100,
  skip = 0
) {
  return prisma.initiative.findMany({
    where: { orgId, ...(statuses ? { status: { in: statuses } } : {}) },
    orderBy: { createdAt: "desc" },
    take: limit,
    skip,
    include: { insight: true },
  });
}

// Total initiatives, optionally by status. Used by the approvals pagination and
// by the "view all (N)" links so the shown count matches what the page lists.
export async function countInitiatives(orgId: string, statuses?: InitiativeStatus[]) {
  return prisma.initiative.count({
    where: { orgId, ...(statuses ? { status: { in: statuses } } : {}) },
  });
}

export async function pendingInitiativeCount(orgId: string) {
  return prisma.initiative.count({ where: { orgId, status: "pending" } });
}

// Initiatives scoped to one client: those raised from insights about the client
// or its sites. Keeps a client Argus view free of estate and other-client items.
async function clientInsightIds(orgId: string, clientId: string, siteIds: string[]): Promise<string[]> {
  const insights = await prisma.insight.findMany({
    where: {
      orgId,
      OR: [
        { entityType: "client", entityId: clientId },
        { entityType: "site", entityId: { in: siteIds.length ? siteIds : ["__none__"] } },
      ],
    },
    select: { id: true },
  });
  return insights.map((i) => i.id);
}

export async function listInitiativesForClient(
  orgId: string,
  clientId: string,
  siteIds: string[],
  statuses?: InitiativeStatus[],
  limit = 100,
  skip = 0
) {
  const insightIds = await clientInsightIds(orgId, clientId, siteIds);
  if (insightIds.length === 0) return [];
  return prisma.initiative.findMany({
    where: { orgId, insightId: { in: insightIds }, ...(statuses ? { status: { in: statuses } } : {}) },
    orderBy: { createdAt: "desc" },
    take: limit,
    skip,
    include: { insight: true },
  });
}

// Scoped initiative count, so the approvals page pagination and counts for a
// client match exactly what the scoped Argus rail shows for that same client.
export async function countInitiativesForClient(orgId: string, clientId: string, siteIds: string[], statuses?: InitiativeStatus[]) {
  const insightIds = await clientInsightIds(orgId, clientId, siteIds);
  if (insightIds.length === 0) return 0;
  return prisma.initiative.count({
    where: { orgId, insightId: { in: insightIds }, ...(statuses ? { status: { in: statuses } } : {}) },
  });
}

export async function pendingInitiativeCountForClient(orgId: string, clientId: string, siteIds: string[]) {
  return countInitiativesForClient(orgId, clientId, siteIds, ["pending"]);
}
