import type { ActorType, Prisma } from "@prisma/client";

import { prisma } from "@/lib/prisma";

/*
 * Immutable audit log. Records who or what did an action, when, and the before
 * and after state. Separate from the product Version Log. Org scoped. Every
 * entity create and edit, insight status change and initiative decision records
 * one of these. Writes are append only; rows are never updated or deleted.
 */

export type AuditInput = {
  orgId: string;
  actorType: ActorType;
  actorId?: string | null;
  action: string;
  entityType: string;
  entityId: string;
  before?: Prisma.InputJsonValue | null;
  after?: Prisma.InputJsonValue | null;
};

export async function recordAudit(input: AuditInput) {
  return prisma.auditEvent.create({
    data: {
      orgId: input.orgId,
      actorType: input.actorType,
      actorId: input.actorId ?? null,
      action: input.action,
      entityType: input.entityType,
      entityId: input.entityId,
      before: input.before ?? undefined,
      after: input.after ?? undefined,
    },
  });
}

export async function listAuditEvents(orgId: string, limit = 100) {
  return prisma.auditEvent.findMany({
    where: { orgId },
    orderBy: { createdAt: "desc" },
    take: limit,
  });
}

export async function auditForEntity(
  orgId: string,
  entityType: string,
  entityId: string,
  limit = 50
) {
  return prisma.auditEvent.findMany({
    where: { orgId, entityType, entityId },
    orderBy: { createdAt: "desc" },
    take: limit,
  });
}
