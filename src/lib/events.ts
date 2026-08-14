import type { Prisma, Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";

/*
 * The unified event layer. Every agent and every meaningful signal writes here
 * through one ingest function, so the whole platform reads from one normalized
 * store. Org scoped. This store feeds Argus and, later, cross-client
 * intelligence.
 */

export type EventInput = {
  orgId: string;
  source: string; // the agent or subsystem, for example "cert-watch"
  type: string; // for example "tls.checked"
  severity?: Severity;
  entityType: string; // for example "site", "domain", "platform"
  entityId: string;
  payload?: Prisma.InputJsonValue;
};

// The single ingest path. Every agent calls this.
export async function recordEvent(input: EventInput) {
  return prisma.event.create({
    data: {
      orgId: input.orgId,
      source: input.source,
      type: input.type,
      severity: input.severity ?? "info",
      entityType: input.entityType,
      entityId: input.entityId,
      payload: input.payload ?? {},
    },
  });
}

export async function recentEventsForEntity(
  orgId: string,
  entityType: string,
  entityId: string,
  limit = 20
) {
  return prisma.event.findMany({
    where: { orgId, entityType, entityId },
    orderBy: { createdAt: "desc" },
    take: limit,
  });
}

export async function recentEvents(orgId: string, limit = 50) {
  return prisma.event.findMany({
    where: { orgId },
    orderBy: { createdAt: "desc" },
    take: limit,
  });
}
