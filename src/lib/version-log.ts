import { z } from "zod";
import type {
  AuthorType,
  ChangeType,
  LogScope,
  TargetType,
} from "@prisma/client";

import { prisma } from "@/lib/prisma";

/**
 * The Version Log is platform wide. Every module, the API routes used by n8n and
 * agents, and Argus all record entries through this one function. Nothing writes
 * VersionLogEntry rows directly, so the audit trail stays consistent and always
 * org scoped.
 */

export const versionLogLinkSchema = z.object({
  label: z.string().min(1),
  href: z.string().min(1),
});

export const versionLogInputSchema = z.object({
  orgId: z.string().min(1),
  authorType: z.enum(["user", "argus", "automation"]).default("user"),
  authorId: z.string().nullable().optional(),
  authorName: z.string().nullable().optional(),
  scope: z.enum(["platform", "module", "client", "website"]),
  targetType: z.enum(["platform", "module", "client", "website"]),
  targetId: z.string().nullable().optional(),
  targetLabel: z.string().nullable().optional(),
  changeType: z.enum(["major", "minor", "patch"]).default("minor"),
  title: z.string().min(1).max(200),
  description: z.string().max(5000).nullable().optional(),
  links: z.array(versionLogLinkSchema).default([]),
});

export type VersionLogInput = z.input<typeof versionLogInputSchema>;

export async function writeVersionLogEntry(input: VersionLogInput) {
  const data = versionLogInputSchema.parse(input);

  return prisma.versionLogEntry.create({
    data: {
      orgId: data.orgId,
      authorType: data.authorType as AuthorType,
      authorId: data.authorId ?? null,
      authorName: data.authorName ?? null,
      scope: data.scope as LogScope,
      targetType: data.targetType as TargetType,
      targetId: data.targetId ?? null,
      targetLabel: data.targetLabel ?? null,
      changeType: data.changeType as ChangeType,
      title: data.title,
      description: data.description ?? null,
      links: data.links,
    },
  });
}

export type VersionLogFilters = {
  scope?: LogScope;
  targetType?: TargetType;
  changeType?: ChangeType;
};

/** List entries for one org, newest first, with optional facet filters. */
export async function listVersionLogEntries(
  orgId: string,
  filters: VersionLogFilters = {},
  limit = 200
) {
  return prisma.versionLogEntry.findMany({
    where: {
      orgId,
      ...(filters.scope ? { scope: filters.scope } : {}),
      ...(filters.targetType ? { targetType: filters.targetType } : {}),
      ...(filters.changeType ? { changeType: filters.changeType } : {}),
    },
    orderBy: { createdAt: "desc" },
    take: limit,
  });
}

export async function latestVersionLogEntries(orgId: string, limit = 6) {
  return prisma.versionLogEntry.findMany({
    where: { orgId },
    orderBy: { createdAt: "desc" },
    take: limit,
  });
}
