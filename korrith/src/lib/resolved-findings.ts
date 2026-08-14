import type { Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { capabilityOfSource } from "@/lib/cyber";

/*
 * Resolved findings (completed sweep items), profile aware. A dedicated, honest view of findings
 * that were PRESENT and that a real LATER sweep confirmed resolved: it carries the first-seen date
 * (when the finding first appeared), the resolved-detected date (the sweep at which a
 * previously-present finding was no longer observed), and the elapsed time to resolution.
 *
 * NO FABRICATION: a finding is included only when it is genuinely resolved with proof. The honest
 * resolution loop (reconcileCapabilityFindings) auto-resolves a finding ONLY when a scan that
 * ACTUALLY RAN observed the condition absent, storing the verifying scan as proof; an agent going
 * silent or a capability going unavailable NEVER resolves a finding (it stays open and reads
 * honest-unavailable), so it can never appear here. Each row is labelled by HOW it was resolved:
 * "verified by a re-scan" (a later sweep observed it absent) or "superseded" (an authoritative
 * source, for example the inside-WordPress inventory replacing the outside-in fingerprint).
 *
 * Client-boundary safe: a client scope returns only that client's own (client/site) resolutions,
 * never another client's or the estate's. PII discipline: title, severity and dates only.
 */

export type ResolvedKind = "verified" | "superseded";
export type ResolvedFindingRow = {
  id: string;
  title: string;
  severity: Severity;
  capability: string; // the capability/source the finding came from
  firstSeen: Date; // when the finding first appeared
  resolvedDetected: Date; // the sweep at which it was no longer observed
  elapsedDays: number; // time to resolution, in whole days (0 when resolved same day)
  kind: ResolvedKind; // verified by a re-scan, or superseded by an authoritative source
  note: string; // the honest resolution note from the stored proof
};

function asObj(v: unknown): Record<string, unknown> | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

// The resolved findings for the active scope. The estate sees the portfolio roll-up (every
// resolved finding); a client sees only its own (entityType client + its sites). Only genuine
// resolutions WITH stored proof are returned (a resolution without proof, for example operator
// data-hygiene de-duplication, is not a completed sweep item and is excluded). Ordered most
// recently resolved first.
export async function resolvedFindingsForScope(orgId: string, scope: ActiveScope, opts: { limit?: number } = {}): Promise<ResolvedFindingRow[]> {
  const limit = opts.limit ?? 200;
  let where;
  if (scope.kind === "client") {
    const sites = await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } });
    const siteIds = sites.map((s) => s.id);
    where = {
      orgId,
      status: "resolved" as const,
      resolvedAt: { not: null },
      OR: [
        { entityType: "site", entityId: { in: siteIds.length ? siteIds : ["__none__"] } },
        { entityType: "client", entityId: scope.clientId },
      ],
    };
  } else {
    where = { orgId, status: "resolved" as const, resolvedAt: { not: null } };
  }

  const rows = await prisma.insight.findMany({
    where,
    orderBy: { resolvedAt: "desc" },
    take: limit,
    select: { id: true, title: true, severity: true, sourceAgent: true, createdAt: true, resolvedAt: true, resolutionEvidence: true },
  });

  const out: ResolvedFindingRow[] = [];
  for (const r of rows) {
    const ev = asObj(r.resolutionEvidence);
    // Only a resolution backed by stored proof is a completed sweep item. A row resolved with no
    // evidence (operator de-duplication or a manual close) is not "observed resolved by a sweep".
    if (!ev || !r.resolvedAt) continue;
    const verified = typeof ev.verifyingScanEventId === "string" && ev.verifyingScanEventId.length > 0;
    const superseded = typeof ev.supersededBy === "string" && ev.supersededBy.length > 0;
    if (!verified && !superseded) continue; // proof present but neither a re-scan nor a supersession: skip
    const elapsedMs = r.resolvedAt.getTime() - r.createdAt.getTime();
    out.push({
      id: r.id,
      title: r.title,
      severity: r.severity,
      capability: capabilityOfSource(r.sourceAgent),
      firstSeen: r.createdAt,
      resolvedDetected: r.resolvedAt,
      elapsedDays: Math.max(0, Math.round(elapsedMs / 86_400_000)),
      kind: verified ? "verified" : "superseded",
      note: typeof ev.note === "string" && ev.note.length > 0 ? ev.note : verified ? "Resolved by a passing re-scan that no longer reproduced this finding." : "Superseded by an authoritative source.",
    });
  }
  return out;
}
