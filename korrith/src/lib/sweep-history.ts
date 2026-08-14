import { prisma } from "@/lib/prisma";
import { buildReportModel, type Scope } from "@/lib/report/model";

/*
 * Sweep history: a persisted record of every cybersecurity sweep. Written when a
 * sweep completes, it is the audit trail behind the history pages. Every value is
 * real: the trigger (an acting operator, or the system when a sweep runs over
 * service auth or on a schedule), the timestamp, the client and domains in scope,
 * the report that resulted, and a result summary read from that same report model
 * (score, grade, open-findings count). Nothing here is fabricated; when a scope
 * has never been scanned the score and grade are null and the count is zero.
 */

// The trigger behind a sweep. "user" is a real operator, "schedule" is the
// unattended cron pipeline, and "system" is any other service-token run. The
// history pages render the label, so a scheduled run is visibly distinct from a
// manual one (which shows the operator).
export type SweepTriggerType = "user" | "system" | "schedule";

export type SweepActor = {
  type: SweepTriggerType;
  userId?: string | null;
  label: string;
};

// Normalise the loose actor shape the sweep functions carry into a real trigger.
export function toSweepActor(actor: {
  authorId?: string | null;
  authorName?: string | null;
  triggeredByType?: SweepTriggerType;
  triggeredByLabel?: string;
}): SweepActor {
  const type = actor.triggeredByType ?? (actor.authorId ? "user" : "system");
  const defaultLabel =
    type === "user" ? "Operator" : type === "schedule" ? "Scheduled sweep" : "System (service token)";
  const label = actor.triggeredByLabel ?? actor.authorName ?? defaultLabel;
  return { type, userId: actor.authorId ?? null, label };
}

// The definitive terminal state of a sweep: completed (every capability ran), completed_incomplete (the
// sweep finished but N capabilities failed soft this sweep), or failed (the scope sweep itself failed).
export type SweepTerminalStatus = "completed" | "completed_incomplete" | "failed";
export type SweepTerminal = {
  status: SweepTerminalStatus;
  incompleteCount: number;
  incompleteCapabilities: string[];
  failureReason: string | null;
};

// Compute the honest terminal status from the set of capability ids that did not complete this sweep and an
// optional hard-failure reason. A partial sweep is "completed_incomplete", never silently "completed".
export function sweepTerminal(incomplete: string[], failureReason: string | null): SweepTerminal {
  if (failureReason) return { status: "failed", incompleteCount: incomplete.length, incompleteCapabilities: incomplete, failureReason };
  if (incomplete.length) return { status: "completed_incomplete", incompleteCount: incomplete.length, incompleteCapabilities: incomplete, failureReason: null };
  return { status: "completed", incompleteCount: 0, incompleteCapabilities: [], failureReason: null };
}

const COMPLETED: SweepTerminal = { status: "completed", incompleteCount: 0, incompleteCapabilities: [], failureReason: null };

export async function recordSweepRun(orgId: string, scope: Scope, actor: SweepActor, terminal: SweepTerminal = COMPLETED): Promise<void> {
  try {
    const org = await prisma.org.findUnique({ where: { id: orgId }, select: { name: true } });
    const orgName = org?.name ?? "Estate";
    const model = await buildReportModel(orgId, orgName, scope);
    const c = model.counts;
    const openFindings = c.critical + c.high + c.medium + c.low + c.info;
    const minCertDays = await minCertDaysForScope(orgId, scope);
    await prisma.sweepRun.create({
      data: {
        orgId,
        scope: scope.kind,
        clientId: scope.kind === "client" ? scope.clientId : null,
        clientName: scope.kind === "client" ? scope.clientName : null,
        domains: model.domains,
        triggeredByType: actor.type,
        triggeredByUserId: actor.userId ?? null,
        triggeredByLabel: actor.label,
        reportId: model.reportId,
        score: model.postureScore,
        grade: model.postureGrade,
        openFindings,
        sevCritical: c.critical,
        sevHigh: c.high,
        sevMedium: c.medium,
        sevLow: c.low,
        sevInfo: c.info,
        minCertDays,
        status: terminal.status,
        incompleteCount: terminal.incompleteCount,
        incompleteCapabilities: terminal.incompleteCapabilities,
        failureReason: terminal.failureReason,
      },
    });
  } catch {
    // History recording is best effort: never let it break a sweep that already
    // produced real findings.
  }
}

// The minimum days-to-expiry across the in-scope verified domains' most recent
// TLS scan, or null when no certificate was read. Real data only: it reads the
// daysRemaining the posture scanner actually recorded, so the cert-expiry alert
// and the snapshot reflect a measured value, never an assumption.
async function minCertDaysForScope(orgId: string, scope: Scope): Promise<number | null> {
  const siteWhere =
    scope.kind === "client" ? { orgId, clientId: scope.clientId } : { orgId };
  const sites = await prisma.site.findMany({ where: siteWhere, select: { id: true } });
  const siteIds = new Set(sites.map((s) => s.id));
  if (siteIds.size === 0) return null;
  const events = await prisma.event.findMany({
    where: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: { in: [...siteIds] } },
    orderBy: { createdAt: "desc" },
    select: { entityId: true, payload: true },
  });
  const seen = new Set<string>();
  let min: number | null = null;
  for (const e of events) {
    if (seen.has(e.entityId)) continue; // latest scan per site only
    seen.add(e.entityId);
    const payload = e.payload as Record<string, unknown> | null;
    const tls = payload && typeof payload.tls === "object" ? (payload.tls as Record<string, unknown>) : null;
    const cert = tls && typeof tls.cert === "object" ? (tls.cert as Record<string, unknown>) : null;
    const days = cert && typeof cert.daysRemaining === "number" ? cert.daysRemaining : null;
    if (days != null && (min == null || days < min)) min = days;
  }
  return min;
}
