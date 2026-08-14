import Link from "next/link";
import { CheckCircle2, ChevronLeft, ChevronRight } from "lucide-react";

import { requireTenant } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { prisma } from "@/lib/prisma";
import {
  listInitiatives,
  pendingInitiativeCount,
  countInitiatives,
  listInitiativesForClient,
  pendingInitiativeCountForClient,
  countInitiativesForClient,
} from "@/lib/initiatives";
import { reconcileFindings } from "@/lib/insights";
import { Panel } from "@/components/instrument/instrument";
import { ApprovalsRail } from "@/components/argus/approvals-rail";

/*
 * The full approvals page, the act half of the loop. Reads the same Initiative
 * model as the Argus rail. Approve creates a tracked task ("approved · awaiting
 * remediation") that stays visible; dismiss declines it; coherence supersedes are
 * labeled auto-resolved. There is no execution or verification engine, so none is
 * claimed. Pending stays at the top; the decided history paginates.
 *
 * Profile aware, exactly like the Argus sidebar: a client scope shows only that
 * client's proposals (so the pending and decided counts match the scoped rail);
 * the estate scope shows all. Without this the page listed every client's
 * proposals even under a client profile, so it read "1 pending" while the scoped
 * Argus rail read "0 pending" for the same client.
 */
const PAGE_SIZE = 15;
const DECIDED = ["approved", "executing", "done", "dismissed"] as const;

export default async function ApprovalsPage({
  searchParams,
}: {
  searchParams: Promise<{ page?: string }>;
}) {
  const t = await requireTenant();
  // Reconcile before listing so duplicates and contradicted items do not show.
  await reconcileFindings(t.orgId);
  const scope = await getActiveScope(t.orgId);

  // Resolve the active scope's site ids once for the scoped queries.
  const siteIds =
    scope.kind === "client"
      ? (await prisma.site.findMany({ where: { orgId: t.orgId, clientId: scope.clientId }, select: { id: true } })).map((s) => s.id)
      : [];

  const sp = await searchParams;
  const decidedTotal =
    scope.kind === "client"
      ? await countInitiativesForClient(t.orgId, scope.clientId, siteIds, [...DECIDED])
      : await countInitiatives(t.orgId, [...DECIDED]);
  const totalPages = Math.max(1, Math.ceil(decidedTotal / PAGE_SIZE));
  const page = Math.min(totalPages, Math.max(1, parseInt(sp.page ?? "1", 10) || 1));

  const [pending, pendingCount, decided] =
    scope.kind === "client"
      ? await Promise.all([
          listInitiativesForClient(t.orgId, scope.clientId, siteIds, ["pending"]),
          pendingInitiativeCountForClient(t.orgId, scope.clientId, siteIds),
          listInitiativesForClient(t.orgId, scope.clientId, siteIds, [...DECIDED], PAGE_SIZE, (page - 1) * PAGE_SIZE),
        ])
      : await Promise.all([
          listInitiatives(t.orgId, ["pending"]),
          pendingInitiativeCount(t.orgId),
          listInitiatives(t.orgId, [...DECIDED], PAGE_SIZE, (page - 1) * PAGE_SIZE),
        ]);

  return (
    <Panel
      icon={CheckCircle2}
      title="Approvals"
      right={
        <span className="font-mono" style={{ fontSize: 11, color: pendingCount ? "var(--k-amber)" : "var(--k-faint)" }}>
          {pendingCount} pending · {decidedTotal} decided
        </span>
      }
    >
      {pending.length === 0 && decided.length === 0 ? (
        <div className="px-5 py-10 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
          No initiatives yet. When Argus proposes a fix it lands here for your approval.
        </div>
      ) : (
        <>
          <ApprovalsRail items={[...(page === 1 ? pending : []), ...decided]} />
          {totalPages > 1 ? (
            <div className="flex items-center justify-center gap-4 px-5 py-3 font-mono" style={{ fontSize: 11, borderTop: "1px solid var(--k-line)", color: "var(--k-sub)" }}>
              {page > 1 ? (
                <Link href={`/approvals?page=${page - 1}`} className="flex items-center gap-1" style={{ color: "var(--k-blue)" }}>
                  <ChevronLeft size={13} /> prev
                </Link>
              ) : (
                <span className="flex items-center gap-1" style={{ color: "var(--k-faint)" }}><ChevronLeft size={13} /> prev</span>
              )}
              <span>page {page} of {totalPages}</span>
              {page < totalPages ? (
                <Link href={`/approvals?page=${page + 1}`} className="flex items-center gap-1" style={{ color: "var(--k-blue)" }}>
                  next <ChevronRight size={13} />
                </Link>
              ) : (
                <span className="flex items-center gap-1" style={{ color: "var(--k-faint)" }}>next <ChevronRight size={13} /></span>
              )}
            </div>
          ) : null}
        </>
      )}
    </Panel>
  );
}
