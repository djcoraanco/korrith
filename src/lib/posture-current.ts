import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { isDomainScannable } from "@/lib/domain-verify";
import { gradedChecksFromPayload, aggregateScore, scoreGrade, type DomainScore } from "@/lib/posture-score";

/*
 * The one canonical current posture for a scope, computed from the documented
 * rubric: the latest Layer 1 graded checks per unique in-scope domain, aggregated
 * as a weighted average (aggregateScore). This is the SAME computation the report
 * model uses and that recordSweepRun persists to SweepRun.score, so the dashboard
 * stat tile, the posture trend (the latest sweep) and the report all show one
 * identical number. vuln-scan and secret-scan never feed it (no graded check key),
 * honouring the established no-score rule.
 *
 * It reads the same inputs as the report: sites whose domain is scannable, the
 * latest posture.checked event per site, deduplicated by domain (most recent scan
 * wins). Returns null score when nothing has been scored yet, so the caller renders
 * an honest "not yet measured".
 */
type Json = Record<string, unknown>;
function obj(v: unknown): Json | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : null;
}

export type CurrentPosture = {
  score: number | null;
  grade: string | null;
  band: "green" | "amber" | "red" | null;
  perDomain: DomainScore[];
  assessedDomains: number;
};

export async function currentPostureForScope(orgId: string, scope: ActiveScope): Promise<CurrentPosture> {
  const sites = (
    await prisma.site.findMany({
      where: { orgId, ...(scope.kind === "client" ? { clientId: scope.clientId } : {}) },
      include: { domain: true },
    })
  ).filter((s) => s.domain && isDomainScannable(s.domain));
  const siteIds = sites.map((s) => s.id);

  const events = siteIds.length
    ? await prisma.event.findMany({
        where: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: { in: siteIds } },
        orderBy: { createdAt: "desc" },
        select: { entityId: true, payload: true, createdAt: true },
      })
    : [];
  const latest = new Map<string, { payload: Json | null; at: Date }>();
  for (const e of events) if (!latest.has(e.entityId)) latest.set(e.entityId, { payload: obj(e.payload), at: e.createdAt });

  // Consolidate by domain (most recent scan wins), exactly like the report.
  const norm = (s: { domain: { name: string } | null; name: string }) => (s.domain?.name ?? s.name).split(":")[0].trim().toLowerCase();
  const scannedSiteRows = sites.filter((s) => latest.has(s.id));
  const byDomain = new Map<string, (typeof scannedSiteRows)[number]>();
  for (const s of scannedSiteRows) {
    const d = norm(s);
    const cur = byDomain.get(d);
    if (!cur || latest.get(s.id)!.at.getTime() > latest.get(cur.id)!.at.getTime()) byDomain.set(d, s);
  }
  const domainSiteRows = [...byDomain.values()];
  const checks = domainSiteRows.flatMap((s) => gradedChecksFromPayload(latest.get(s.id)?.payload ?? null, s.domain?.name ?? s.name));
  const { aggregate, perDomain } = aggregateScore(checks);

  return {
    score: aggregate.score,
    grade: aggregate.score != null ? scoreGrade(aggregate.score) : null,
    band: aggregate.band,
    perDomain,
    assessedDomains: perDomain.filter((p) => p.score != null).length,
  };
}
