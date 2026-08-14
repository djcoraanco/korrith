import type { Prisma, Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordAudit } from "@/lib/audit";
import { createInsight } from "@/lib/insights";

/*
 * The Layer 2 verification and remediation loop. Every Layer 2 capability records its
 * findings through reconcileCapabilityFindings, which extends the Layer 1
 * auto-resolve-on-verified-fix loop to Layer 2:
 *
 *   - A finding whose underlying condition still reproduces on the current scan is
 *     KEPT as the same open row (no churn, history preserved).
 *   - A finding that no longer reproduces on a scan that ACTUALLY RAN and PASSED is
 *     AUTO-RESOLVED, with the verifying scan stored as proof (the scan event id, the
 *     timestamp, and the now-passing note), and any approval raised from it marked done.
 *   - A new condition becomes a new open finding (via createInsight, so an accepted
 *     finding is never duplicated and a materially-changed accepted one re-opens).
 *   - CRITICAL honesty rule: when the scan did NOT run successfully (unavailable, or a
 *     read that could not complete), prior open findings are NEVER resolved. There is
 *     no fake closure off a scan that did not run; the findings stay open until a real
 *     passing scan verifies the fix.
 *
 * A re-failure after a verified resolution is a NEW occurrence (createInsight opens a
 * fresh finding) while the resolved instance stays in the record as history.
 */

export type CapabilityFindingInput = { title: string; severity: Severity; recommendation: string; evidence?: Prisma.InputJsonValue };
export type ReconcileKey = { sourceAgent: string; entityType: string; entityId: string };

const norm = (s: string) => s.toLowerCase().replace(/\s+/g, " ").trim();

export async function reconcileCapabilityFindings(
  orgId: string,
  key: ReconcileKey,
  opts: { scanRan: boolean; findings: CapabilityFindingInput[]; scanEventId: string; now?: Date }
): Promise<{ created: number; kept: number; resolved: number }> {
  const now = opts.now ?? new Date();
  const prior = await prisma.insight.findMany({
    where: { orgId, sourceAgent: key.sourceAgent, entityType: key.entityType, entityId: key.entityId, status: { in: ["open", "acknowledged"] } },
    // evidence is fetched so the backfill clause below can gate on the GENUINE stored value: without
    // it existing.evidence is undefined (== null), and the clause would fire (churn) every sweep.
    select: { id: true, title: true, severity: true, recommendation: true, evidence: true },
  });
  const priorByTitle = new Map(prior.map((p) => [norm(p.title), p]));
  const currentTitles = new Set(opts.findings.map((f) => norm(f.title.slice(0, 200))));

  let created = 0;
  let kept = 0;
  let resolved = 0;

  // Current findings: keep the matching open row (refresh its severity/recommendation
  // in place, never a new row), else open a new finding.
  for (const f of opts.findings) {
    const t = norm(f.title.slice(0, 200));
    const existing = priorByTitle.get(t);
    if (existing) {
      kept++;
      // Backfill: a STABLE finding (same severity + same text) that predates the reader writing
      // structured evidence has evidence = null forever, because neither the create nor the
      // severity/text-change path ever fires. Write it once when the reader now supplies evidence
      // and the stored value is genuinely null. Write-once by construction: once non-null, this is
      // false forever after; a finding that already has evidence is never touched.
      const backfill = existing.evidence == null && f.evidence != null;
      if (existing.severity !== f.severity || (existing.recommendation ?? "") !== f.recommendation || backfill) {
        // Freshness: refresh the structured evidence on the SAME update-on-keep path, under the
        // SAME change condition, so a kept finding never carries fresh text but stale evidence.
        // undefined skips the column (a reader that supplies no evidence leaves it unchanged).
        await prisma.insight.update({ where: { id: existing.id }, data: { severity: f.severity, recommendation: f.recommendation, evidence: f.evidence } });
      }
      continue;
    }
    await createInsight({
      orgId,
      title: f.title.slice(0, 200),
      severity: f.severity,
      sourceAgent: key.sourceAgent,
      entityType: key.entityType,
      entityId: key.entityId,
      recommendation: f.recommendation,
      // A new capability finding writes its structured evidence when the reader supplies it
      // (undefined -> NULL, exactly as today). Purely additive.
      evidence: f.evidence,
      actorType: "system",
    });
    created++;
  }

  // Prior open findings that no longer reproduce:
  for (const p of prior) {
    if (currentTitles.has(norm(p.title))) continue;
    // NEVER auto-resolve off a scan that did not run successfully.
    if (!opts.scanRan) continue;
    const evidence = {
      resolvedOn: now.toISOString(),
      verifyingScanEventId: opts.scanEventId,
      capability: key.sourceAgent,
      note: `Resolved by a passing re-scan: this ${key.sourceAgent} finding no longer reproduces on the scan recorded as event ${opts.scanEventId}.`,
    };
    await prisma.insight.update({ where: { id: p.id }, data: { status: "resolved", resolvedAt: now, eventId: opts.scanEventId, resolutionEvidence: evidence } });
    await prisma.initiative.updateMany({ where: { orgId, insightId: p.id, status: { in: ["pending", "approved", "executing"] } }, data: { status: "done", decidedBy: `${key.sourceAgent}-rescan`, decidedAt: now } });
    await recordAudit({ orgId, actorType: "argus", action: "insight.verified", entityType: "insight", entityId: p.id, after: { reason: "the capability re-scan no longer reproduces this finding", verifyingEvent: opts.scanEventId, agent: key.sourceAgent } });
    resolved++;
  }

  return { created, kept, resolved };
}
