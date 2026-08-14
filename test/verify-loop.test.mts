/*
 * TASK 3 test (runs under tsx; no browser, no network).
 *
 * The verification loop closes findings honestly: a check that previously failed
 * and now passes on a re-scan auto-resolves its open finding, with the verifying
 * scan stored as proof (never a bare flag), and marks any approval done. A check
 * that regresses later reopens the finding honestly rather than leaving it
 * silently closed. The report surfaces the verified resolution. A finding closed
 * by other means (no re-scan proof) is not presented as a verified resolution.
 * Cleans up the throwaway org it creates.
 */
import { PrismaClient } from "@prisma/client";

import { verifyRescanResolved } from "@/lib/agents/site-posture";
import { buildReportModel } from "@/lib/report/model";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

async function postureEvent(orgId: string, siteId: string) {
  const e = await prisma.event.create({
    data: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: siteId, payload: { headers: { grade: "A" } } },
  });
  return e.id;
}

async function main() {
  const org = await prisma.org.create({ data: { name: `Verify Loop ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "Loop Co", status: "active" } });
  const site = await prisma.site.create({ data: { orgId, clientId: client.id, name: "Loop Site", url: "https://loop.example", status: "active" } });
  await prisma.domain.create({ data: { orgId, siteId: site.id, name: "loop.example", verificationStatus: "verified", verificationMethod: "subdomain-auto", verifiedAt: new Date(), verificationEvidence: { method: "subdomain-auto", note: "test fixture" } } });

  // Seed a failing-check open finding plus the approval raised from it.
  const finding = await prisma.insight.create({
    data: { orgId, title: "loop.example missing 3 security headers", severity: "medium", sourceAgent: "site-posture", entityType: "site", entityId: site.id, status: "open", recommendation: "Add the missing security headers." },
  });
  const initiative = await prisma.initiative.create({
    data: { orgId, title: "Address: missing security headers", proposedAction: "Add headers", severity: "medium", sourceAgent: "site-posture", insightId: finding.id, status: "pending" },
  });

  // 1) The check now passes on a re-scan: the finding resolves with evidence.
  const passEvent = await postureEvent(orgId, site.id);
  const resolvedCount = await verifyRescanResolved(orgId, site.id, passEvent, [{ marker: "security header", passing: true }]);
  check(resolvedCount === 1, `expected 1 finding resolved by the passing re-scan, got ${resolvedCount}`);

  let f = await prisma.insight.findUnique({ where: { id: finding.id } });
  check(f?.status === "resolved", "the finding did not resolve on a passing re-scan");
  check(f?.resolvedAt != null, "a resolved finding must carry a resolution date");
  check(f?.eventId === passEvent, "the verifying scan event was not linked as evidence");
  const ev = (f?.resolutionEvidence ?? null) as Record<string, unknown> | null;
  check(ev != null && ev.verifyingScanEventId === passEvent, "the resolution evidence does not reference the verifying scan");

  const init = await prisma.initiative.findUnique({ where: { id: initiative.id } });
  check(init?.status === "done" && init?.decidedBy === "site-posture-rescan", "the approval raised from the finding was not marked done by the re-scan");

  // The report surfaces the verified resolution honestly, scoped to this client.
  const model = await buildReportModel(orgId, "Korrith", { kind: "client", clientId: client.id, clientName: "Loop Co" });
  check(model.resolved.some((r) => /security headers/i.test(r.title) && /\d{4}-\d{2}-\d{2}/.test(r.resolvedOn)), "the report does not show the verified resolution with its date");

  // 2) The check regresses on a later sweep: the finding reopens honestly.
  const failEvent = await postureEvent(orgId, site.id);
  await verifyRescanResolved(orgId, site.id, failEvent, [{ marker: "security header", passing: false }]);
  f = await prisma.insight.findUnique({ where: { id: finding.id } });
  check(f?.status === "open", "a regressed (failing-again) check did not reopen the finding");
  check(f?.resolvedAt == null && f?.resolutionEvidence == null, "a reopened finding must clear its stale resolution and evidence");

  // 3) A finding closed by other means (no re-scan proof) is not a verified resolution.
  const superseded = await prisma.insight.create({
    data: { orgId, title: "loop.example onboarding note", severity: "info", sourceAgent: "argus-core", entityType: "site", entityId: site.id, status: "resolved", resolvedAt: new Date() },
  });
  const model2 = await buildReportModel(orgId, "Korrith", { kind: "client", clientId: client.id, clientName: "Loop Co" });
  check(!model2.resolved.some((r) => /onboarding note/i.test(r.title)), "a finding closed without a re-scan was wrongly shown as a verified resolution");
  void superseded;

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`VERIFY LOOP FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Verify loop OK: a passing re-scan auto-resolves the finding with the verifying scan as proof and marks its approval done, a regression reopens it honestly, the report shows the verified resolution, and a non-rescan close is never presented as verified.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
