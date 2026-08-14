/*
 * Layer 2 verification and remediation loop test (runs under tsx; no browser, no live
 * network). Proves the core honesty contract of reconcileCapabilityFindings and the
 * Layer 2 posture trend:
 *
 *   1. A finding that still reproduces on a re-scan is KEPT as the same open row (no
 *      churn, severity/recommendation refreshed in place).
 *   2. A finding that no longer reproduces on a scan that ACTUALLY RAN is auto-resolved
 *      with the verifying scan stored as proof (resolutionEvidence.verifyingScanEventId),
 *      its initiative marked done, and a verified audit entry recorded.
 *   3. A scan that did NOT run (scanRan: false, the unavailable state) NEVER resolves a
 *      prior open finding: no fake closure off a scan that did not run.
 *   4. A re-failure after a verified resolution opens a NEW occurrence while the
 *      resolved instance stays in the record as history.
 *   5. An accepted finding is not duplicated by the loop (createInsight is acceptance
 *      aware).
 *   6. The Layer 2 posture snapshot + trend: honest "not enough history" below the
 *      minimum, real per-sweep points above it.
 *
 * Cleans up the throwaway org it creates.
 */
import { PrismaClient } from "@prisma/client";

import { reconcileCapabilityFindings } from "@/lib/agents/layer2-verify";
import { recordEvent } from "@/lib/events";
import { acceptInsight } from "@/lib/insights";
import { layer2Snapshot, layer2Trend, recordLayer2Posture, MIN_L2_TREND_POINTS } from "@/lib/layer2-posture";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

const AGENT = "vuln-scan"; // a real Layer 2 capability source
const KEY = (orgId: string) => ({ sourceAgent: AGENT, entityType: "platform", entityId: orgId });

async function scanEvent(orgId: string): Promise<string> {
  const ev = await recordEvent({ orgId, source: AGENT, type: "sca.scanned", severity: "info", entityType: "platform", entityId: orgId, payload: { status: "found" } });
  return ev.id;
}

async function main() {
  const org = await prisma.org.create({ data: { name: `L2 Verify ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "L2 Client", status: "active" } });

  const FINDING = { title: "CVE-2024-0001: left-pad 1.0.0 (Prototype pollution)", severity: "high" as const, recommendation: "Upgrade left-pad to 1.0.1." };

  // 1) First scan opens the finding.
  const e1 = await scanEvent(orgId);
  const r1 = await reconcileCapabilityFindings(orgId, KEY(orgId), { scanRan: true, findings: [FINDING], scanEventId: e1 });
  check(r1.created === 1 && r1.kept === 0 && r1.resolved === 0, `first scan should create 1, got ${JSON.stringify(r1)}`);
  const open1 = await prisma.insight.findMany({ where: { orgId, sourceAgent: AGENT, status: { in: ["open", "acknowledged"] } } });
  check(open1.length === 1, `expected 1 open finding, got ${open1.length}`);
  const findingId = open1[0].id;

  // Raise an initiative on it, to prove the loop marks it done on verified resolution.
  await prisma.initiative.create({ data: { orgId, insightId: findingId, title: "Patch left-pad", proposedAction: "Upgrade left-pad to 1.0.1.", status: "pending" } });

  // 2) A re-scan that STILL reproduces it keeps the same row (no churn), refreshing the
  //    recommendation in place.
  const e2 = await scanEvent(orgId);
  const r2 = await reconcileCapabilityFindings(orgId, KEY(orgId), { scanRan: true, findings: [{ ...FINDING, recommendation: "Upgrade left-pad to 1.0.1 now." }], scanEventId: e2 });
  check(r2.kept === 1 && r2.created === 0 && r2.resolved === 0, `a reproducing re-scan should keep 1, got ${JSON.stringify(r2)}`);
  const open2 = await prisma.insight.findMany({ where: { orgId, sourceAgent: AGENT, status: { in: ["open", "acknowledged"] } } });
  check(open2.length === 1 && open2[0].id === findingId, "the same open row must be kept (no new row, no churn)");
  check(/now\./.test(open2[0].recommendation ?? ""), "the recommendation should be refreshed in place");

  // 3) AUTO-RESOLVE ON VERIFIED FIX: a scan that ran and no longer reproduces the
  //    finding resolves it, with the verifying scan stored as proof.
  const e3 = await scanEvent(orgId);
  const r3 = await reconcileCapabilityFindings(orgId, KEY(orgId), { scanRan: true, findings: [], scanEventId: e3 });
  check(r3.resolved === 1 && r3.kept === 0 && r3.created === 0, `a clean re-scan should resolve 1, got ${JSON.stringify(r3)}`);
  const resolved = await prisma.insight.findUnique({ where: { id: findingId } });
  check(resolved?.status === "resolved", `the finding should be resolved, got ${resolved?.status}`);
  const ev = (resolved?.resolutionEvidence ?? null) as Record<string, unknown> | null;
  check(!!ev && ev.verifyingScanEventId === e3, "the resolution evidence must carry the verifying scan event id as proof");
  check(!!ev && typeof ev.resolvedOn === "string", "the resolution evidence must carry the timestamp");
  const init = await prisma.initiative.findFirst({ where: { orgId, insightId: findingId } });
  check(init?.status === "done", `the initiative should be marked done on verified resolution, got ${init?.status}`);
  const audit = await prisma.auditEvent.findFirst({ where: { orgId, action: "insight.verified", entityId: findingId } });
  check(!!audit, "a verified audit entry must be recorded");

  // 4) NO FAKE CLOSURE: open a NEW finding, then an unavailable scan must NOT resolve it.
  const e4 = await scanEvent(orgId);
  await reconcileCapabilityFindings(orgId, KEY(orgId), { scanRan: true, findings: [FINDING], scanEventId: e4 });
  const reopenedId = (await prisma.insight.findFirst({ where: { orgId, sourceAgent: AGENT, status: "open" }, orderBy: { createdAt: "desc" } }))?.id;
  check(!!reopenedId && reopenedId !== findingId, "a re-failure must open a NEW occurrence, not reuse the resolved row");
  // The resolved instance stays in the record as history.
  const stillResolved = await prisma.insight.findUnique({ where: { id: findingId } });
  check(stillResolved?.status === "resolved", "the prior resolved instance must remain in the record as history");

  const eUnavail = await recordEvent({ orgId, source: AGENT, type: "sca.scanned", severity: "info", entityType: "platform", entityId: orgId, payload: { status: "unavailable" } });
  const rU = await reconcileCapabilityFindings(orgId, KEY(orgId), { scanRan: false, findings: [], scanEventId: eUnavail.id });
  check(rU.resolved === 0, `an unavailable scan must resolve nothing, got ${JSON.stringify(rU)}`);
  const afterUnavail = await prisma.insight.findUnique({ where: { id: reopenedId! } });
  check(afterUnavail?.status === "open", "an unavailable scan must NOT resolve a prior open finding (no fake closure off a scan that did not run)");

  // 5) ACCEPTED findings are not duplicated by the loop.
  const accept = await acceptInsight(orgId, reopenedId!, { rationale: "Compensating control documented; not exploitable in our deployment." });
  check(accept.ok, `acceptInsight should succeed, got ${accept.error}`);
  const e5 = await scanEvent(orgId);
  await reconcileCapabilityFindings(orgId, KEY(orgId), { scanRan: true, findings: [FINDING], scanEventId: e5 });
  const acceptedRows = await prisma.insight.findMany({ where: { orgId, sourceAgent: AGENT, status: "accepted" } });
  check(acceptedRows.length === 1, `the accepted finding must stay a single accepted row (the loop must not duplicate it), got ${acceptedRows.length}`);
  const openAfterAccept = await prisma.insight.count({ where: { orgId, sourceAgent: AGENT, status: { in: ["open", "acknowledged"] } } });
  check(openAfterAccept === 0, `an accepted finding's re-detection must not create a new open duplicate, got ${openAfterAccept} open`);

  // 6) LAYER 2 POSTURE TREND. With one snapshot, the trend is honestly "not enough".
  const snap0 = await layer2Snapshot(orgId, { kind: "estate" });
  check(snap0.capabilities.some((c) => c.id === "vuln-scan"), "the snapshot must include the vuln-scan capability");
  const vs = snap0.capabilities.find((c) => c.id === "vuln-scan");
  // The only vuln-scan finding now is accepted, which is excluded from open counts, so
  // a scan that ran with no OPEN findings reads clean (honest, not found).
  check(vs?.state === "clean", `vuln-scan should read clean (the sole finding is accepted, excluded from open counts): got ${vs?.state}/${vs?.openFindings}`);
  await recordLayer2Posture(orgId, { kind: "estate" });
  const t1 = await layer2Trend(orgId, { kind: "estate" });
  check(!t1.enough && t1.points.length === 1, `one snapshot must read not-enough, got enough=${t1.enough} points=${t1.points.length}`);
  await recordLayer2Posture(orgId, { kind: "estate" });
  const t2 = await layer2Trend(orgId, { kind: "estate" });
  check(t2.enough && t2.points.length >= MIN_L2_TREND_POINTS, `two snapshots must plot a trend, got enough=${t2.enough} points=${t2.points.length}`);

  // A client snapshot marks the host-gated capabilities as roadmap (never a fabricated
  // clean/unavailable) and runs the loop on its live outside-in cryptographic inventory.
  const cSnap = await layer2Snapshot(orgId, { kind: "client", clientId: client.id, clientName: "L2 Client" });
  check(cSnap.capabilities.find((c) => c.id === "vuln-scan")?.state === "roadmap", "a client's host-gated vuln-scan must read roadmap");
  check(["found", "clean", "unavailable"].includes(cSnap.capabilities.find((c) => c.id === "crypto-inventory")?.state ?? ""), "a client's crypto-inventory must run live (found/clean/unavailable), never roadmap");

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`LAYER2-VERIFY FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Layer2-verify OK: reconcileCapabilityFindings keeps a reproducing finding as the same row, auto-resolves a fixed finding on a scan that actually ran (verifying scan stored as proof, initiative done, verified audit), NEVER resolves off an unavailable scan (no fake closure), opens a new occurrence on re-failure while preserving history, does not duplicate an accepted finding, and the Layer 2 posture trend degrades honestly to not-enough below the minimum and plots real per-sweep points above it (client host-gated capabilities honestly roadmap).");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
