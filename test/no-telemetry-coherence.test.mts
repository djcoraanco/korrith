/*
 * TASK 2 coherence test (runs under tsx, no browser, no live network).
 *
 * A sweep can phrase the absence of host (Layer 2) telemetry as an alarmist HIGH
 * finding ("No security telemetry visible for <client>... posture cannot be
 * confirmed and may be unprotected"). For an external posture assessment that is
 * an honest n/a (the host panel reads "Layer 2 not connected"), not a risk, so it
 * must never stand as a HIGH (or any failing) finding, never inflate the priority
 * queue or counts, and never appear in the client PDF or deck.
 *
 * This pins that down: a client whose host agent is not connected raises no HIGH
 * telemetry finding and no "may be unprotected" finding after reconciliation,
 * while a real external finding on the same client is left untouched. Cleans up
 * the throwaway org it creates.
 */
import { PrismaClient } from "@prisma/client";

import { reconcileFindings, openInsightCount } from "@/lib/insights";
import { buildReportModel } from "@/lib/report/model";
import { buildDeckSpec } from "@/lib/report/pptx";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

// The alarmist Layer 2 absence framing (must be suppressed) and a real external
// finding (must survive).
const ALARMIST_RE = /telemetry|may be unprotected|posture cannot be confirmed|unmonitored|monitoring/i;
const REAL_TITLE = "Weak TLS protocol (TLS 1.0) on the login endpoint";

async function main() {
  const org = await prisma.org.create({ data: { name: `Telemetry Audit ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "Unmonitored Co", status: "active" } });
  const site = await prisma.site.create({ data: { orgId, clientId: client.id, name: "Unmonitored Site", url: "https://unmonitored.example", status: "active" } });
  await prisma.domain.create({ data: { orgId, siteId: site.id, name: "unmonitored.example", verificationStatus: "verified", verificationMethod: "dns-txt", verifiedAt: new Date(), verificationEvidence: { method: "test", note: "test fixture" } } });

  // The alarmist host-telemetry-absence findings a sweep can raise, at HIGH, plus
  // the distinct "no security telemetry / posture cannot be confirmed" phrasing.
  const alarmist = [
    { title: `No security telemetry visible for ${client.name}`, recommendation: "Its posture cannot be confirmed and may be unprotected. Connect host telemetry to confirm.", severity: "high" as const },
    { title: `${client.name} is unmonitored`, recommendation: "No active monitoring is in place for this client.", severity: "high" as const },
  ];
  for (const a of alarmist) {
    await prisma.insight.create({ data: { orgId, title: a.title, recommendation: a.recommendation, severity: a.severity, sourceAgent: "argus-core", entityType: "client", entityId: client.id, status: "open" } });
  }
  // A real external finding on the same client: this must be left untouched.
  const real = await prisma.insight.create({ data: { orgId, title: REAL_TITLE, recommendation: "Disable TLS 1.0 and require TLS 1.2+ on the origin.", severity: "high", sourceAgent: "argus-core", entityType: "site", entityId: site.id, status: "open" } });

  const beforeOpen = await openInsightCount(orgId);
  check(beforeOpen >= 3, "fixture did not seed the expected open findings");

  // Reconcile, exactly as the page, report and deck do before reading findings.
  await reconcileFindings(orgId);

  // 1) Every alarmist host-telemetry finding is resolved (suppressed), so it never
  //    inflates the open count or the priority queue.
  const stillOpen = await prisma.insight.findMany({ where: { orgId, status: { in: ["open", "acknowledged"] } }, select: { title: true, recommendation: true, severity: true } });
  const offenders = stillOpen.filter((i) => ALARMIST_RE.test(`${i.title} ${i.recommendation ?? ""}`) && i.title !== REAL_TITLE);
  check(offenders.length === 0, `an alarmist host-telemetry finding survived reconciliation: ${offenders.map((o) => o.title).join(" | ")}`);

  // 2) The real external finding is untouched (the narrow rule must not over-reach).
  const realStill = await prisma.insight.findFirst({ where: { id: real.id } });
  check(realStill?.status === "open", "a real external finding (weak TLS) was wrongly suppressed by the telemetry rule");

  // 3) The client PDF/report model carries no alarmist host-telemetry finding, and
  //    nothing failing about telemetry, while it still carries the real finding.
  const model = await buildReportModel(orgId, "Korrith", { kind: "client", clientId: client.id, clientName: client.name });
  const modelFindingText = model.findings.map((f) => f.title).join(" | ");
  const indexText = model.index.map((r) => r.title).join(" | ");
  check(!/telemetry|may be unprotected|posture cannot be confirmed|unmonitored/i.test(modelFindingText), `report detail findings leak an alarmist telemetry finding: ${modelFindingText}`);
  check(!/telemetry|may be unprotected|posture cannot be confirmed|unmonitored/i.test(indexText), `report findings index leaks an alarmist telemetry finding: ${indexText}`);
  check(model.findings.some((f) => /weak tls/i.test(f.title)) || model.index.some((r) => /weak tls/i.test(r.title)), "the real external finding (weak TLS) is missing from the report");

  // 4) The client deck is clean too (no alarmist telemetry finding in the index).
  const deck = buildDeckSpec(model);
  const deckText = [...deck.index.map((i) => i.title), ...deck.results.map((r) => r.result)].join(" | ");
  check(!/may be unprotected|posture cannot be confirmed|unmonitored|no (security|host|active) telemetry/i.test(deckText), `client deck leaks an alarmist telemetry finding: ${deckText}`);

  // cleanup: every child relation cascades from Org, so one delete is enough.
  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`NO-TELEMETRY COHERENCE FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("No-telemetry coherence OK: an unmonitored client raises no HIGH telemetry / 'may be unprotected' finding after reconciliation, the client report and deck are clean, and a real external finding is left untouched.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
