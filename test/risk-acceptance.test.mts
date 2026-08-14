/*
 * Risk-acceptance test (runs under tsx; uses the DB on a throwaway org, no network).
 *
 * Asserts the accept-with-rationale workflow:
 *   - accepting REQUIRES a written rationale and records actor + timestamp; accepted
 *     is a distinct state from open and resolved;
 *   - an accepted finding is excluded from the open-findings query (so it leaves the
 *     count and the severity tiles) but is NOT deleted: it appears in the
 *     accepted-risks view, scoped per profile, and is audited;
 *   - re-validation: a later sweep that re-raises the SAME finding keeps it accepted
 *     (no duplicate), but if the finding's material signature changes (a severity
 *     escalation) it RE-OPENS rather than staying silently accepted;
 *   - the SOC 2 / ISO 27001 risk-acceptance mapping is surfaced.
 * Cleans up the throwaway org it creates.
 */
import { PrismaClient } from "@prisma/client";

import {
  createInsight,
  acceptInsight,
  acceptedRisksForScope,
  findingSignature,
  RISK_ACCEPTANCE_MAPPING,
} from "@/lib/insights";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

const openCount = (orgId: string) => prisma.insight.count({ where: { orgId, status: { in: ["open", "acknowledged"] } } });

async function main() {
  // The mapping surfaces the recognized risk-acceptance controls.
  check(/SOC 2/.test(RISK_ACCEPTANCE_MAPPING) && /ISO 27001/.test(RISK_ACCEPTANCE_MAPPING) && /6\.1\.3/.test(RISK_ACCEPTANCE_MAPPING), "the risk-acceptance mapping must cite SOC 2 and ISO 27001 (Clause 6.1.3)");
  check(findingSignature("x", "high") === findingSignature("x", "high") && findingSignature("x", "high") !== findingSignature("x", "critical"), "the signature must be stable for the same title/severity and change with severity");

  const org = await prisma.org.create({ data: { name: `RiskAccept ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  try {
    const a = await prisma.client.create({ data: { orgId, name: "Client A", status: "active" } });
    const b = await prisma.client.create({ data: { orgId, name: "Client B", status: "active" } });
    const siteA = await prisma.site.create({ data: { orgId, clientId: a.id, name: "a.example", url: "https://a.example", status: "active" } });

    // A real finding, scoped to client A's site (so it is a client-A risk).
    const f = await createInsight({ orgId, title: "korrith-eval-use: src/cert-watch.ts:42", severity: "high", sourceAgent: "sast", entityType: "site", entityId: siteA.id, actorType: "system" });
    check((await openCount(orgId)) === 1, "the new finding should be open and counted");

    // 1) Accept requires a rationale.
    const noRationale = await acceptInsight(orgId, f.id, { rationale: "  " });
    check(!noRationale.ok && /rationale/i.test(noRationale.error ?? ""), "accepting without a rationale must be refused");
    const tooShort = await acceptInsight(orgId, f.id, { rationale: "ok" });
    check(!tooShort.ok, "a too-short rationale must be refused");
    check((await prisma.insight.findUnique({ where: { id: f.id } }))?.status === "open", "a refused accept must leave the finding open");

    // 2) Accept with a real rationale records actor + timestamp + rationale, distinct state.
    const RATIONALE = "Legitimate by design: cert-watch must inspect broken external certificates, so rejectUnauthorized is intentionally false here.";
    const ok = await acceptInsight(orgId, f.id, { rationale: RATIONALE, actorId: "owner@korrith.com" });
    check(ok.ok, `a valid accept should succeed, got ${ok.error}`);
    const acceptedRow = await prisma.insight.findUnique({ where: { id: f.id } });
    check(acceptedRow?.status === "accepted", "accepted must be a distinct state");
    check(acceptedRow?.acceptanceRationale === RATIONALE && acceptedRow?.acceptedBy === "owner@korrith.com" && acceptedRow?.acceptedAt != null, "accept must record the rationale, actor and timestamp");

    // 3) Excluded from the open count / tiles, but NOT deleted.
    check((await openCount(orgId)) === 0, "an accepted finding must leave the open-findings count");
    check((await prisma.insight.count({ where: { orgId } })) === 1, "an accepted finding must NOT be deleted");

    // 4) Appears in the accepted-risks view, scoped per profile + audited.
    const estateAccepted = await acceptedRisksForScope(orgId, { kind: "estate" });
    check(estateAccepted.length === 1 && estateAccepted[0].rationale === RATIONALE, "the estate accepted-risks view must list the accepted risk with its rationale");
    const clientAAccepted = await acceptedRisksForScope(orgId, { kind: "client", clientId: a.id, siteIds: [siteA.id] });
    check(clientAAccepted.length === 1, "client A must see its own accepted risk");
    const clientBAccepted = await acceptedRisksForScope(orgId, { kind: "client", clientId: b.id, siteIds: [] });
    check(clientBAccepted.length === 0, "client B must NOT see client A's accepted risk");
    const audit = await prisma.auditEvent.findFirst({ where: { orgId, entityType: "insight", entityId: f.id, action: "insight.accepted" } });
    check(audit != null, "accepting must write an audit entry");

    // 5) Re-validation: a later sweep re-raises the SAME finding (same title+severity)
    //    -> stays accepted, NO duplicate open finding.
    const again = await createInsight({ orgId, title: "korrith-eval-use: src/cert-watch.ts:42", severity: "high", sourceAgent: "sast", entityType: "site", entityId: siteA.id, actorType: "system" });
    check(again.id === f.id && again.status === "accepted", "re-raising the same finding must keep the single accepted row, not duplicate it");
    check((await openCount(orgId)) === 0 && (await prisma.insight.count({ where: { orgId } })) === 1, "no duplicate open finding may be created for an accepted risk");

    // 5a) Material change (severity escalates) -> RE-OPENS, not silently accepted.
    const escalated = await createInsight({ orgId, title: "korrith-eval-use: src/cert-watch.ts:42", severity: "critical", sourceAgent: "sast", entityType: "site", entityId: siteA.id, actorType: "system" });
    check(escalated.id === f.id && escalated.status === "open" && escalated.severity === "critical", "a material signature change (severity escalation) must re-open the accepted finding");
    const reopened = await prisma.insight.findUnique({ where: { id: f.id } });
    check(reopened?.acceptanceRationale == null && reopened?.acceptSignature == null, "re-opening must clear the acceptance fields");
    check((await openCount(orgId)) === 1, "the re-opened finding must be back in the open count");
    const reopenAudit = await prisma.auditEvent.findFirst({ where: { orgId, entityType: "insight", entityId: f.id, action: "insight.reopened" } });
    check(reopenAudit != null, "re-opening must write an audit entry");
  } finally {
    await prisma.org.delete({ where: { id: orgId } });
  }

  if (problems.length) {
    console.error(`RISK-ACCEPTANCE FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Risk-acceptance OK: accepting requires a written rationale and records actor/timestamp; accepted is a distinct state excluded from the open count/tiles but kept in the auditable, per-profile accepted-risks view; re-raising the same finding keeps the single accepted row (no duplicate) while a material severity change re-opens it; and the SOC 2 / ISO 27001 mapping is surfaced.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
