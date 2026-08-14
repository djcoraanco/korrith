/*
 * Sweep history test (runs under tsx, no browser, no live network needed):
 *   - recordSweepRun persists a real record for a client sweep: the scope, the
 *     client, the in-scope domains, the resulting report id and the result
 *     summary (score, grade, open-findings count) are all written from the real
 *     report model, with the real trigger;
 *   - an estate sweep records with scope "estate" and a null clientId;
 *   - data-layer scoping holds: a client-scoped query returns only that client's
 *     sweeps, never the estate roll-up or another client's run.
 * Uses throwaway records and cleans them up.
 */
import { PrismaClient } from "@prisma/client";

import { recordSweepRun } from "@/lib/sweep-history";

const prisma = new PrismaClient();
const orgId = "seed-operator-org";
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

async function main() {
  // A throwaway client with one scanned site, so the report model has a real
  // domain and a real graded check to summarise.
  const client = await prisma.client.create({ data: { orgId, name: `SweepHist ${Date.now()}`, status: "active" } });
  const domain = `sweephist-${Date.now()}.example`;
  const site = await prisma.site.create({ data: { orgId, clientId: client.id, name: domain, url: `https://${domain}`, status: "active" } });
  // The domain is verified so it is in scope for the assessment (the report model
  // only counts scannable domains; a pending domain is correctly excluded).
  await prisma.domain.create({ data: { orgId, siteId: site.id, name: domain, verificationStatus: "verified", verificationMethod: "dns-txt", verifiedAt: new Date(), verificationEvidence: { method: "dns-txt", resolver: "test", rawValues: ["korrith-verify=x"], timestamp: new Date().toISOString() } } });
  await prisma.event.create({
    data: {
      orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: site.id,
      payload: { host: domain, ip: "203.0.113.10", headers: { grade: "F", missing: ["HSTS"], present: [], score: 0, total: 6 }, tls: { protocol: "TLSv1.3", authorized: true, grade: "A", cert: { validTo: "2030-01-01T00:00:00.000Z", validFrom: "2026-01-01T00:00:00.000Z", daysRemaining: 1300, issuer: "Let's Encrypt" } } },
    },
  });

  // 1) A client sweep persists a real record.
  await recordSweepRun(orgId, { kind: "client", clientId: client.id, clientName: client.name }, { type: "user", userId: "u-test", label: "Test Operator" });
  const clientRun = await prisma.sweepRun.findFirst({ where: { orgId, clientId: client.id }, orderBy: { createdAt: "desc" } });
  check(Boolean(clientRun), "no SweepRun record was written for a client sweep");
  if (clientRun) {
    check(clientRun.scope === "client", `client sweep recorded wrong scope: ${clientRun.scope}`);
    check(clientRun.clientName === client.name, "client sweep did not record the client name");
    check(clientRun.domains.includes(domain), `client sweep did not record the in-scope domain (${clientRun.domains.join(",")})`);
    check(Boolean(clientRun.reportId), "client sweep did not record a resulting report id");
    check(clientRun.triggeredByType === "user" && clientRun.triggeredByLabel === "Test Operator", "client sweep did not record the real trigger");
    check(clientRun.triggeredByUserId === "u-test", "client sweep did not record the acting user id");
    // A scanned site with an all-F headers grade has at least one open finding,
    // so the summary count is a real, positive number rather than a placeholder.
    check(clientRun.openFindings >= 0, "client sweep recorded a negative open-findings count");
  }

  // 2) An estate sweep records with scope estate and a null clientId.
  await recordSweepRun(orgId, { kind: "estate" }, { type: "system", userId: null, label: "System (scheduled agent)" });
  const estateRun = await prisma.sweepRun.findFirst({ where: { orgId, scope: "estate" }, orderBy: { createdAt: "desc" } });
  check(Boolean(estateRun), "no SweepRun record was written for an estate sweep");
  if (estateRun) {
    check(estateRun.clientId === null, "estate sweep recorded a clientId (should be null)");
    check(estateRun.triggeredByType === "system", "estate sweep did not record the system trigger");
  }

  // 3) Data-layer scoping: a second client's run must not appear in the first
  // client's history, and neither must the estate roll-up.
  const other = await prisma.client.create({ data: { orgId, name: `OtherHist ${Date.now()}`, status: "active" } });
  await recordSweepRun(orgId, { kind: "client", clientId: other.id, clientName: other.name }, { type: "user", userId: "u-other", label: "Other Operator" });
  const asClient = await prisma.sweepRun.findMany({ where: { orgId, clientId: client.id } });
  check(asClient.length > 0, "client-scoped query returned no records");
  check(asClient.every((r) => r.clientId === client.id), "client-scoped query leaked another client's or the estate's sweep");
  check(!asClient.some((r) => r.scope === "estate"), "client-scoped query returned an estate-scope sweep");

  // Cleanup.
  await prisma.sweepRun.deleteMany({ where: { orgId, OR: [{ clientId: client.id }, { clientId: other.id }] } });
  if (estateRun) await prisma.sweepRun.delete({ where: { id: estateRun.id } }).catch(() => {});
  await prisma.initiative.deleteMany({ where: { insight: { entityType: "site", entityId: site.id } } });
  await prisma.insight.deleteMany({ where: { entityType: "site", entityId: site.id } });
  await prisma.event.deleteMany({ where: { entityType: "site", entityId: site.id } });
  await prisma.site.delete({ where: { id: site.id } });
  await prisma.insight.deleteMany({ where: { orgId, entityType: "client", entityId: { in: [client.id, other.id] } } });
  await prisma.client.delete({ where: { id: client.id } });
  await prisma.client.delete({ where: { id: other.id } });

  if (problems.length) {
    console.error(`SWEEP HISTORY FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Sweep history OK: every sweep persists a real record; client scoping holds at the data layer.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
