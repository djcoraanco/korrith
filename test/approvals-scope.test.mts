/*
 * TASK 6 test (runs under tsx; no browser, no network).
 *
 * Scope consistency: the approvals page and the Argus sidebar must read the same
 * scoped queries, so their pending and decided counts match for a given scope and
 * a client scope never includes another client's proposals. Suppression: the
 * speculative host-absence / monitoring-absence family is recognised (and not real
 * external findings), and such a proposal is dropped from the pending stream by
 * the coherence backstop. Cleans up the throwaway org it creates.
 */
import { PrismaClient } from "@prisma/client";

import {
  listInitiativesForClient,
  pendingInitiativeCountForClient,
  countInitiativesForClient,
  pendingInitiativeCount,
} from "@/lib/initiatives";
import { reconcileFindings, isSpeculativeHostAbsence } from "@/lib/insights";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

async function findingWithProposal(orgId: string, clientId: string, siteId: string, title: string) {
  const insight = await prisma.insight.create({
    data: { orgId, title, severity: "high", sourceAgent: "site-posture", entityType: "site", entityId: siteId, status: "open", recommendation: "Fix it." },
  });
  await prisma.initiative.create({
    data: { orgId, title: `Address: ${title}`, proposedAction: "Fix it", severity: "high", sourceAgent: "site-posture", insightId: insight.id, status: "pending" },
  });
  return insight;
}

async function main() {
  const org = await prisma.org.create({ data: { name: `Approvals Scope ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const a = await prisma.client.create({ data: { orgId, name: "Alpha Co", status: "active" } });
  const b = await prisma.client.create({ data: { orgId, name: "Bravo Co", status: "active" } });
  const aSite = await prisma.site.create({ data: { orgId, clientId: a.id, name: "Alpha Site", url: "https://a.example", status: "active" } });
  const bSite = await prisma.site.create({ data: { orgId, clientId: b.id, name: "Bravo Site", url: "https://b.example", status: "active" } });
  const aSiteIds = [aSite.id];
  const bSiteIds = [bSite.id];

  // One real graded finding + proposal for each client.
  await findingWithProposal(orgId, a.id, aSite.id, "a.example weak TLS protocol (TLS 1.0)");
  await findingWithProposal(orgId, b.id, bSite.id, "b.example missing security headers");

  await reconcileFindings(orgId);

  // 1) Scope consistency: a client scope sees only its own proposals.
  const aPending = await pendingInitiativeCountForClient(orgId, a.id, aSiteIds);
  const bPending = await pendingInitiativeCountForClient(orgId, b.id, bSiteIds);
  check(aPending === 1, `client A should have 1 pending proposal, got ${aPending}`);
  check(bPending === 1, `client B should have 1 pending proposal, got ${bPending}`);
  const orgPending = await pendingInitiativeCount(orgId);
  check(orgPending === 2, `the estate (unscoped) should see both clients' 2 proposals, got ${orgPending}`);

  const aList = await listInitiativesForClient(orgId, a.id, aSiteIds, ["pending"]);
  check(aList.length === 1 && aList.every((i) => i.insight?.entityId === aSite.id), "client A's proposal list leaked another client's proposal");
  check(!aList.some((i) => i.insight?.entityId === bSite.id), "client A's list contains client B's proposal");
  const aDecided = await countInitiativesForClient(orgId, a.id, aSiteIds, ["approved", "executing", "done", "dismissed"]);
  check(aDecided === 0, `client A should have 0 decided proposals, got ${aDecided}`);

  // 2) Suppression family is recognised; real external findings are not.
  const family = [
    "No security telemetry visible for Acme",
    "Acme has no documented protections",
    "No security controls visible for the client",
    "Site has no host configured",
    "Verify the HTTPS/TLS baseline for this client",
    "Active client with zero sites",
    "New client Acme has no sites yet",
    "Establish a security baseline",
  ];
  for (const f of family) check(isSpeculativeHostAbsence(f), `the host-absence family was not recognised: "${f}"`);
  const real = [
    "a.example weak TLS protocol (TLS 1.0)",
    "missing security headers (HSTS, CSP)",
    "DMARC policy is p=none",
    "subdomain takeover risk: dangling CNAME",
    "exposed service: ssh on port 22",
  ];
  for (const r of real) check(!isSpeculativeHostAbsence(r), `a real external finding was wrongly flagged as host-absence: "${r}"`);

  // 3) Backstop: a speculative host-absence proposal is dropped from the pending
  //    stream and its approval dismissed on reconcile.
  const spec = await prisma.insight.create({
    data: { orgId, title: "No security telemetry visible for Alpha Co; verify the hosting baseline", severity: "high", sourceAgent: "argus-core", entityType: "client", entityId: a.id, status: "open", recommendation: "Its posture cannot be confirmed and may be unprotected." },
  });
  const specInit = await prisma.initiative.create({
    data: { orgId, title: "Address: no security telemetry", proposedAction: "verify baseline", severity: "high", sourceAgent: "argus-core", insightId: spec.id, status: "pending" },
  });
  await reconcileFindings(orgId);
  const specAfter = await prisma.insight.findUnique({ where: { id: spec.id } });
  const specInitAfter = await prisma.initiative.findUnique({ where: { id: specInit.id } });
  check(specAfter?.status === "resolved", "a speculative host-absence finding was not dropped by the coherence backstop");
  check(specInitAfter?.status === "dismissed", "the speculative proposal's approval was not dismissed");
  const aPendingAfter = await pendingInitiativeCountForClient(orgId, a.id, aSiteIds);
  check(aPendingAfter === 1, `client A's pending count must exclude the suppressed family item, got ${aPendingAfter}`);

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`APPROVALS SCOPE FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Approvals scope OK: scoped proposal counts match per scope and exclude other clients, the host-absence family is recognised without touching real external findings, and a speculative proposal is dropped from the pending stream with its approval dismissed.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
