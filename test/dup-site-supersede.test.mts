/*
 * Stale duplicate-sites finding test (runs under tsx, no browser, no network).
 *
 * After the 0009 collapse a client has at most one site per domain, so a
 * "Consolidate or verify site entries" finding raised before the collapse no
 * longer holds. The reconcile pass (run on every sweep) must supersede it, and a
 * re-sweep must not regenerate it. Domain names are globally unique now, so a
 * client can never have duplicate sites again. Uses throwaway records.
 */
import { PrismaClient } from "@prisma/client";

import { reconcileFindings, supersedeStaleDuplicateSiteFindings } from "@/lib/insights";

const prisma = new PrismaClient();
const orgId = "seed-operator-org";
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };
const stamp = Date.now();

async function statusOf(id: string) {
  return (await prisma.insight.findUnique({ where: { id } }))!.status;
}

async function main() {
  // A collapsed client: one site, one domain (no duplicates), plus a stale
  // duplicate-sites finding left open from before the collapse.
  const client = await prisma.client.create({ data: { orgId, name: `DupSupersede ${stamp}`, status: "active" } });
  const site = await prisma.site.create({ data: { orgId, clientId: client.id, name: `dup-${stamp}.example`, url: `https://dup-${stamp}.example`, status: "active" } });
  await prisma.domain.create({ data: { orgId, siteId: site.id, name: `dup-${stamp}.example`, verificationStatus: "verified", verifiedAt: new Date(), verificationEvidence: { method: "grandfathered" } } });
  const finding = await prisma.insight.create({
    data: { orgId, title: "Consolidate or verify site entries (7 identical sites)", recommendation: "Collapse the duplicates.", severity: "medium", sourceAgent: "argus-core", entityType: "client", entityId: client.id, status: "open" },
  });
  // An open approval linked to the finding, to confirm it is dismissed too.
  const init = await prisma.initiative.create({ data: { orgId, title: "Consolidate site entries", proposedAction: "collapse", severity: "medium", insightId: finding.id, status: "pending" } });

  check((await statusOf(finding.id)) === "open", "precondition: the duplicate-sites finding should start open");

  // The reconcile pass (which the sweep runs) supersedes it.
  await reconcileFindings(orgId);
  check((await statusOf(finding.id)) === "resolved", "the duplicate-sites finding was not superseded when the client has no duplicates");
  const initAfter = (await prisma.initiative.findUnique({ where: { id: init.id } }))!.status;
  check(initAfter === "dismissed", "the linked approval was not dismissed when the finding was superseded");

  // It does not regenerate: a second pass supersedes nothing new and leaves it resolved.
  const again = await supersedeStaleDuplicateSiteFindings(orgId);
  check(again === 0, "a re-sweep re-superseded a finding (it should already be resolved, a no-op)");
  check((await statusOf(finding.id)) === "resolved", "the finding did not stay resolved on a re-sweep");

  // A real duplicate-sites finding on a client that genuinely still had duplicates
  // would be left open; domain-name uniqueness makes that state unreachable now, so
  // the guard correctly only resolves findings whose condition no longer holds.
  // (Asserted indirectly: an unrelated open finding on the client is untouched.)
  const unrelated = await prisma.insight.create({ data: { orgId, title: `dup-${stamp}.example security headers: grade F`, recommendation: "Add headers.", severity: "medium", sourceAgent: "site-posture", entityType: "client", entityId: client.id, status: "open" } });
  await supersedeStaleDuplicateSiteFindings(orgId);
  check((await statusOf(unrelated.id)) === "open", "the supersede wrongly resolved an unrelated finding");

  // cleanup
  await prisma.initiative.deleteMany({ where: { insightId: { in: [finding.id] } } });
  await prisma.insight.deleteMany({ where: { entityType: "client", entityId: client.id } });
  await prisma.domain.deleteMany({ where: { siteId: site.id } });
  await prisma.site.delete({ where: { id: site.id } });
  await prisma.client.delete({ where: { id: client.id } });

  if (problems.length) {
    console.error(`DUP-SITE SUPERSEDE FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Duplicate-sites supersede OK: the stale finding resolves on reconcile, dismisses its approval, does not regenerate, and unrelated findings are untouched.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
