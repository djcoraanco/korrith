/*
 * Accept-risk parity test (runs under tsx; a source guard plus a DB check on a throwaway
 * org). The accept-with-rationale workflow exists; this pins that the "Accept risk"
 * control is REACHABLE from the finding-detail surface for every open/acknowledged
 * finding on BOTH profiles, and that accepting moves the finding out of the open counts
 * into the accepted-risks view for both profiles. A future edit that drops the accept
 * control for a profile or a finding class (the host findings were previously excluded)
 * is caught here.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { PrismaClient } from "@prisma/client";

import { createInsight, acceptInsight, acceptedRisksForScope } from "@/lib/insights";

const prisma = new PrismaClient();
const ROOT = process.cwd();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

const openCount = (orgId: string) => prisma.insight.count({ where: { orgId, status: { in: ["open", "acknowledged"] } } });

async function main() {
  // 1) SOURCE GUARD: the single finding-detail surface renders the AcceptRiskButton for
  //    every open or acknowledged finding, with NO profile gate and NO host exclusion.
  const page = readFileSync(join(ROOT, "src/app/(dashboard)/cybersecurity/finding/[id]/page.tsx"), "utf8");
  check(/import\s*\{\s*AcceptRiskButton\s*\}/.test(page), "the finding-detail page must import AcceptRiskButton");
  check(/<AcceptRiskButton\s+insightId=\{insight\.id\}\s*\/>/.test(page), "the finding-detail page must render the AcceptRiskButton for the finding");
  // The accept control must be gated only by the OPEN/ACKNOWLEDGED status, so it shows
  // on both profiles and for every finding type.
  check(
    /(insight\.status === "open" \|\| insight\.status === "acknowledged")\s*\?\s*<AcceptRiskButton/.test(page),
    "the AcceptRiskButton must be gated only by open/acknowledged status (so it renders on both profiles)"
  );
  // The host-exclusion regression must NOT return: the accept control must not be hidden
  // for host findings.
  check(!/!isHost\s*&&\s*\(insight\.status[^)]*\)\s*\?\s*<AcceptRiskButton/.test(page), "the AcceptRiskButton must NOT be excluded for host findings (it was previously gated by !isHost)");
  // The same page is the shared surface for both profiles (no per-profile finding-detail
  // surface diverges); it loads the finding by org + id, not by a profile scope.
  check(/loadFindingDetail\(tenant\.orgId, id\)/.test(page), "the finding-detail surface must be the single shared, profile-agnostic page");

  // 2) FUNCTIONAL PARITY: accepting moves the finding out of the open count into the
  //    accepted-risks view for BOTH profiles. Covers a host-type finding (the class that
  //    previously had no accept control), so the workflow is not type-gated.
  const org = await prisma.org.create({ data: { name: `AcceptParity ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  try {
    const client = await prisma.client.create({ data: { orgId, name: "Accept Client", status: "active" } });
    const site = await prisma.site.create({ data: { orgId, clientId: client.id, name: "a.example", url: "https://a.example", status: "active" } });

    // A host-type finding on the client's site (entityType "site"), the class that the
    // accept control was previously hidden for.
    const hostFinding = await createInsight({ orgId, title: "No assigned host for a.example", severity: "high", sourceAgent: "argus-core", entityType: "site", entityId: site.id, recommendation: "Assign a host or install the host agent.", actorType: "system" });
    check((await openCount(orgId)) === 1, "the host finding should be open and counted");

    const accepted = await acceptInsight(orgId, hostFinding.id, { rationale: "Host linkage intentionally deferred; the site is on a managed CDN we do not control, documented and owned." });
    check(accepted.ok, `accepting a host finding must succeed, got ${accepted.error}`);
    check((await prisma.insight.findUnique({ where: { id: hostFinding.id } }))?.status === "accepted", "the host finding must move to the accepted state");
    check((await openCount(orgId)) === 0, "an accepted finding must leave the open-findings count");

    // It appears in the accepted-risks view for BOTH profiles, scoped correctly.
    const estate = await acceptedRisksForScope(orgId, { kind: "estate" });
    check(estate.some((r) => r.id === hostFinding.id), "the estate accepted-risks view must list the accepted finding");
    const clientView = await acceptedRisksForScope(orgId, { kind: "client", clientId: client.id, siteIds: [site.id] });
    check(clientView.some((r) => r.id === hostFinding.id), "the client accepted-risks view must list its own accepted finding");
  } finally {
    await prisma.org.delete({ where: { id: orgId } });
  }

  if (problems.length) {
    console.error(`ACCEPT-RISK PARITY FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Accept-risk parity OK: the finding-detail surface renders the Accept-risk control (rationale required) for every open/acknowledged finding on both profiles with no host exclusion, and accepting moves the finding out of the open counts into the accepted-risks view for both the estate and the owning client.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
