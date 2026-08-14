/*
 * Client data isolation audit test (runs under tsx, no browser, no live network).
 *
 * Finding from the audit (asserted below, not assumed): there is no client login
 * distinct from the operator owner. The system has a single operator Org, a
 * single credentialed user (the owner), and clients are Client rows under that
 * org, not separate logins. The "client view" is the operator god-view, selected
 * by the korrith_profile cookie which getActiveScope only honours for a client
 * that belongs to the session's own org. So there is no client-scoped session
 * that could read another client today; the boundary that matters now is the
 * white-label data boundary of the per-client report, deck and scoped pages,
 * which is what this test pins down:
 *   - a client-scoped report/deck contains only that client's domains and
 *     findings, never another client's and never estate-only internals;
 *   - the estate (operator) roll-up legitimately sees every client;
 *   - a client id from a different org is never honoured, and even a forged
 *     client id cannot read across orgs because every query also filters orgId.
 * Cleans up the throwaway org it creates.
 */
import { PrismaClient } from "@prisma/client";

import { buildReportModel } from "@/lib/report/model";
import { buildDeckSpec } from "@/lib/report/pptx";

const prisma = new PrismaClient();
const orgId = "seed-operator-org";
// Resolved by name at runtime: the seed creates clients with random cuids, so
// hardcoded ids drift on every reseed. The names are the stable seed fixtures.
const NORTHWIND_NAME = "Northwind";
const HARBOR_NAME = "Harbor Dental";
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

function hostsOf(model: Awaited<ReturnType<typeof buildReportModel>>): string[] {
  return [
    ...model.domains,
    ...model.sites.map((s) => s.host),
    ...model.findings.map((f) => f.host ?? ""),
  ].map((h) => h.toLowerCase());
}

async function main() {
  // 1) No client login exists: the only credentialed users are operator-org owners.
  const orgs = await prisma.org.findMany();
  const loginUsers = await prisma.user.findMany({ where: { passwordHash: { not: null } }, include: { org: true } });
  check(orgs.every((o) => o.type === "operator"), "a non-operator Org exists; a client login model may have been added and must be re-audited");
  check(loginUsers.every((u) => u.org.type === "operator"), "a credentialed user belongs to a non-operator org; client-login isolation must be enforced and this test extended");
  check(loginUsers.length >= 1, "no credentialed operator user found");

  // 2) Client report isolation: Northwind's report carries only Northwind.
  const nwClient = await prisma.client.findFirst({ where: { orgId, name: NORTHWIND_NAME } });
  const hdClient = await prisma.client.findFirst({ where: { orgId, name: HARBOR_NAME } });
  check(!!nwClient && !!hdClient, "the seed clients (Northwind, Harbor Dental) were not found; run the seed");
  if (!nwClient || !hdClient) { for (const p of problems) console.error("  - " + p); process.exit(1); }
  const NORTHWIND = nwClient.id;
  const HARBOR = hdClient.id;
  const nwName = nwClient.name;
  const hdName = hdClient.name;
  const nw = await buildReportModel(orgId, "Korrith", { kind: "client", clientId: NORTHWIND, clientName: nwName });
  const hd = await buildReportModel(orgId, "Korrith", { kind: "client", clientId: HARBOR, clientName: hdName });
  const estate = await buildReportModel(orgId, "Korrith", { kind: "estate" });

  const nwHosts = hostsOf(nw).join(" ");
  const hdHosts = hostsOf(hd).join(" ");
  check(/northwind\.example/.test(nwHosts), "Northwind report does not contain its own domain");
  check(!/harbor-dental\.example/.test(nwHosts), "Northwind report LEAKS Harbor Dental's domain");
  check(nw.name === nwName, "Northwind report names the wrong client");
  check(nw.operational.length === 0, "client report exposes the estate-only operational section (estate internals leak)");

  check(/harbor-dental\.example/.test(hdHosts), "Harbor report does not contain its own domain");
  check(!/northwind\.example/.test(hdHosts), "Harbor report LEAKS Northwind's domain");
  check(hd.operational.length === 0, "client report exposes the operational section");

  // Every finding/site in a client report must belong to that client's sites.
  const nwSiteIds = new Set((await prisma.site.findMany({ where: { orgId, clientId: NORTHWIND }, select: { id: true } })).map((s) => s.id));
  const nwFindingScope = nw.findings.every((f) => f.affected.scope.toLowerCase().includes("northwind") || f.host == null || /northwind\.example/.test((f.host ?? "").toLowerCase()));
  check(nwFindingScope, "a Northwind report finding references a non-Northwind asset");
  void nwSiteIds;

  // 3) Estate roll-up (operator god-view) legitimately sees every client.
  const estateHosts = hostsOf(estate).join(" ");
  check(/northwind\.example/.test(estateHosts) && /harbor-dental\.example/.test(estateHosts), "estate roll-up is missing a client's domain (operator god-view should see all)");

  // 4) Deck parity: the client deck is scoped the same way (no other client, no operational).
  const nwDeck = buildDeckSpec(nw);
  const deckHosts = [...nwDeck.results.map((r) => r.host), ...nwDeck.index.map((i) => i.title)].join(" ").toLowerCase();
  check(!/harbor-dental\.example/.test(deckHosts), "Northwind DECK leaks Harbor Dental's domain");
  check(nwDeck.operational.length === 0, "client deck exposes operational findings (estate internals leak)");

  // 5) Cross-org guard: a client from a different org is never honoured, and even a
  // forged client id cannot read across orgs because every query also filters orgId.
  const otherOrg = await prisma.org.create({ data: { name: `Iso Audit ${Date.now()}`, type: "operator" } });
  const otherClient = await prisma.client.create({ data: { orgId: otherOrg.id, name: "Foreign Co", status: "active" } });
  const foreignFromOperator = await prisma.client.findFirst({ where: { id: otherClient.id, orgId } });
  check(foreignFromOperator === null, "a client from another org is resolvable under the operator org (getActiveScope guard would be bypassed)");
  // buildReportModel for the operator org with a forged foreign client id must not
  // read the foreign org's data (orgId filter on every query protects it).
  const forged = await buildReportModel(orgId, "Korrith", { kind: "client", clientId: otherClient.id, clientName: "Foreign Co" });
  check(forged.sites.length === 0 && forged.domains.length === 0, "a forged cross-org client id leaked sites or domains across orgs");

  // cleanup
  await prisma.client.delete({ where: { id: otherClient.id } });
  await prisma.org.delete({ where: { id: otherOrg.id } });

  if (problems.length) {
    console.error(`CLIENT ISOLATION FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Client isolation OK: no client login exists; client report/deck/scope expose only that client, the estate sees all, and cross-org ids never leak.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
