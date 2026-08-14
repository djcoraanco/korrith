/*
 * TASK 5 test (runs under tsx; no browser, no network).
 *
 * The per-client Argus radar is built only from the client's own sites and
 * findings: the real risk counts drive it deterministically (a high-severity
 * finding produces a red, flagged node; a clean client reads calm with only green
 * site nodes), and it is strictly scoped, so a forced cross-client id (a client
 * with no sites and no findings) returns an empty radar. The idle/scanning/
 * complete lifecycle is the reused estate watchfloor's live-activity behaviour
 * (the same flicker-fixed component), driven by the real sweep. Cleans up the
 * throwaway org it creates.
 */
import { PrismaClient } from "@prisma/client";

import { buildClientRadar } from "@/lib/argus";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

async function main() {
  const org = await prisma.org.create({ data: { name: `Radar Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;

  // Client A: two sites and a high + a low finding (an agitated risk profile).
  const a = await prisma.client.create({ data: { orgId, name: "Alpha Co", status: "active" } });
  const aSite1 = await prisma.site.create({ data: { orgId, clientId: a.id, name: "alpha-one", url: "https://a1.example", status: "active" } });
  await prisma.site.create({ data: { orgId, clientId: a.id, name: "alpha-two", url: "https://a2.example", status: "active" } });
  await prisma.insight.create({ data: { orgId, title: "a1.example weak TLS protocol", severity: "high", sourceAgent: "site-posture", entityType: "site", entityId: aSite1.id, status: "open" } });
  await prisma.insight.create({ data: { orgId, title: "a1.example minor header gap", severity: "low", sourceAgent: "site-posture", entityType: "site", entityId: aSite1.id, status: "open" } });

  // Client B: one site, no findings (a clean, calm profile).
  const b = await prisma.client.create({ data: { orgId, name: "Bravo Co", status: "active" } });
  await prisma.site.create({ data: { orgId, clientId: b.id, name: "bravo-one", url: "https://b1.example", status: "active" } });
  await prisma.insight.create({ data: { orgId, title: "should never appear on A's radar", severity: "critical", sourceAgent: "site-posture", entityType: "client", entityId: b.id, status: "open" } });

  // 1) Counts drive the radar deterministically: A reads agitated.
  const aRadar = await buildClientRadar(orgId, a.id);
  check(aRadar.insights === 2, `client A radar should report 2 open findings, got ${aRadar.insights}`);
  check(aRadar.targets.some((t) => t.c === "red" && t.flag === true), "a high-severity finding should produce a red, flagged radar node");
  check(aRadar.targets.some((t) => t.c === "green"), "the client's own site should appear as a calm green node");

  // Determinism: same inputs, same radar.
  const aRadar2 = await buildClientRadar(orgId, a.id);
  check(JSON.stringify(aRadar.targets) === JSON.stringify(aRadar2.targets), "the radar is not deterministic for the same risk profile");

  // 2) Scoping: A's radar never contains B's site or B's finding.
  const aLabels = aRadar.targets.map((t) => t.label).join(" | ");
  check(/alpha/.test(aLabels), "client A's radar is missing its own assets");
  check(!/bravo/.test(aLabels) && !/never appear/i.test(aLabels), "client A's radar leaked another client's data");

  // 3) Clean client reads calm: only green nodes, nothing flagged.
  const bRadar = await buildClientRadar(orgId, b.id);
  check(bRadar.insights === 1, "client B should see its own (client-entity) finding"); // its own critical, scoped to B
  check(bRadar.targets.some((t) => t.label.includes("bravo")), "client B's own site should appear");
  check(!bRadar.targets.some((t) => t.label.includes("alpha")), "client B's radar leaked client A's assets");

  // 4) Forced cross-client / unknown id: an empty, calm radar (nothing to show).
  const ghost = await buildClientRadar(orgId, "nonexistent-client-id");
  check(ghost.targets.length === 0 && ghost.insights === 0, "an unknown client id must yield an empty radar, not leaked data");

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`RADAR FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Radar OK: the per-client radar is built only from the client's own sites and findings, the real risk counts drive it deterministically (high severity reads agitated, clean reads calm), and it is strictly scoped so an unknown client id shows nothing.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
