// Full-loop verification (dev only). Runs the real cert-watch agent against a
// local self-signed TLS endpoint expiring in ~5 days, then drives the human half
// of the loop and checks the audit trail. Run with the node_modules/@ -> src
// alias in place: npx tsx scripts/verify-loop.mts
import tls from "node:tls";
import fs from "node:fs";

import { prisma } from "@/lib/prisma";
import { runAgentForOrg } from "@/lib/agents/registry";
import { transitionInsight } from "@/lib/insights";
import { decideInitiative } from "@/lib/initiatives";

const ORG = "seed-operator-org";

function assert(cond: unknown, msg: string) {
  if (!cond) throw new Error(`FAIL: ${msg}`);
  console.log(`  ok: ${msg}`);
}

async function main() {
  // Local TLS endpoint with the short-lived cert.
  const server = tls.createServer(
    { key: fs.readFileSync("/tmp/certs/key.pem"), cert: fs.readFileSync("/tmp/certs/cert.pem") },
    (s) => s.end()
  );
  await new Promise<void>((r) => server.listen(8443, "127.0.0.1", r));

  // A client and a site whose domain points at the local endpoint.
  const client = await prisma.client.create({
    data: { orgId: ORG, name: "Loop Test Client", status: "active" },
  });
  const site = await prisma.site.create({
    data: { orgId: ORG, clientId: client.id, name: "Loop Test Site", status: "active" },
  });
  await prisma.domain.create({ data: { orgId: ORG, siteId: site.id, name: "localhost:8443" } });

  console.log("1) cert-watch runs on its own");
  const result = await runAgentForOrg("cert-watch", ORG);
  console.log(`   ${result.summary}`);

  const event = await prisma.event.findFirst({
    where: { orgId: ORG, entityType: "site", entityId: site.id, type: "tls.checked" },
    orderBy: { createdAt: "desc" },
  });
  assert(event, "cert-watch emitted a tls.checked event");
  const days = (event!.payload as { daysToExpiry: number }).daysToExpiry;
  assert(days >= 3 && days <= 6, `daysToExpiry computed from the real cert (${days})`);

  const insight = await prisma.insight.findFirst({
    where: { orgId: ORG, entityType: "site", entityId: site.id, sourceAgent: "cert-watch" },
  });
  assert(insight, "cert-watch raised an insight");
  assert(insight!.severity === "critical", `severity scales with days remaining (${insight!.severity})`);
  assert(Boolean(insight!.recommendation), "insight carries a drafted recommendation");

  const initiative = await prisma.initiative.findFirst({
    where: { orgId: ORG, insightId: insight!.id, status: "pending" },
  });
  assert(initiative, "Argus proposed an initiative tied to the insight");

  console.log("2) the finding appears for a human (open insight + pending initiative) -- verified above");

  console.log("3) a human acknowledges the insight");
  await transitionInsight(ORG, insight!.id, "acknowledged", { actorType: "user", actorId: "tester" });
  const ack = await prisma.insight.findUnique({ where: { id: insight!.id } });
  assert(ack!.status === "acknowledged", "insight moved to acknowledged");

  console.log("4) a human approves the initiative");
  await decideInitiative(ORG, initiative!.id, "approved", "tester@korrith.com", { actorType: "user", actorId: "tester" });
  const decided = await prisma.initiative.findUnique({ where: { id: initiative!.id } });
  assert(decided!.status === "done", "approved initiative ran through to done (phase 1 stub)");

  console.log("5) every step is in the audit log");
  const audit = await prisma.auditEvent.findMany({ where: { orgId: ORG }, orderBy: { createdAt: "asc" } });
  const actions = audit.map((a) => a.action);
  for (const a of [
    "insight.created",
    "initiative.proposed",
    "agent.ran",
    "insight.acknowledged",
    "initiative.approved",
    "initiative.executing",
    "initiative.done",
  ]) {
    assert(actions.includes(a), `audit recorded ${a}`);
  }

  server.close();
  await prisma.$disconnect();
  console.log("\nLOOP PASS");
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
