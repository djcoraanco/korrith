/*
 * Delete-custom-agents test (runs under tsx; no browser).
 *
 * A custom (scaffold) agent is deletable by the operator: deleting it removes its
 * registration from the spine, cleans up its heartbeat trail so the scheduler does
 * not tick a ghost, and corrects the "N enabled / M custom" counts. Builtins are
 * protected SERVER-SIDE: a delete targeting a builtin (or an unknown/absent agent)
 * is refused, not silently ignored. Cleans up the throwaway org it creates.
 */
import { PrismaClient } from "@prisma/client";

import {
  createCustomAgent,
  deleteCustomAgent,
  listInternalAgents,
  scheduledAgents,
  ProtectedAgentError,
} from "@/lib/agents/control";
import { runAgentForOrg } from "@/lib/agents/registry";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

async function main() {
  const org = await prisma.org.create({ data: { name: `Agent Delete Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;

  // 1) Create a custom agent and run it several times so it has a real, multi-entry
  //    heartbeat trail (a prod scaffold that has been heartbeating for a while).
  const agentId = await createCustomAgent(orgId, { name: "Throwaway Probe", cadenceMinutes: 60 });
  for (let i = 0; i < 3; i++) await runAgentForOrg(agentId, orgId, { manual: true });

  const before = await listInternalAgents(orgId);
  const customBefore = before.filter((a) => a.kind === "custom").length;
  check(before.some((a) => a.agentId === agentId), "the custom agent should be listed before deletion");
  check(customBefore === 1, `expected 1 custom agent before deletion, got ${customBefore}`);
  const heartbeatsBefore = await prisma.event.count({ where: { orgId, source: agentId, type: "agent.heartbeat" } });
  check(heartbeatsBefore >= 3, `the custom agent should have a multi-entry heartbeat trail, got ${heartbeatsBefore}`);
  check((await scheduledAgents()).some((s) => s.agentId === agentId), "the custom agent should be in the scheduler set before deletion");

  // 2) Delete it: it RETURNS (does not hang on "deleting"), and the registration,
  //    the whole heartbeat trail and the scheduler presence are all gone. A 10s
  //    budget proves it completes promptly rather than hanging.
  const started = Date.now();
  await Promise.race([
    deleteCustomAgent(orgId, agentId, null),
    new Promise((_r, rej) => setTimeout(() => rej(new Error("deleteCustomAgent hung (>10s)")), 10_000)),
  ]);
  check(Date.now() - started < 10_000, "deleteCustomAgent must complete promptly, never hang on deleting");

  const defAfter = await prisma.agentDefinition.findUnique({ where: { orgId_agentId: { orgId, agentId } } });
  check(defAfter === null, "the agent registration should be gone from the spine after deletion");
  const heartbeatsAfter = await prisma.event.count({ where: { orgId, source: agentId, type: "agent.heartbeat" } });
  check(heartbeatsAfter === 0, `the heartbeat trail should be cleaned up after deletion, ${heartbeatsAfter} left (scheduler would tick a ghost)`);
  const after = await listInternalAgents(orgId);
  check(!after.some((a) => a.agentId === agentId), "the deleted agent must no longer be listed");
  check(after.filter((a) => a.kind === "custom").length === 0, "the custom count must correct to 0 after deletion");
  check(!(await scheduledAgents()).some((s) => s.agentId === agentId), "the scheduler set must not include the deleted agent");
  const deletedAudit = await prisma.auditEvent.count({ where: { orgId, entityType: "agent", entityId: agentId, action: "agent.deleted" } });
  check(deletedAudit === 1, "an agent.deleted entry should be recorded in the audit log");

  // 3) Builtins are protected server-side: a delete targeting a builtin is refused.
  let refusedBuiltin = false;
  try {
    await deleteCustomAgent(orgId, "cert-watch", null);
  } catch (e) {
    refusedBuiltin = e instanceof ProtectedAgentError;
  }
  check(refusedBuiltin, "a server-side delete targeting a builtin (cert-watch) must be refused");
  const stillThere = await listInternalAgents(orgId);
  for (const id of ["cert-watch", "argus-core", "site-posture"]) {
    check(stillThere.some((a) => a.agentId === id && a.kind === "builtin"), `builtin ${id} must still be present and undeletable`);
    const row = stillThere.find((a) => a.agentId === id);
    check(row != null && row.isScaffold === false, `builtin ${id} must not be a scaffold (no delete control)`);
  }

  // 4) An unknown / absent agent id is also refused, not silently ignored.
  let refusedUnknown = false;
  try {
    await deleteCustomAgent(orgId, "custom-does-not-exist", null);
  } catch (e) {
    refusedUnknown = e instanceof ProtectedAgentError;
  }
  check(refusedUnknown, "a delete targeting an absent agent must be refused");

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`AGENT DELETE FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Agent delete OK: a custom agent deletes cleanly (registration and heartbeat trail gone, scheduler set and counts corrected, audited); builtins are not scaffolds, carry no delete control, and a server-side delete attempt on a builtin or an absent agent is refused.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
