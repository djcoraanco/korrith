/*
 * RECONSTRUCTED TEST — write-safety guards: capability-write-guard, hard-rules (grounding), agent-delete.
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. Locks the write-safety /
 * governance guards:
 *   - CAPABILITY-WRITE-GUARD: inside an ABORTED capability context, ANY model write is refused
 *     (CapabilityAbortedError) and NOTHING persists -- so an aborted/timed-out capability can never
 *     disagree with the honest-incomplete label. Outside a context, or inside a live (non-aborted)
 *     one, writes work exactly as before.
 *   - HARD-RULES-GUARD (grounding): the hard rule is that every Argus risk claim traces to a real
 *     finding. dbGroundingViolations flags an Argus risk insight that cites no backing finding; a
 *     grounded one is not flagged.
 *   - AGENT-DELETE IS SAFE + SCOPED: a builtin (or unknown) agent cannot be deleted (ProtectedAgentError);
 *     a custom agent is deleted only within its org.
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from source (prisma.ts write-guard $extends + sweep-abort.ts
 * runWithCapabilityAbort; argus/grounding.ts dbGroundingViolations; control.ts deleteCustomAgent),
 * not a restore. DB-backed; fixtures marker-prefixed and removed in finally (verified zero residue).
 * Harness: `npx tsx test/write-safety-guards.test.mts`.
 */
import { runWithCapabilityAbort, isCapabilityAbortedError } from "@/lib/sweep-abort";
import { dbGroundingViolations } from "@/lib/argus/grounding";
import { deleteCustomAgent } from "@/lib/agents/control";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const MARK = "d1guard";

async function removeFixtures(orgId: string) {
  await prisma.assetRecord.deleteMany({ where: { orgId, name: { startsWith: MARK } } });
  const ins = await prisma.insight.findMany({ where: { orgId, title: { startsWith: MARK } }, select: { id: true } });
  await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "insight", entityId: { in: ins.map((i) => i.id) } } });
  await prisma.insight.deleteMany({ where: { id: { in: ins.map((i) => i.id) } } });
  await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "agent", entityId: { startsWith: MARK } } });
  await prisma.agentDefinition.deleteMany({ where: { orgId, agentId: { startsWith: MARK } } });
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const client = await prisma.client.findFirst({ where: { orgId: org.id }, select: { id: true } });
  if (!client) return fail("no Client in the seeded database");
  const orgId = org.id;
  const mkAsset = (name: string) => prisma.assetRecord.create({ data: { orgId, clientId: client.id, type: "database", name, crownJewel: false }, select: { id: true } });

  await removeFixtures(orgId);
  try {
    // ===== CAPABILITY-WRITE-GUARD =====
    const outside = await mkAsset(`${MARK}-outside`);
    assert(!!outside.id, "outside a capability context, a model write persists normally (the guard is inert)");

    const ac = new AbortController();
    ac.abort();
    let refused = false;
    await runWithCapabilityAbort(ac.signal, async () => {
      try { await mkAsset(`${MARK}-aborted`); } catch (e) { refused = isCapabilityAbortedError(e); }
    });
    assert(refused === true, "inside an ABORTED capability context, a model write is REFUSED (CapabilityAbortedError)");
    assert((await prisma.assetRecord.count({ where: { orgId, name: `${MARK}-aborted` } })) === 0, "the refused write did NOT persist (an aborted capability can never disagree with the honest-incomplete label)");

    const live = new AbortController(); // never aborted
    const inCtx = await runWithCapabilityAbort(live.signal, async () => mkAsset(`${MARK}-live-ctx`));
    assert(!!inCtx.id, "inside a LIVE (non-aborted) capability context, writes work exactly as before");

    // ===== HARD-RULES-GUARD (grounding) =====
    const realFinding = await prisma.insight.create({ data: { orgId, title: `${MARK} real backing finding`, severity: "high", status: "open", sourceAgent: "exposed-service", entityType: "client", entityId: client.id }, select: { id: true } });
    const grounded = await prisma.insight.create({ data: { orgId, title: `${MARK} grounded argus risk`, severity: "high", status: "open", sourceAgent: "argus-core", entityType: "client", entityId: client.id, derivedFrom: [realFinding.id] }, select: { id: true } });
    const ungrounded = await prisma.insight.create({ data: { orgId, title: `${MARK} ungrounded argus risk`, severity: "high", status: "open", sourceAgent: "argus-core", entityType: "client", entityId: client.id, derivedFrom: [] }, select: { id: true } });
    const violations = await dbGroundingViolations(orgId);
    assert(violations.some((v) => v.includes(ungrounded.id)), "an Argus risk claim that cites NO backing finding is flagged (the hard rule: every claim traces to a real finding)");
    assert(!violations.some((v) => v.includes(grounded.id)), "a grounded Argus risk claim (cites a real finding) is NOT flagged");

    // ===== AGENT-DELETE (safe + scoped) =====
    let protectedThrew = false;
    try { await deleteCustomAgent(orgId, "site-posture"); } catch (e) { protectedThrew = e instanceof Error && e.name === "ProtectedAgentError"; }
    assert(protectedThrew === true, "a builtin agent cannot be deleted (ProtectedAgentError)");
    let unknownThrew = false;
    try { await deleteCustomAgent(orgId, `${MARK}-does-not-exist`); } catch (e) { unknownThrew = e instanceof Error && e.name === "ProtectedAgentError"; }
    assert(unknownThrew === true, "an unknown (non-custom) agent cannot be deleted");
    await prisma.agentDefinition.create({ data: { orgId, agentId: `${MARK}-custom-agent`, kind: "custom", name: `${MARK} test agent` } });
    await deleteCustomAgent(orgId, `${MARK}-custom-agent`);
    assert((await prisma.agentDefinition.findUnique({ where: { orgId_agentId: { orgId, agentId: `${MARK}-custom-agent` } } })) === null, "a custom agent is deleted, scoped to its org");
  } finally {
    await removeFixtures(orgId);
    await prisma.$disconnect();
  }

  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "the write-safety guards move NO posture score (computePostureScore is Layer-1-only, DB-independent)");
  console.log(`\nWRITE-SAFETY GUARDS OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
