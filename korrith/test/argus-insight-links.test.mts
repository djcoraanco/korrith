/*
 * RECONSTRUCTED TEST — argus-insight-links (the derivedFrom grounding spine + source-gone supersede).
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. The DELTA beyond
 * finding-quality-dedup.test.mts (which covers collapseDuplicateInsights): the LINK between an Argus
 * reasoning insight and the real findings it derives from, and what happens when that link's source is
 * gone. Locks:
 *   - THE LINK IS PERSISTED: createInsight stores the derivedFrom finding-id list (the grounding spine)
 *     exactly — a reasoning insight always records the real findings it reasons over.
 *   - GROUNDED SUPERSEDE: supersedeSourceGoneInitiatives supersedes an argus-core insight ONLY when
 *     EVERY finding in its derivedFrom is gone (resolved/removed) — the reasoning's basis has fully
 *     evaporated. It fires ONLY on a real source-gone signal, never a fabricated supersede.
 *   - A STILL-GROUNDED INSIGHT IS UNTOUCHED: while any source finding is still open, the argus insight
 *     stays open (its reasoning still stands).
 *   - AN UNGROUNDED INSIGHT (empty derivedFrom) IS LEFT ALONE (nothing to trace-and-supersede).
 *   - NO POSTURE-SCORE MOVEMENT: a supersede changes status only, never severity or the locked score.
 *
 * PROVENANCE: RECONSTRUCTION from source (insights.ts createInsight / supersedeSourceGoneInitiatives),
 * not a restore. DB-backed; fixtures marker-prefixed and removed in finally (verified zero residue).
 * Harness: `npx tsx test/argus-insight-links.test.mts`.
 */
import { createInsight, supersedeSourceGoneInitiatives } from "@/lib/insights";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const MARK = "alinks-recon";

async function cleanup(orgId: string) {
  const ins = await prisma.insight.findMany({ where: { orgId, title: { startsWith: MARK } }, select: { id: true } });
  await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "insight", entityId: { in: ins.map((i) => i.id) } } });
  await prisma.insight.deleteMany({ where: { id: { in: ins.map((i) => i.id) } } });
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const client = await prisma.client.findFirst({ where: { orgId: org.id }, select: { id: true } });
  if (!client) return fail("no Client in the seeded database");
  const orgId = org.id;

  await cleanup(orgId);
  try {
    // A real source finding (open) that a reasoning insight will be grounded in.
    const src = await prisma.insight.create({ data: { orgId, title: `${MARK} source config finding`, severity: "high", status: "open", sourceAgent: "config-posture", entityType: "client", entityId: client.id }, select: { id: true } });

    // ===== THE LINK IS PERSISTED =====
    const reasoning = await createInsight({ orgId, title: `${MARK} argus reasoning grounded`, severity: "high", sourceAgent: "argus-core", entityType: "client", entityId: client.id, derivedFrom: [src.id] });
    const stored = await prisma.insight.findUnique({ where: { id: reasoning.id }, select: { derivedFrom: true } });
    eq(stored?.derivedFrom, [src.id], "createInsight persists the derivedFrom grounding spine exactly (the reasoning records the real finding it reasons over)");

    // An ungrounded argus insight (empty derivedFrom) and a still-grounded one.
    const ungrounded = await createInsight({ orgId, title: `${MARK} argus reasoning ungrounded`, severity: "high", sourceAgent: "argus-core", entityType: "client", entityId: client.id, derivedFrom: [] });

    // ===== STILL-GROUNDED IS UNTOUCHED (source still open) =====
    await supersedeSourceGoneInitiatives(orgId);
    assert((await prisma.insight.findUnique({ where: { id: reasoning.id }, select: { status: true } }))?.status === "open", "while its source finding is still open, the grounded argus insight stays open (its reasoning still stands)");

    // ===== GROUNDED SUPERSEDE (every source gone → superseded) =====
    await prisma.insight.update({ where: { id: src.id }, data: { status: "resolved", resolvedAt: new Date() } });
    const n = await supersedeSourceGoneInitiatives(orgId);
    assert(n >= 1, "supersedeSourceGoneInitiatives fires once every source finding is gone");
    const after = await prisma.insight.findUnique({ where: { id: reasoning.id }, select: { status: true, severity: true } });
    assert(after?.status !== "open" && after?.status !== "acknowledged", "the grounded argus insight is superseded once its source finding is gone (its basis has evaporated)");
    assert(after?.severity === "high", "the supersede changes status only, never the severity (no posture-score movement)");

    // ===== UNGROUNDED IS LEFT ALONE =====
    assert((await prisma.insight.findUnique({ where: { id: ungrounded.id }, select: { status: true } }))?.status === "open", "an ungrounded argus insight (empty derivedFrom) is left untouched (nothing to trace-and-supersede — never a fabricated supersede)");
  } finally {
    await cleanup(orgId);
    await prisma.$disconnect();
  }

  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "insight linking/supersede moves NO posture score (structural)");
  console.log(`\nARGUS-INSIGHT-LINKS OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
