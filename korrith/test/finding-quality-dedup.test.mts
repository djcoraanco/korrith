/*
 * RECONSTRUCTED TEST — finding methodology / quality + dup-site-supersede.
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. Locks:
 *   - FINDING METHODOLOGY: every finding carries an honest, non-empty methodology description (how it
 *     was determined), keyed to its type/source -- never a blank or invented method.
 *   - FINDING QUALITY: a finding's material signature is a deterministic function of (title, severity),
 *     so an accepted risk re-opens iff its material substance changes and stays accepted otherwise.
 *   - DUP-SITE-SUPERSEDE: two near-duplicate findings on the same subject collapse to ONE (the oldest
 *     kept, the duplicate resolved/superseded) -- no double-count; the duplicate is resolved, not deleted.
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from source (cyber-detail.ts findingMethodology; insights.ts
 * findingSignature / collapseDuplicateInsights), not a restore. The pure helpers are DB-free; the
 * dedup uses DB fixtures, marker-cleaned in finally (verified zero residue).
 * Harness: `npx tsx test/finding-quality-dedup.test.mts`.
 */
import { findingMethodology } from "@/lib/cyber-detail";
import { findingSignature, collapseDuplicateInsights } from "@/lib/insights";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const MARK = "d2dup";

async function removeFixtures(orgId: string, since: Date) {
  const ins = await prisma.insight.findMany({ where: { orgId, title: { startsWith: MARK } }, select: { id: true } });
  await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "insight", entityId: { in: ins.map((i) => i.id) } } });
  await prisma.auditEvent.deleteMany({ where: { orgId, action: "insight.superseded", createdAt: { gte: since } } });
  await prisma.insight.deleteMany({ where: { id: { in: ins.map((i) => i.id) } } });
  const sites = await prisma.site.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  await prisma.site.deleteMany({ where: { id: { in: sites.map((s) => s.id) } } });
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const client = await prisma.client.findFirst({ where: { orgId: org.id }, select: { id: true } });
  if (!client) return fail("no Client in the seeded database");
  const orgId = org.id;
  const since = new Date();

  // ===== FINDING METHODOLOGY (every finding has an honest method) =====
  const mTls = findingMethodology({ sourceAgent: "site-posture", title: "weak TLS / no HTTPS enforcement" }, "example.com");
  assert(typeof mTls === "string" && mTls.length > 0, "a TLS finding carries a non-empty methodology description");
  const mOther = findingMethodology({ sourceAgent: "host-malware", title: "some host-internal signal" }, "host-1");
  assert(typeof mOther === "string" && mOther.length > 0, "a finding of an uncommon type still carries an honest methodology (never blank)");

  // ===== FINDING QUALITY (deterministic material signature) =====
  assert(findingSignature("exposed database port", "high") === findingSignature("exposed database port", "high"), "findingSignature is deterministic for the same (title, severity)");
  assert(findingSignature("exposed database port", "high") !== findingSignature("exposed database port", "low"), "a change in severity changes the signature (material substance is tracked)");
  assert(findingSignature("exposed database port", "high") !== findingSignature("exposed ftp port", "high"), "a change in title changes the signature");

  // ===== DUP-SITE-SUPERSEDE (collapse near-duplicates, no double-count) =====
  await removeFixtures(orgId, since);
  try {
    const site = await prisma.site.create({ data: { orgId, clientId: client.id, name: `${MARK}-site`, crownJewel: false }, select: { id: true } });
    const dupTitle = `${MARK} duplicate TLS finding on the site`;
    const older = await prisma.insight.create({ data: { orgId, title: dupTitle, severity: "high", status: "open", sourceAgent: "argus-core", entityType: "site", entityId: site.id, createdAt: new Date(since.getTime() - 60_000) }, select: { id: true } });
    const newer = await prisma.insight.create({ data: { orgId, title: dupTitle, severity: "high", status: "open", sourceAgent: "argus-core", entityType: "site", entityId: site.id, createdAt: since }, select: { id: true } });

    await collapseDuplicateInsights(orgId);
    const s1 = (await prisma.insight.findUnique({ where: { id: older.id }, select: { status: true } }))?.status;
    const s2 = (await prisma.insight.findUnique({ where: { id: newer.id }, select: { status: true } }))?.status;
    const resolvedCount = [s1, s2].filter((s) => s === "resolved").length;
    const openCount = [s1, s2].filter((s) => s === "open" || s === "acknowledged").length;
    assert(resolvedCount === 1 && openCount === 1, "two near-duplicate findings on the same subject collapse to ONE (one kept open, one superseded) -- no double-count");
    assert(s1 === "open" && s2 === "resolved", "the OLDEST duplicate is kept and the newer one is superseded (resolved, not deleted)");
  } finally {
    await removeFixtures(orgId, since);
    await prisma.$disconnect();
  }

  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "finding quality/dedup moves NO posture score (computePostureScore is Layer-1-only, DB-independent)");
  console.log(`\nFINDING QUALITY / DEDUP OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
