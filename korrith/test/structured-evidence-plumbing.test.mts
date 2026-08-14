/*
 * Finding-detail S4 Stage 0 -- structured evidence plumbing (INERT). Proves the new
 * `Insight.evidence Json?` column exists and is writable through BOTH finding-creation paths
 * (direct createInsight, and reconcileCapabilityFindings), without changing any behavior:
 *   - a finding created WITHOUT evidence stores evidence = null (identical to today);
 *   - a finding created WITH evidence round-trips the structured payload;
 *   - THE FRESHNESS CONSTRAINT (forced to bite): a KEPT finding whose text refreshes on
 *     re-reconcile ALSO refreshes its evidence on the update-on-keep path -- so a kept finding
 *     never carries fresh text but stale evidence.
 *
 * No reader supplies evidence yet and finding-evidence.ts still text-parses; inertness of the
 * render path is proven by the existing finding-evidence / finding-detail-content suites still
 * passing unchanged in the gate.
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion.
 * Harness (DB-backed): `npx tsx test/structured-evidence-plumbing.test.mts` with .env.test loaded.
 */
import { createInsight } from "@/lib/insights";
import { reconcileCapabilityFindings } from "@/lib/agents/layer2-verify";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

// Order-independent deep equality: Postgres JSONB normalizes object key order, so a stored
// payload cannot be compared by JSON.stringify. Compare by structure/value instead.
const eq = (a: unknown, b: unknown): boolean => {
  if (a === b) return true;
  if (a === null || b === null || typeof a !== "object" || typeof b !== "object") return false;
  const ka = Object.keys(a as object).sort();
  const kb = Object.keys(b as object).sort();
  if (ka.length !== kb.length || ka.some((k, i) => k !== kb[i])) return false;
  return ka.every((k) => eq((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k]));
};

const MARK = "s4stage0-evidence-plumbing";
const NOW = new Date("2026-07-01T00:00:00.000Z");

async function removeFixtures(orgId: string) {
  const ins = await prisma.insight.findMany({ where: { orgId, title: { startsWith: MARK } }, select: { id: true } });
  const ids = ins.map((i) => i.id);
  await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "insight", entityId: { in: ids } } });
  await prisma.insight.deleteMany({ where: { orgId, title: { startsWith: MARK } } });
  await prisma.event.deleteMany({ where: { orgId, source: { startsWith: MARK } } });
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) fail("no org in the test DB (seed required)");
  const orgId = org!.id;
  await removeFixtures(orgId);

  try {
    // ===== 1. direct createInsight WITHOUT evidence -> evidence is null (identical to today) =====
    const noEv = await createInsight({ orgId, title: `${MARK} plain finding`, severity: "medium", sourceAgent: "vuln-scan", entityType: "platform", entityId: "estate", recommendation: "text unchanged", actorType: "system" });
    const noEvRow = await prisma.insight.findUnique({ where: { id: noEv.id }, select: { evidence: true, recommendation: true } });
    assert(noEvRow?.evidence === null, "1: a finding created without evidence stores evidence = null (behavior identical to today)");
    assert(noEvRow?.recommendation === "text unchanged", "1b: its title/recommendation text is written exactly as supplied (text never changed)");

    // ===== 2. direct createInsight WITH evidence -> structured payload round-trips =====
    const facts = { cve: "CVE-2021-23337", pkg: "lodash", version: "4.17.0", fixedVersion: "4.17.21", onKev: true };
    const withEv = await createInsight({ orgId, title: `${MARK} structured finding`, severity: "high", sourceAgent: "vuln-scan", entityType: "platform", entityId: "estate", recommendation: "text unchanged", evidence: facts, actorType: "system" });
    const withEvRow = await prisma.insight.findUnique({ where: { id: withEv.id }, select: { evidence: true } });
    assert(eq(withEvRow?.evidence, facts), "2: a finding created WITH evidence round-trips the exact structured payload");

    // ===== 3. reconcile CREATE path writes evidence when the input carries it =====
    const ev = await prisma.event.create({ data: { orgId, source: `${MARK}-scan`, type: "posture.checked", severity: "info", entityType: "site", entityId: "estate", payload: {} }, select: { id: true } });
    const key = { sourceAgent: "vuln-scan", entityType: "platform", entityId: "estate" };
    const title = `${MARK} reconciled finding`;
    const v1 = { cve: "CVE-2020-8203", pkg: "object-path", version: "0.11.4", fixedVersion: null };
    await reconcileCapabilityFindings(orgId, key, { scanRan: true, findings: [{ title, severity: "medium", recommendation: "rec v1", evidence: v1 }], scanEventId: ev.id, now: NOW });
    const created = await prisma.insight.findFirst({ where: { orgId, title, status: "open" }, select: { id: true, evidence: true, recommendation: true } });
    assert(created != null, "3: reconcile created the finding");
    assert(eq(created?.evidence, v1), "3b: the reconcile CREATE path persisted the structured evidence");

    // ===== 4. THE FRESHNESS CONSTRAINT -- a KEPT finding whose text refreshes ALSO refreshes evidence =====
    // Re-reconcile the SAME title (so it is KEPT, not recreated) with a CHANGED recommendation and CHANGED evidence.
    const v2 = { cve: "CVE-2020-8203", pkg: "object-path", version: "0.11.4", fixedVersion: "0.11.8" };
    await reconcileCapabilityFindings(orgId, key, { scanRan: true, findings: [{ title, severity: "medium", recommendation: "rec v2 (a real fix now exists)", evidence: v2 }], scanEventId: ev.id, now: NOW });
    const kept = await prisma.insight.findFirst({ where: { orgId, title, status: "open" }, select: { id: true, evidence: true, recommendation: true } });
    assert(kept?.id === created?.id, "4: the finding was KEPT in place (same row id), not recreated");
    assert(kept?.recommendation === "rec v2 (a real fix now exists)", "4b: the kept finding's text was refreshed in place");
    assert(eq(kept?.evidence, v2) && !eq(kept?.evidence, v1), "4c: FRESHNESS -- the kept finding's evidence was refreshed to v2 on the update-on-keep path (never fresh text with stale evidence)");

    // ===== 5. a KEPT finding with NO text change leaves evidence untouched (undefined skips the column) =====
    await reconcileCapabilityFindings(orgId, key, { scanRan: true, findings: [{ title, severity: "medium", recommendation: "rec v2 (a real fix now exists)" }], scanEventId: ev.id, now: NOW });
    const untouched = await prisma.insight.findFirst({ where: { orgId, title, status: "open" }, select: { evidence: true } });
    assert(eq(untouched?.evidence, v2), "5: a re-reconcile with unchanged text and no evidence leaves the existing evidence intact (undefined skips the column, never nulls it)");

    // ===== 6. NULL-EVIDENCE BACKFILL -- a stable pre-S4 finding gets evidence written once on the next sweep =====
    const bkey = { sourceAgent: "vuln-scan", entityType: "platform", entityId: "estate" };
    const btitle = `${MARK} stable pre-s4 finding`;
    const brec = "GHSA-r28c-9q8g-f849 in postcss: stable text that never changes across sweeps";
    // 6a. Simulate a PRE-S4 finding: created by a reader that supplied NO evidence -> evidence null.
    await reconcileCapabilityFindings(orgId, bkey, { scanRan: true, findings: [{ title: btitle, severity: "medium", recommendation: brec }], scanEventId: ev.id, now: NOW });
    const pre = await prisma.insight.findFirst({ where: { orgId, title: btitle, status: "open" }, select: { id: true, evidence: true } });
    assert(pre != null && pre.evidence === null, "6a: a pre-S4 finding (reader supplied no evidence) is created with evidence = null");
    // 6b. Re-sweep with the SAME severity + SAME recommendation, now the reader ALSO supplies evidence.
    //     The backfill clause must fire even though severity/text did not change (the reported bug).
    const bev = { type: "vuln", cve: "GHSA-r28c-9q8g-f849", package: "postcss", version: "8.4.0", fixedVersion: "8.4.31" };
    await reconcileCapabilityFindings(orgId, bkey, { scanRan: true, findings: [{ title: btitle, severity: "medium", recommendation: brec, evidence: bev }], scanEventId: ev.id, now: NOW });
    const filled = await prisma.insight.findFirst({ where: { orgId, title: btitle, status: "open" }, select: { id: true, evidence: true } });
    assert(filled?.id === pre?.id, "6b: the finding was KEPT in place (same row id), not recreated");
    assert(eq(filled?.evidence, bev), "6b2: BACKFILL -- a stable kept finding with null stored evidence + evidence-carrying input gets evidence written (fails on the pre-fix code)");
    // 6c. Re-sweep IDENTICAL again (same text + same evidence): evidence is now non-null -> backfill
    //     clause false, severity/text clauses false -> NO update. Write-once, no churn.
    await reconcileCapabilityFindings(orgId, bkey, { scanRan: true, findings: [{ title: btitle, severity: "medium", recommendation: brec, evidence: bev }], scanEventId: ev.id, now: NOW });
    const quiescent = await prisma.insight.findFirst({ where: { orgId, title: btitle, status: "open" }, select: { evidence: true } });
    assert(eq(quiescent?.evidence, bev), "6c: WRITE-ONCE -- after backfill, an identical re-sweep does not churn (evidence stable, no spurious rewrite)");
    // 6d. NO OVER-WRITE -- a further re-sweep that supplies NO evidence leaves the backfilled value intact.
    await reconcileCapabilityFindings(orgId, bkey, { scanRan: true, findings: [{ title: btitle, severity: "medium", recommendation: brec }], scanEventId: ev.id, now: NOW });
    const stillFilled = await prisma.insight.findFirst({ where: { orgId, title: btitle, status: "open" }, select: { evidence: true } });
    assert(eq(stillFilled?.evidence, bev), "6d: a later evidence-less re-sweep leaves the backfilled evidence intact (undefined skips the column, never nulls it)");

    console.log(`\nSTRUCTURED EVIDENCE PLUMBING (S4 S0) OK: ${passed} checks passed`);
  } finally {
    await removeFixtures(orgId);
    await prisma.$disconnect();
  }
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
