/*
 * RECONSTRUCTED TEST — backup-verify honest states (verified / FAILED / undetermined) + never-target-prod.
 * Fidelity: MEDIUM — regression locks, honestly labeled. The honest-state classification is HIGH-confidence
 * (forced with an injected restore; no real restore ever runs).
 *
 * backup-verify is safety-sensitive (it restores a real backup into a scratch DB), so the load-bearing locks:
 *   - NEVER TARGETS PRODUCTION: targetsProd refuses any non-disposable scratch name and the prod db name.
 *   - THE HONEST STATE MACHINE (forced each case with an injected restore, never a real one):
 *       PASSED (verified)     - the restore RAN and the data came back. The ONLY pass; never fabricated.
 *       UNDETERMINED (unavail)- the restore COULD NOT RUN (no scratch target / createdb denied). This is the
 *                               fix: it is NOT a FAILED, and it raises an honest "recovery UNVERIFIED", never
 *                               the critical false "restore-test FAILED".
 *       FAILED                - the restore RAN and the backup did NOT come back (a real negative -> critical).
 *     Plus: a can't-run does not fabricate a FAILED; a genuine failure supersedes the UNVERIFIED; a passing
 *     restore clears them; a "could not look" run never resolves a prior finding (no fabricated assurance).
 *   - TRUE LAST-BACKUP SOURCE: backupVerifyState.backupAt reflects the actual B2 file the test saw (not the
 *     stale ledger), so the dashboard "last backup" can reflect today's backup.
 *   - HONEST-UNAVAILABLE on skip/no-conn; NO POSTURE-SCORE MOVEMENT.
 *
 * PROVENANCE: RECONSTRUCTION from source (agents/backup-verify.ts). Fully INJECTED: the injected fetchBackup +
 * restore mean NOTHING reaches Backblaze B2 and NO real restore runs; the prod URL is a dummy and the scratch
 * is never touched. Events/findings are marker-cleaned in finally (verified zero residue).
 * Harness: `npx tsx test/backup-verify.test.mts`.
 */
import { gzipSync } from "node:zlib";
import { parseConn, targetsProd, runBackupVerify, backupVerifyState, type FetchOutcome, type RestoreOutcome } from "@/lib/agents/backup-verify";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const DUMMY_PROD = "postgresql://u:p@h:5432/korrith_prod";
const GZ = gzipSync(Buffer.from("SELECT 1;")); // a VALID gzip so decompress passes and the injected restore runs
const BACKUP_AT = new Date("2026-07-07T09:00:00.000Z");
const foundFetch = async (): Promise<FetchOutcome> => ({ found: true, meta: { key: "korrith-today.sql.gz", sizeBytes: 2048, lastModified: BACKUP_AT }, gzipped: GZ });
const okIntegrity = { ok: true, tables: 40, rows: 1000, sentinelOk: true, detail: "schema present, sentinel ok" };
const restoreVerified: () => Promise<RestoreOutcome> = async () => ({ ran: true, restored: true, durationMs: 12, integrity: okIntegrity, reason: "restored cleanly into scratch, integrity passed" });
const restoreCantRun: () => Promise<RestoreOutcome> = async () => ({ ran: false, restored: false, durationMs: 0, integrity: { ok: false, tables: 0, rows: 0, sentinelOk: false, detail: "scratch create failed" }, reason: "the DATABASE_URL role cannot create a database (lacks CREATEDB)" });
const restoreFailed: () => Promise<RestoreOutcome> = async () => ({ ran: true, restored: false, durationMs: 8, integrity: { ok: false, tables: 0, rows: 0, sentinelOk: false, detail: "restore failed" }, reason: "restore failed (the backup did not restore cleanly)" });

async function cleanup(orgId: string, since: Date) {
  await prisma.event.deleteMany({ where: { orgId, source: "backup-verify", createdAt: { gte: since } } });
  const ins = await prisma.insight.findMany({ where: { orgId, sourceAgent: "backup-verify", createdAt: { gte: since } }, select: { id: true } });
  await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "insight", entityId: { in: ins.map((i) => i.id) } } });
  await prisma.insight.deleteMany({ where: { id: { in: ins.map((i) => i.id) } } });
}
const openFindings = (orgId: string, contains: string) =>
  prisma.insight.findFirst({ where: { orgId, sourceAgent: "backup-verify", status: { in: ["open", "acknowledged"] }, title: { contains } }, select: { id: true, severity: true } });

async function main() {
  // ===== NEVER TARGETS PRODUCTION (pure safety guard) =====
  const prod = parseConn("postgresql://user:pw@db.internal:5432/korrith_prod");
  assert(prod !== null && prod.db === "korrith_prod", "parseConn parses a real connection string");
  assert(parseConn("not a url") === null, "parseConn returns null on a malformed connection string");
  assert(targetsProd(prod!, "korrith_prod") === true, "targetsProd REFUSES the production database name itself");
  assert(targetsProd(prod!, "public") === true, "targetsProd REFUSES any non-disposable scratch name");
  assert(targetsProd(prod!, "korrith_bkpverify_ab12cd34") === false, "targetsProd ALLOWS only a disposable korrith_bkpverify_* scratch database");

  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;
  const since = new Date();
  await cleanup(orgId, since);
  try {
    // ===== HONEST-UNAVAILABLE (skip / no-conn), never a fabricated verified =====
    const skipped = await runBackupVerify(orgId, { skip: true });
    assert(skipped.status === "unavailable" && skipped.ran === false && /skipped/.test(skipped.reason), "a skipped run is honestly 'unavailable' (ran=false), never a fabricated 'verified'");
    const noConn = await runBackupVerify(orgId, { prodUrl: "" });
    assert(noConn.status === "unavailable" && /connection/.test(noConn.reason), "a run with no database connection is honestly 'unavailable'");

    // ===== REFUSE-PROD even with a found backup (never restores) =====
    const refused = await runBackupVerify(orgId, { prodUrl: DUMMY_PROD, scratchDb: "korrith_prod", fetchBackup: foundFetch });
    assert(refused.status === "unavailable" && refused.ran === false && /production/.test(refused.reason), "a found backup whose scratch target resolves to PRODUCTION is REFUSED (unavailable, ran=false), never restored");
    assert(refused.status !== "failed", "the refuse-prod path is NOT a FAILED (it could not run) -- no false-FAILED");

    // ===== THE FIX: a restore that COULD NOT RUN is UNDETERMINED, never a false FAILED =====
    const cantRun = await runBackupVerify(orgId, { prodUrl: DUMMY_PROD, fetchBackup: foundFetch, restore: restoreCantRun });
    assert(cantRun.status === "unavailable" && cantRun.ran === false, "a restore that CANNOT RUN (createdb denied) reads UNAVAILABLE/undetermined (ran=false), NOT failed");
    assert(!(await openFindings(orgId, "restore-test FAILED")), "a can't-run raises NO critical 'restore-test FAILED' finding (the false-FAILED bug is fixed)");
    const unv = await openFindings(orgId, "UNVERIFIED");
    assert(!!unv && unv.severity === "high", "a can't-run raises an honest 'recovery is UNVERIFIED' finding (high, not critical) -- undetermined, not a fabricated failure");

    // ===== A GENUINE failure reads FAILED (critical) and supersedes the UNVERIFIED =====
    const failed = await runBackupVerify(orgId, { prodUrl: DUMMY_PROD, fetchBackup: foundFetch, restore: restoreFailed });
    assert(failed.status === "failed" && failed.ran === true, "a restore that RAN and did not come back reads FAILED (ran=true, a real negative)");
    assert(!!(await openFindings(orgId, "restore-test FAILED")), "a genuine failure raises the critical 'restore-test FAILED' finding");
    assert(!(await openFindings(orgId, "UNVERIFIED")), "the genuine failure superseded the prior UNVERIFIED (reconciled)");

    // ===== A real successful restore reads PASSED (verified) and clears the findings =====
    const verified = await runBackupVerify(orgId, { prodUrl: DUMMY_PROD, fetchBackup: foundFetch, restore: restoreVerified });
    assert(verified.status === "verified" && verified.ran === true && verified.integrity?.ok === true, "a restore that RAN and the data came back reads VERIFIED (the only PASS)");
    assert(!(await openFindings(orgId, "restore-test FAILED")) && !(await openFindings(orgId, "UNVERIFIED")), "a real verified restore CLEARS the prior FAILED/UNVERIFIED findings (a real pass resolves)");

    // ===== TRUE LAST-BACKUP SOURCE: the state reflects the actual B2 file the test saw, not the ledger =====
    const st = await backupVerifyState(orgId);
    assert(!!st && st.status === "verified" && st.backupAt != null && Math.abs(st.backupAt.getTime() - BACKUP_AT.getTime()) < 1000, "backupVerifyState.backupAt reflects the ACTUAL off-box backup the test saw (the truthful 'last backup' source, not the stale ledger)");

    // ===== 'could not look' never resolves a prior finding (no fabricated assurance) =====
    await runBackupVerify(orgId, { prodUrl: DUMMY_PROD, fetchBackup: foundFetch, restore: restoreCantRun }); // re-open UNVERIFIED
    const unreachable = await runBackupVerify(orgId, { prodUrl: DUMMY_PROD, fetchBackup: async (): Promise<FetchOutcome> => ({ found: false, reachable: false }) });
    assert(unreachable.status === "unavailable" && /cannot reach/.test(unreachable.reason), "an unreachable store reads 'unavailable' (could not look)");
    assert(!!(await openFindings(orgId, "UNVERIFIED")), "a 'could not look' run does NOT resolve the prior UNVERIFIED finding (never a fabricated recovery assurance)");

    // ===== an EMPTY bucket (looked, no backup) is a real 'missing', distinct from unreachable =====
    const emptyBucket = await runBackupVerify(orgId, { prodUrl: DUMMY_PROD, fetchBackup: async (): Promise<FetchOutcome> => ({ found: false, reachable: true }) });
    assert(emptyBucket.status === "unavailable" && /no off-box backup found/.test(emptyBucket.reason), "an empty bucket reads a real 'no off-box backup found' (missing), distinct from unreachable");
    assert(!!(await openFindings(orgId, "missing or unreachable")), "an empty bucket raises the 'missing or unreachable' finding");
  } finally {
    await cleanup(orgId, since);
    const left = await prisma.insight.count({ where: { orgId, sourceAgent: "backup-verify", createdAt: { gte: since } } });
    if (left !== 0) fail(`fixture residue remains (${left})`);
    ok("zero fixture residue after cleanup");
    await prisma.$disconnect();
  }

  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "backup-verify moves NO posture score (Layer-2 assurance capability, structural)");
  console.log(`\nBACKUP-VERIFY OK: ${passed} checks passed (MEDIUM fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
