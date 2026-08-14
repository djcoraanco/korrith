/*
 * backup-verify test (runs under tsx; uses the local postgres for a REAL
 * restore-into-scratch, never the prod database).
 *
 * HARD SAFETY (first): the restore target is always a disposable scratch database,
 * NEVER prod; the runner refuses if the scratch target resolves to the prod
 * connection; the scratch database is dropped after every run; backup CONTENTS are
 * never persisted (only result + integrity metrics). Then: a known dump restores and
 * integrity passes ("verified"); a corrupt dump yields "failed" plus a finding; no
 * B2 yields "unavailable" (never verified); estate-only scope (a client sees no
 * backup-verify data). Cleans up the throwaway org it creates.
 */
import { gzipSync } from "node:zlib";
import { PrismaClient } from "@prisma/client";

import {
  parseConn,
  targetsProd,
  restoreIntoScratch,
  runBackupVerify,
  backupVerifyState,
  backupVerifyHasRun,
  classifyCreatedbError,
  BACKUP_VERIFY_AGENT,
} from "@/lib/agents/backup-verify";
import { externalAgentsForScope } from "@/lib/agents/control";
import { insightsForClient } from "@/lib/insights";
import { isSecurityFinding } from "@/lib/cyber";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

const PROD_URL = process.env.DATABASE_URL ?? "";
// A known-good plain-SQL dump (the format pg_dump produces): two tables, the Org
// sentinel present. gzipped, the shape backup-verify fetches from B2.
const GOOD_SQL = `CREATE TABLE "Org" (id text PRIMARY KEY, name text);
INSERT INTO "Org" (id, name) VALUES ('o1','Recover Co');
CREATE TABLE "Thing" (id int);
INSERT INTO "Thing" (id) VALUES (1),(2),(3);
`;
const goodBackup = async () => ({ meta: { key: "backups/korrith-2026.sql.gz", sizeBytes: 1234, lastModified: new Date(Date.now() - 2 * 3600_000) }, gzipped: gzipSync(Buffer.from(GOOD_SQL)) });
const corruptBackup = async () => ({ meta: { key: "backups/korrith-bad.sql.gz", sizeBytes: 99, lastModified: new Date(Date.now() - 2 * 3600_000) }, gzipped: gzipSync(Buffer.from("this is not valid sql nonsense ;;;\nDROP everything;")) });

const scratchName = () => `korrith_bkpverify_${Math.random().toString(36).slice(2, 10)}`;

async function scratchExists(name: string): Promise<boolean> {
  const rows = await prisma.$queryRawUnsafe<{ c: bigint }[]>(`SELECT count(*)::bigint AS c FROM pg_database WHERE datname = '${name}'`);
  return Number(rows[0]?.c ?? 0) > 0;
}

async function main() {
  const prod = parseConn(PROD_URL);
  check(prod != null && prod.db === "korrith", `prod connection should parse to db "korrith", got ${prod?.db}`);

  // 1) HARD SAFETY: targetsProd refuses the prod db name and non-scratch names.
  check(targetsProd(prod!, "korrith") === true, "must refuse the prod database name");
  check(targetsProd(prod!, "korrith_prod") === true, "must refuse a non-scratch name");
  check(targetsProd(prod!, "korrith_bkpverify_abc123") === false, "a disposable scratch name is allowed");

  // 1a) restoreIntoScratch refuses outright if the scratch resolves to prod, and
  //     NEVER touches the prod database.
  const clientsBefore = await prisma.client.count();
  const refused = await restoreIntoScratch(prod!, "korrith", GOOD_SQL);
  check(refused.restored === false && /refused/i.test(refused.reason), "restoreIntoScratch must refuse a prod target");
  check((await prisma.client.count()) === clientsBefore, "prod data must be untouched by a refused restore");

  // 2) A known dump restores into scratch, integrity passes, scratch is dropped.
  const sname = scratchName();
  const r = await restoreIntoScratch(prod!, sname, GOOD_SQL);
  check(r.restored === true, `a known dump should restore, reason: ${r.reason}`);
  check(r.integrity.ok && r.integrity.sentinelOk && r.integrity.tables >= 2, `integrity should pass (tables>=2, sentinel), got ${JSON.stringify(r.integrity)}`);
  check(r.durationMs >= 0, "a restore duration should be recorded");
  check((await scratchExists(sname)) === false, "the scratch database must be dropped after the run");

  // 2a) parseConn captures the password so the createdb/dropdb/psql CLIs authenticate
  //     exactly as the app does (a password-auth server needs it).
  const withPw = parseConn("postgresql://postgres:s3cr%40t@db.example:5432/korrith");
  check(withPw?.password === "s3cr@t", `parseConn should decode the connection password, got ${withPw?.password}`);

  // 2b) ROOT CAUSE + DIAGNOSABILITY: createdb connects to a MAINTENANCE database
  //     while creating the scratch. The prod root cause was the default maintenance
  //     db ("postgres") not existing on the server, so the create failed even for a
  //     superuser. The fix points the maintenance db at the app's real database. When
  //     it cannot connect, the failure reason now carries the REAL Postgres error, not
  //     an opaque "could not create the scratch database". Force it by pointing the
  //     maintenance db at a database that does not exist, on the same live server.
  const badMaint = { ...prod!, db: "korrith_no_such_maint_db" };
  const cf = await restoreIntoScratch(badMaint, scratchName(), GOOD_SQL);
  check(cf.restored === false, "a create that cannot reach its maintenance db must not report restored");
  check(/does not exist/i.test(cf.reason) && /korrith_no_such_maint_db/.test(cf.reason), `the create failure must surface the real Postgres error including the missing database, got: ${cf.reason}`);

  // 2c) DISTINCT FAILURE MODES: classifyCreatedbError names the specific cause while
  //     always carrying the raw Postgres error, so the finding evidence is diagnosable.
  const noCreatedb = classifyCreatedbError({ out: "", err: "createdb: error: ... ERROR:  permission denied to create database" });
  check(/lacks CREATEDB|cannot create a database/i.test(noCreatedb) && /grant CREATEDB/i.test(noCreatedb) && /permission denied to create database/i.test(noCreatedb), `a missing-CREATEDB role must be named specifically and carry the raw error, got: ${noCreatedb}`);
  const exists = classifyCreatedbError({ out: "", err: 'createdb: error: ... ERROR:  database "korrith_bkpverify_x" already exists' });
  check(/already exists/i.test(exists), `an already-exists error must be classified, got: ${exists}`);
  const connRefused = classifyCreatedbError({ out: "", err: "createdb: error: connection to server ... failed: Connection refused" });
  check(/could not connect/i.test(connRefused) && /Connection refused/i.test(connRefused), `a connection failure must be classified and carry the raw error, got: ${connRefused}`);
  const generic = classifyCreatedbError({ out: "", err: "createdb: error: something unexpected happened" });
  check(/could not create the scratch database/i.test(generic) && /something unexpected/i.test(generic), `an unknown error falls back to the generic message plus the raw error, got: ${generic}`);

  // 3) runBackupVerify end to end: verified, with metrics, no backup contents stored.
  const org = await prisma.org.create({ data: { name: `Backup Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "Backup Client", status: "active" } });

  const v = await runBackupVerify(orgId, { fetchBackup: goodBackup, prodUrl: PROD_URL, scratchDb: scratchName() });
  check(v.status === "verified" && v.integrity?.ok === true, `runBackupVerify should read verified, got ${v.status} (${v.reason})`);
  check(v.backup?.key === "backups/korrith-2026.sql.gz" && v.restoreDurationMs != null, "the verified result should carry backup metadata and a restore duration");
  // No backup CONTENTS in the coverage event: the dump's row value "Recover Co" must not appear.
  const ev = await prisma.event.findFirst({ where: { orgId, source: BACKUP_VERIFY_AGENT, type: "backup.verified" }, orderBy: { createdAt: "desc" } });
  check(ev != null && !JSON.stringify(ev.payload).includes("Recover Co"), "backup CONTENTS must never be persisted in the coverage event");
  // A clean verified run raises no finding.
  check((await prisma.insight.count({ where: { orgId, sourceAgent: BACKUP_VERIFY_AGENT, status: { in: ["open", "acknowledged"] } } })) === 0, "a verified backup raises no finding");
  check(await backupVerifyHasRun(orgId), "backupVerifyHasRun should be true after a verified run");

  // 4) Card: live for the estate (verified), roadmap for a client.
  const estCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "backup-verify");
  const cliCard = (await externalAgentsForScope(orgId, { kind: "client", clientId: client.id, clientName: "Backup Client" })).find((a) => a.id === "backup-verify");
  check(estCard?.state === "live" && /verified/i.test(estCard?.note ?? ""), `estate backup-verify card should be live/verified, got ${estCard?.state}`);
  check(cliCard?.state === "coming-soon", `client backup-verify card should read coming-soon, got ${cliCard?.state}`);

  // 5) A corrupt dump yields "failed" plus a real finding (backups do not recover).
  const f = await runBackupVerify(orgId, { fetchBackup: corruptBackup, prodUrl: PROD_URL, scratchDb: scratchName() });
  check(f.status === "failed", `a corrupt dump must read failed, got ${f.status} (${f.reason})`);
  const failFinding = await prisma.insight.findMany({ where: { orgId, sourceAgent: BACKUP_VERIFY_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(failFinding.length === 1 && /FAILED/i.test(failFinding[0].title) && isSecurityFinding(failFinding[0]) && failFinding[0].entityType === "platform", "a failed restore-test must raise an estate-only finding");
  // A client NEVER sees backup-verify findings.
  const clientFindings = await insightsForClient(orgId, client.id, []);
  check(!clientFindings.some((x) => x.sourceAgent === BACKUP_VERIFY_AGENT), "a client view leaked an estate backup-verify finding");

  // 6) No B2 -> unavailable (never verified); a missing backup is a real finding. Per
  //    the Layer 2 verification loop, an unavailable read NEVER resolves the prior
  //    FAILED finding (no fake closure off a read that did not run), so the missing
  //    finding is raised alongside the still-open FAILED one.
  const u = await runBackupVerify(orgId, { fetchBackup: async () => null, prodUrl: PROD_URL, scratchDb: scratchName() });
  check(u.status === "unavailable", `no backup must read unavailable, got ${u.status}`);
  check(!(await backupVerifyHasRun(orgId)), "an unavailable run is NOT a successful verification");
  const missing = await prisma.insight.findMany({ where: { orgId, sourceAgent: BACKUP_VERIFY_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(missing.some((m) => /missing|unreachable/i.test(m.title)), "a missing/unreachable backup must raise a finding");
  check(missing.some((m) => /FAILED/i.test(m.title)), "an unavailable read must NOT resolve the prior FAILED finding (no fake closure off a read that did not run)");
  const failCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "backup-verify");
  check(failCard?.state === "unavailable" && !/verified/i.test(failCard?.note ?? ""), "an unavailable read must never read verified");

  // Prod still intact at the end.
  check((await prisma.client.count({ where: { orgId: "seed-operator-org" } })) >= 0, "prod query still works");

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`BACKUP-VERIFY FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Backup-verify OK: refuses a prod target (prod untouched), restores a known dump into a dropped scratch with integrity passing (verified), stores only metrics not contents, a corrupt dump fails with an estate-only finding a client never sees, and no B2 reads unavailable (never verified).");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
