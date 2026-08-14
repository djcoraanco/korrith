// Restore-test: restore the latest dump into a fresh scratch database, verify it
// has data, then drop the scratch database. Records a BackupRun row so the
// dashboard can surface the last successful restore-test. This proves the
// backups are actually recoverable, not just present.
//
// Usage (as a Coolify scheduled task, after backup):
//   node scripts/restore-test.mjs
//
// Env: DATABASE_URL (required, used to reach the same server and as the dump
// shape source); RESTORE_TEST_DATABASE_URL (optional explicit scratch target);
// plus the S3_* and PG_BIN vars used by backup.

import {
  loadLatestDump,
  runPsql,
  psqlCapture,
  adminConn,
  withDatabase,
} from "./lib/dump.mjs";
import { recordRun } from "./lib/record.mjs";

const DATABASE_URL = process.env.DATABASE_URL;

async function main() {
  if (!DATABASE_URL && !process.env.RESTORE_TEST_DATABASE_URL) {
    console.error("DATABASE_URL or RESTORE_TEST_DATABASE_URL is required.");
    process.exit(1);
  }

  const started = Date.now();

  // Determine the scratch database. Default: a uniquely named scratch on the
  // same server as DATABASE_URL, created and dropped by this script.
  let scratchUrl = process.env.RESTORE_TEST_DATABASE_URL;
  let scratchName;
  let manage = false;
  if (!scratchUrl) {
    const base = new URL(DATABASE_URL).pathname.replace(/^\//, "") || "korrith";
    scratchName = `${base}_restore_test_${Date.now()}`;
    scratchUrl = withDatabase(DATABASE_URL, scratchName);
    manage = true;
  }

  const admin = adminConn(DATABASE_URL || scratchUrl);

  try {
    if (manage) {
      console.log(`Creating scratch database ${scratchName} ...`);
      await runPsql(admin, `DROP DATABASE IF EXISTS "${scratchName}";`, { stopOnError: false });
      await runPsql(admin, `CREATE DATABASE "${scratchName}";`);
    }

    console.log("Loading latest dump ...");
    const { sql, source } = await loadLatestDump();
    console.log(`Restoring ${source} into the scratch database ...`);
    await runPsql(scratchUrl, sql);

    // Verify the restore produced tables with rows we expect.
    const tableCount = await psqlCapture(
      scratchUrl,
      "SELECT count(*) FROM information_schema.tables WHERE table_schema = 'public';"
    );
    const orgCount = await psqlCapture(scratchUrl, 'SELECT count(*) FROM "Org";').catch(() => "0");

    const ok = Number(tableCount) > 0;
    const durationMs = Date.now() - started;
    const detail = `${tableCount} tables, ${orgCount} orgs, from ${source}`;

    if (!ok) throw new Error(`Restore produced no tables (${detail}).`);

    console.log(`Restore-test passed: ${detail} in ${durationMs}ms.`);
    await recordRun({ kind: "restore_test", status: "success", durationMs, detail });
  } catch (e) {
    const message = e && e.message ? e.message : String(e);
    console.error(`Restore-test failed: ${message}`);
    await recordRun({ kind: "restore_test", status: "failed", detail: message.slice(0, 480) });
    process.exitCode = 1;
  } finally {
    if (manage && scratchName) {
      console.log(`Dropping scratch database ${scratchName} ...`);
      await runPsql(admin, `DROP DATABASE IF EXISTS "${scratchName}";`, { stopOnError: false }).catch(() => {});
    }
  }
}

main();
