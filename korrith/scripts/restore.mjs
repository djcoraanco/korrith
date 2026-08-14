// Restore the latest dump into a target database. Pulls from S3 when configured,
// otherwise from the local BACKUP_DIR.
//
// Usage:
//   node scripts/restore.mjs "postgresql://user:pass@host:5432/target"
// or set RESTORE_TARGET_DATABASE_URL. Restoring is destructive, so the target
// must be named explicitly; it never defaults to DATABASE_URL.

import { loadLatestDump, runPsql } from "./lib/dump.mjs";

async function main() {
  const target = process.argv[2] || process.env.RESTORE_TARGET_DATABASE_URL;
  if (!target) {
    console.error(
      "Provide a target database: node scripts/restore.mjs <DATABASE_URL> (or set RESTORE_TARGET_DATABASE_URL)."
    );
    process.exit(1);
  }

  console.log("Loading latest dump ...");
  const { sql, source } = await loadLatestDump();
  console.log(`Restoring ${source} into the target database ...`);
  await runPsql(target, sql);
  console.log("Restore complete.");
}

main().catch((e) => {
  console.error(`Restore failed: ${e && e.message ? e.message : e}`);
  process.exit(1);
});
