// Postgres backup. Runs pg_dump against DATABASE_URL, gzip compresses the dump,
// writes it locally, and uploads it OFF-SITE. It prefers Backblaze B2 via the same
// four env vars the in-app backup-verify reads (B2_KEY_ID, B2_APP_KEY, B2_BUCKET,
// BACKUP_PREFIX), so the backup writes exactly where backup-verify looks; it falls
// back to a generic S3 target (S3_*) for any other provider. Records a BackupRun row
// so the dashboard can surface the last backup time.
//
// Runs nightly via the in-process scheduler (src/lib/scheduler.ts) when an off-site
// target is configured and KORRITH_SCHEDULER=1; can also be triggered manually or as
// a Coolify scheduled task:
//   NODE_PATH=migrator/node_modules node scripts/backup.mjs
//
// Env: DATABASE_URL (required); B2_KEY_ID, B2_APP_KEY, B2_BUCKET, BACKUP_PREFIX
// (preferred off-site target) OR S3_ENDPOINT, S3_BUCKET, S3_ACCESS_KEY, S3_SECRET_KEY
// (fallback); BACKUP_DIR (optional local dir); PG_BIN (optional pg client path).

import { spawn } from "node:child_process";
import { createGzip } from "node:zlib";
import { createWriteStream } from "node:fs";
import { mkdir, readFile, stat } from "node:fs/promises";
import path from "node:path";

import { s3Config, putObject } from "./lib/s3.mjs";
import { b2Config, b2Upload } from "./lib/b2.mjs";
import { recordRun } from "./lib/record.mjs";

const DATABASE_URL = process.env.DATABASE_URL;
const BACKUP_DIR = process.env.BACKUP_DIR || "/tmp/korrith-backups";
const PG_BIN = process.env.PG_BIN || "";

function bin(name) {
  return PG_BIN ? path.join(PG_BIN, name) : name;
}

function stamp() {
  return new Date().toISOString().replace(/[:.]/g, "-");
}

async function main() {
  if (!DATABASE_URL) {
    console.error("DATABASE_URL is required.");
    process.exit(1);
  }

  await mkdir(BACKUP_DIR, { recursive: true });
  const filename = `korrith-${stamp()}.sql.gz`;
  const filepath = path.join(BACKUP_DIR, filename);
  const started = Date.now();

  console.log(`Dumping database to ${filepath} ...`);

  await new Promise((resolve, reject) => {
    const dump = spawn(bin("pg_dump"), ["--no-owner", "--no-privileges", DATABASE_URL], {
      stdio: ["ignore", "pipe", "inherit"],
    });
    const gzip = createGzip();
    const out = createWriteStream(filepath);
    dump.on("error", reject);
    out.on("error", reject);
    dump.stdout.pipe(gzip).pipe(out);
    dump.on("close", (code) => {
      if (code !== 0) reject(new Error(`pg_dump exited with code ${code}`));
    });
    out.on("close", resolve);
  });

  const { size } = await stat(filepath);
  let location = filepath;
  let offsite = false;

  // Prefer Backblaze B2 (the same target backup-verify reads), then any S3 provider.
  const b2 = b2Config();
  const s3 = b2 ? null : s3Config();
  if (b2) {
    console.log(`Uploading to b2://${b2.bucket}/${b2.prefix}${filename} ...`);
    const body = await readFile(filepath);
    const r = await b2Upload(b2, filename, body);
    location = r.location;
    offsite = true;
    console.log(`Uploaded: ${location} (${r.sizeBytes} bytes)`);
  } else if (s3) {
    const key = `${s3.prefix}${filename}`;
    console.log(`Uploading to s3://${s3.bucket}/${key} ...`);
    const body = await readFile(filepath);
    location = await putObject(s3, key, body);
    offsite = true;
    console.log(`Uploaded: ${location}`);
  } else {
    console.log("No off-site target configured; kept local backup only (set B2_* to upload off-site).");
  }

  const durationMs = Date.now() - started;
  await recordRun({
    kind: "backup",
    status: "success",
    location,
    sizeBytes: size,
    durationMs,
    detail: offsite ? "off-site" : "local-only",
  });
  console.log(`Backup complete: ${(size / 1024 / 1024).toFixed(2)} mb in ${durationMs}ms.`);
}

main().catch(async (e) => {
  const message = e && e.message ? e.message : String(e);
  console.error(`Backup failed: ${message}`);
  await recordRun({ kind: "backup", status: "failed", detail: message.slice(0, 480) });
  process.exit(1);
});
