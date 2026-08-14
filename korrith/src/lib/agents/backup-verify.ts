import { execFile } from "node:child_process";
import { gunzipSync } from "node:zlib";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import { prisma } from "@/lib/prisma";
import { reconcileCapabilityFindings, type CapabilityFindingInput } from "@/lib/agents/layer2-verify";
import { recordEvent } from "@/lib/events";

/*
 * backup-verify: real recovery assurance for the estate's OWN off-box database
 * backup, the sibling of vuln-scan and secret-scan and the same estate-own,
 * estate-only scoping. It fetches the latest DB backup from Backblaze B2 READ-ONLY
 * (B2_KEY_ID, B2_APP_KEY read-only, B2_BUCKET, BACKUP_PREFIX), restores it into an
 * ISOLATED, DISPOSABLE SCRATCH database, runs integrity checks, then tears the
 * scratch database down. "verified" means a backup actually restored and passed
 * integrity, nothing less.
 *
 * HARD SAFETY RULE (non-negotiable, has its own test):
 *   - The restore target is ALWAYS a freshly created scratch database, NEVER the
 *     production database. The runner REFUSES to run if its scratch target resolves
 *     to the prod connection (same server AND same database name).
 *   - The scratch database is dropped after every run (success or failure).
 *   - B2 access is read-only.
 *   - Backup CONTENTS are never logged, rendered or exported - a DB backup carries
 *     PII and secrets. Only the restore RESULT and integrity METRICS are reported
 *     (table count, total rows, a sentinel boolean, sizes, durations, timestamps).
 *
 * Findings (a failed restore, or a stale/missing backup) are recorded as
 * ESTATE-ONLY insights (entityType "platform"), control-mapped via the shared
 * control-map (finding type "backup"). The posture score is unchanged (a separate
 * assurance dimension).
 */

export const BACKUP_VERIFY_AGENT = "backup-verify";

// Honest outcome, never conflating a passed verification with an unreachable run:
//   verified    - a backup was found, restored cleanly into scratch, integrity passed
//   failed      - a backup was found but the restore or an integrity check failed
//   unavailable - cannot reach B2 / no backup found / the restore could not run
export type BackupVerifyStatus = "verified" | "failed" | "unavailable";

export type BackupMeta = { key: string; sizeBytes: number; lastModified: Date };
export type IntegrityResult = { ok: boolean; tables: number; rows: number; sentinelOk: boolean; detail: string };
export type BackupVerifyResult = {
  status: BackupVerifyStatus;
  // Did the restore-test actually EXECUTE (a real restore into scratch ran)? false when the test could not
  // run at all (no scratch target, cannot create the scratch database, harness unavailable). This is the
  // load-bearing distinction: a test that could not run is honest-UNDETERMINED, never a FAILED.
  ran: boolean;
  backup: BackupMeta | null;
  ageHours: number | null;
  restoreDurationMs: number | null;
  integrity: IntegrityResult | null;
  reason: string; // safe, content-free explanation
};

// The restore step's outcome. `ran` = the restore actually executed (psql replayed the dump); false means it
// could not even start (scratch provisioning failed / refused). Exported so the runner's classification can
// be tested with an injected restore, never a real one.
export type RestoreOutcome = { ran: boolean; restored: boolean; durationMs: number; integrity: IntegrityResult; reason: string };
// The off-box fetch outcome, distinguishing an empty bucket (we looked, there is no backup) from an
// unreachable/unconfigured store (we could not look) so the finding logic is honest about which it is.
export type FetchOutcome = { found: true; meta: BackupMeta; gzipped: Buffer } | { found: false; reachable: boolean };

type Conn = { socket: string | null; host: string | null; port: string; user: string; password: string | null; db: string };

// Parse a postgres connection string into its server coordinates, credentials and
// database name. Supports the unix-socket form (?host=/dir) used by the deployment.
// The password is captured too, so the createdb/dropdb/psql CLIs authenticate the
// same way the app does (a password-auth server needs PGPASSWORD; without it they
// fail to connect, which previously surfaced only as "could not create the scratch
// database").
export function parseConn(url: string): Conn | null {
  try {
    const u = new URL(url);
    const socket = u.searchParams.get("host");
    return {
      socket: socket || null,
      host: socket ? null : u.hostname || null,
      port: u.port || "5432",
      user: decodeURIComponent(u.username || "postgres"),
      password: u.password ? decodeURIComponent(u.password) : null,
      db: decodeURIComponent(u.pathname.replace(/^\//, "")) || "postgres",
    };
  } catch {
    return null;
  }
}

// The hard safety predicate: would this scratch target hit production? True when the
// scratch database is on the same server AND has the same database name as prod, OR
// when the scratch name does not look like a disposable scratch name. The runner
// refuses on true.
export function targetsProd(prod: Conn, scratchDb: string): boolean {
  if (!/^korrith_bkpverify_[a-z0-9]+$/.test(scratchDb)) return true; // must be a disposable scratch name
  if (scratchDb === prod.db) return true; // never the prod database name
  return false;
}

function pgEnv(c: Conn): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = { ...process.env };
  if (c.socket) env.PGHOST = c.socket;
  else if (c.host) env.PGHOST = c.host;
  env.PGPORT = c.port;
  env.PGUSER = c.user;
  // Authenticate exactly as the app does. On a password-auth server the CLIs need
  // this; on socket/trust auth it is absent and harmless.
  if (c.password) env.PGPASSWORD = c.password;
  else delete env.PGPASSWORD;
  // Never inherit a stray PGDATABASE from the environment: the maintenance database
  // for createdb/dropdb is passed explicitly (--maintenance-db) and psql is given an
  // explicit -d, so the CLIs never silently connect to the wrong database.
  delete env.PGDATABASE;
  return env;
}

// A single, content-free line of the real underlying CLI error, so a failure is
// diagnosable from the finding evidence without ever leaking dump contents. Em and
// en dashes are normalised to a plain hyphen, whitespace collapsed, and the length
// capped.
function cliError(r: { out: string; err: string }): string {
  const raw = (r.err || r.out || "unknown error").replace(/\s*[—–]\s*/g, " - ").replace(/\s+/g, " ").trim();
  return raw.slice(0, 300) || "unknown error";
}

// Classify a createdb failure into a SPECIFIC, actionable reason while always
// carrying the raw Postgres error. The prod failure surfaced only as a generic
// "could not create the scratch database"; this names the distinct modes (the role
// lacks CREATEDB, the database already exists, the server is unreachable) so the
// finding evidence is diagnosable. Pure and exported for the test.
export function classifyCreatedbError(r: { out: string; err: string }): string {
  const raw = cliError(r);
  if (/permission denied to create database/i.test(raw)) {
    return `the DATABASE_URL role cannot create a database (lacks CREATEDB): grant CREATEDB to the role, or provide a maintenance role with createdb rights. Raw error: ${raw}`;
  }
  if (/already exists/i.test(raw)) {
    return `a scratch database of this name already exists and could not be dropped first: ${raw}`;
  }
  if (/could not connect|connection refused|could not translate host|no such file or directory/i.test(raw)) {
    return `could not connect to Postgres to create the scratch database: ${raw}`;
  }
  if (/does not exist/i.test(raw)) {
    return `the maintenance database used for createdb does not exist: ${raw}`;
  }
  return `could not create the scratch database: ${raw}`;
}

function run(bin: string, args: string[], env: NodeJS.ProcessEnv, input?: string): Promise<{ ok: boolean; out: string; err: string }> {
  return new Promise((resolve) => {
    const child = execFile(bin, args, { env, timeout: 120_000, maxBuffer: 256 * 1024 * 1024 }, (e, stdout, stderr) => {
      resolve({ ok: !e, out: stdout || "", err: stderr || "" });
    });
    if (input != null) {
      child.stdin?.write(input);
      child.stdin?.end();
    }
  });
}

// Restore a plain-SQL dump into a freshly created scratch database and run the
// integrity checks, then drop the scratch database. The prod connection is NEVER
// the target (guarded by targetsProd). Returns the integrity result and timing.
// Backup CONTENTS never leave this function - only counts and a sentinel boolean.
export async function restoreIntoScratch(
  prod: Conn,
  scratchDb: string,
  sql: string
): Promise<RestoreOutcome> {
  if (targetsProd(prod, scratchDb)) {
    // The test could not run (it refused an unsafe target): ran=false -> honest-undetermined, never a FAILED.
    return { ran: false, restored: false, durationMs: 0, integrity: { ok: false, tables: 0, rows: 0, sentinelOk: false, detail: "refused" }, reason: "refused: scratch target resolves to production" };
  }
  const env = pgEnv(prod);
  // The maintenance database createdb/dropdb connect to while creating/dropping the
  // scratch. It MUST be a database that exists: createdb's default is the "postgres"
  // database, which on many managed/prod servers does not exist (the app's own
  // database has a different name), so the previous default-maintenance-db createdb
  // failed with "database postgres does not exist" even for a superuser. We use the
  // app's REAL database (from DATABASE_URL), which is guaranteed to exist; the
  // targetsProd guard above guarantees the scratch is never that database. createdb
  // and dropdb each issue their single statement in autocommit (CREATE/DROP DATABASE
  // cannot run inside a transaction block), so there is no transaction to fall foul of.
  const maint = `--maintenance-db=${prod.db}`;
  // Drop a leftover scratch of the same name first (--force terminates any orphaned
  // connection from a prior failed run so the create below cannot collide).
  await run("dropdb", ["--if-exists", "--force", maint, scratchDb], env);
  const created = await run("createdb", [maint, scratchDb], env);
  if (!created.ok) {
    // The scratch database could not be provisioned, so the restore-test COULD NOT RUN (ran=false). This is
    // NOT evidence the backup is unrecoverable (the classic false-FAILED): it is honest-undetermined. Surface
    // the REAL Postgres error, classified into a specific actionable mode (role lacks CREATEDB, already
    // exists, unreachable), so the finding evidence is diagnosable.
    return { ran: false, restored: false, durationMs: 0, integrity: { ok: false, tables: 0, rows: 0, sentinelOk: false, detail: "scratch create failed" }, reason: classifyCreatedbError(created) };
  }

  let restored = false;
  let durationMs = 0;
  let integrity: IntegrityResult = { ok: false, tables: 0, rows: 0, sentinelOk: false, detail: "not run" };
  let reason = "";
  const dir = mkdtempSync(path.join(tmpdir(), "bkpverify-"));
  const sqlPath = path.join(dir, "dump.sql");
  try {
    writeFileSync(sqlPath, sql);
    const t0 = Date.now();
    // ON_ERROR_STOP so a broken/corrupt dump fails the restore rather than limping.
    const res = await run("psql", ["-v", "ON_ERROR_STOP=1", "-q", "-d", scratchDb, "-f", sqlPath], env);
    durationMs = Date.now() - t0;
    restored = res.ok;
    if (!restored) {
      reason = "restore failed (the backup did not restore cleanly)";
    } else {
      // Integrity metrics only (never contents): table count, total live rows, and a
      // sentinel (an expected core table exists and is queryable).
      const q = await run(
        "psql",
        ["-tA", "-d", scratchDb, "-c", "SELECT (SELECT count(*) FROM information_schema.tables WHERE table_schema='public'), (SELECT coalesce(sum(n_live_tup),0)::bigint FROM pg_stat_user_tables), (SELECT to_regclass('public.\"Org\"') IS NOT NULL);"],
        env
      );
      const parts = q.out.trim().split("|");
      const tables = Number(parts[0] ?? 0);
      const rows = Number(parts[1] ?? 0);
      const sentinelOk = (parts[2] ?? "").trim() === "t";
      const ok = q.ok && tables > 0 && sentinelOk;
      integrity = { ok, tables, rows, sentinelOk, detail: ok ? "schema present, sentinel ok" : "schema or sentinel check failed" };
      reason = ok ? "restored cleanly into scratch, integrity passed" : "restored but integrity checks failed";
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
    // Always tear the scratch database down (--force so a lingering connection from
    // the restore never leaves an orphan), via the same existing maintenance database.
    await run("dropdb", ["--if-exists", "--force", maint, scratchDb], env);
  }
  // The restore EXECUTED (the scratch was created and psql replayed the dump), so ran=true: a restored+ok is
  // VERIFIED, a not-restored / integrity-failed here is a GENUINE failure (the backup did not come back).
  return { ran: true, restored, durationMs, integrity, reason };
}

// Default B2 fetch of the latest backup under BACKUP_PREFIX (read-only, native B2 API). Returns a discriminated
// outcome: `{found:true, ...}` on success; `{found:false, reachable:true}` when the bucket was listed but is
// EMPTY (a real "no backup" -> missing finding); `{found:false, reachable:false}` when B2 is not configured or
// unreachable (we could not look -> honest-undetermined, never a fabricated "missing"). Never throws.
async function defaultFetchBackup(): Promise<FetchOutcome> {
  const keyId = process.env.B2_KEY_ID;
  const appKey = process.env.B2_APP_KEY;
  const bucket = process.env.B2_BUCKET;
  const prefix = process.env.BACKUP_PREFIX ?? "";
  if (!keyId || !appKey || !bucket) return { found: false, reachable: false };
  try {
    const auth = await fetch("https://api.backblazeb2.com/b2api/v3/b2_authorize_account", {
      headers: { Authorization: `Basic ${Buffer.from(`${keyId}:${appKey}`).toString("base64")}` },
      signal: AbortSignal.timeout(10_000),
    });
    if (!auth.ok) return { found: false, reachable: false };
    const a = (await auth.json()) as { authorizationToken: string; accountId?: string; apiInfo?: { storageApi?: { apiUrl?: string; downloadUrl?: string } }; apiUrl?: string; downloadUrl?: string };
    const apiUrl = a.apiInfo?.storageApi?.apiUrl ?? a.apiUrl;
    const downloadUrl = a.apiInfo?.storageApi?.downloadUrl ?? a.downloadUrl;
    if (!apiUrl || !downloadUrl || !a.accountId) return { found: false, reachable: false };
    const buckets = await fetch(`${apiUrl}/b2api/v3/b2_list_buckets`, {
      method: "POST",
      headers: { Authorization: a.authorizationToken, "content-type": "application/json" },
      body: JSON.stringify({ accountId: a.accountId, bucketName: bucket }),
      signal: AbortSignal.timeout(10_000),
    }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
    const bucketId = (buckets as { buckets?: { bucketId: string; bucketName: string }[] } | null)?.buckets?.find((b) => b.bucketName === bucket)?.bucketId;
    if (!bucketId) return { found: false, reachable: false };
    const list = await fetch(`${apiUrl}/b2api/v3/b2_list_file_names`, {
      method: "POST",
      headers: { Authorization: a.authorizationToken, "content-type": "application/json" },
      body: JSON.stringify({ bucketId, prefix, maxFileCount: 1000 }),
      signal: AbortSignal.timeout(10_000),
    }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
    if (list == null) return { found: false, reachable: false }; // the list call itself failed -> could not look
    const files = (list as { files?: { fileName: string; contentLength: number; uploadTimestamp: number }[] }).files ?? [];
    if (!files.length) return { found: false, reachable: true }; // listed cleanly, bucket is empty -> real "no backup"
    const latest = files.reduce((m, f) => (f.uploadTimestamp > m.uploadTimestamp ? f : m));
    const dl = await fetch(`${downloadUrl}/file/${bucket}/${encodeURIComponent(latest.fileName)}`, {
      headers: { Authorization: a.authorizationToken },
      signal: AbortSignal.timeout(120_000),
    });
    if (!dl.ok) return { found: false, reachable: false };
    const buf = Buffer.from(await dl.arrayBuffer());
    return { found: true, meta: { key: latest.fileName, sizeBytes: latest.contentLength, lastModified: new Date(latest.uploadTimestamp) }, gzipped: buf };
  } catch {
    return { found: false, reachable: false };
  }
}

export async function runBackupVerify(
  orgId: string,
  opts: {
    fetchBackup?: () => Promise<FetchOutcome>;
    // Injectable so the classification can be tested without ever running a real restore.
    restore?: (prod: Conn, scratchDb: string, sql: string) => Promise<RestoreOutcome>;
    prodUrl?: string;
    scratchDb?: string;
    skip?: boolean;
    now?: number;
  } = {}
): Promise<BackupVerifyResult> {
  const now = opts.now ?? Date.now();
  const prodUrl = opts.prodUrl ?? process.env.DATABASE_URL ?? "";
  const prod = parseConn(prodUrl);
  const scratchDb = opts.scratchDb ?? `korrith_bkpverify_${Math.random().toString(36).slice(2, 10)}`;

  // Honest-undetermined: the test could not run (ran=false), so it is NEVER a FAILED. `backup` is carried when
  // a real backup was fetched but the restore could not run, so the finding logic can say "unverified" (not
  // "missing", not "failed").
  const unavailable = async (reason: string, backup: BackupMeta | null = null, ageHours: number | null = null): Promise<BackupVerifyResult> => {
    const r: BackupVerifyResult = { status: "unavailable", ran: false, backup, ageHours, restoreDurationMs: null, integrity: null, reason };
    await recordBackupVerifyFindings(orgId, r);
    return r;
  };

  if (opts.skip) return unavailable("backup-verify skipped in this environment");
  if (!prod) return unavailable("no database connection configured");

  // When B2 is simply not configured (e.g. the sandbox / dev), report an honest "B2 not configured"
  // unavailable with NO finding - we cannot assert a backup is missing when we never attempted a reachable B2.
  const b2Configured = Boolean(process.env.B2_KEY_ID && process.env.B2_APP_KEY && process.env.B2_BUCKET);
  const usingInjected = Boolean(opts.fetchBackup);
  if (!usingInjected && !b2Configured) return unavailable("B2 not configured");

  const fetchBackup = opts.fetchBackup ?? defaultFetchBackup;
  const found = await fetchBackup();
  if (!found.found) {
    // reachable + empty is a real "no backup" (missing); unreachable is "could not look" (undetermined).
    return found.reachable ? unavailable("no off-box backup found in the bucket") : unavailable("cannot reach the off-box backup store");
  }

  const ageHours = (now - found.meta.lastModified.getTime()) / 3_600_000;

  // Safety gate: refuse before touching anything if the scratch target resolves to prod. A refusal means the
  // test COULD NOT RUN (a backup exists but was not verified) -> honest-undetermined, never a FAILED.
  if (targetsProd(prod, scratchDb)) return unavailable("refused: scratch target resolves to production", found.meta, ageHours);

  let sql: string;
  try {
    sql = gunzipSync(found.gzipped).toString("utf8");
  } catch {
    // A backup that will not even decompress is a REAL failure (proven unrestorable), not undetermined.
    const r: BackupVerifyResult = { status: "failed", ran: true, backup: found.meta, ageHours, restoreDurationMs: null, integrity: { ok: false, tables: 0, rows: 0, sentinelOk: false, detail: "decompress failed" }, reason: "the backup could not be decompressed (corrupt)" };
    await recordBackupVerifyFindings(orgId, r);
    return r;
  }

  const restore = opts.restore ?? restoreIntoScratch;
  const o = await restore(prod, scratchDb, sql);
  // The load-bearing classification:
  //   verified    - the restore RAN and the data came back (restored + integrity ok). The ONLY pass.
  //   unavailable - the restore COULD NOT RUN (ran=false: no scratch target / createdb denied). Undetermined,
  //                 NEVER a FAILED (this was the bug: a can't-run read as a critical restore-test FAILED).
  //   failed      - the restore RAN and the backup did NOT come back (a real negative).
  const status: BackupVerifyStatus = o.ran && o.restored && o.integrity.ok ? "verified" : !o.ran ? "unavailable" : "failed";
  const result: BackupVerifyResult = { status, ran: o.ran, backup: found.meta, ageHours, restoreDurationMs: o.durationMs, integrity: o.integrity, reason: o.reason };
  await recordBackupVerifyFindings(orgId, result);
  return result;
}

// Record the outcome: a coverage event always, plus an estate-only FINDING when the
// restore failed or the backup is stale/missing (these are real assurance findings:
// the backups do not actually recover). A clean "verified" raises no finding. The
// control mapping is routed through the shared control-map (finding type "backup").
const STALE_HOURS = 48;
export async function recordBackupVerifyFindings(orgId: string, r: BackupVerifyResult): Promise<void> {
  const clean = (s: string) => s.replace(/\s*[—–]\s*/g, " - ").replace(/\s{2,}/g, " ").trim();
  const ageStr = r.ageHours != null ? `${Math.round(r.ageHours)}h old` : "age unknown";

  // The honest state buckets:
  //   couldNotRun - a real backup WAS fetched but the restore could not run (undetermined, NOT failed).
  //   missing     - we looked and there is no off-box backup (reachable + empty).
  //   couldNotLook- we could not even look (B2 unreachable / not configured / skip / no db conn). Undetermined,
  //                 and it must NOT resolve a prior real finding (no fabricated recovery assurance).
  const couldNotRun = r.status === "unavailable" && r.backup != null;
  const missing = r.status === "unavailable" && /no off-box backup found/i.test(r.reason);
  const couldNotLook = r.status === "unavailable" && !couldNotRun && !missing;

  const ev = await recordEvent({
    orgId,
    source: BACKUP_VERIFY_AGENT,
    type: "backup.verified",
    severity: "info",
    entityType: "platform",
    entityId: orgId,
    payload: {
      status: r.status,
      ran: r.ran, // did the restore-test actually execute?
      // Metrics only, never backup contents.
      backupKey: r.backup?.key ?? null,
      // The actual off-box backup time (the newest file the test saw in B2). Drives the truthful "last backup"
      // read on the dashboard, independent of the BackupRun ledger (which can lag a manual/today's backup).
      backupAt: r.backup?.lastModified ? r.backup.lastModified.toISOString() : null,
      sizeBytes: r.backup?.sizeBytes ?? null,
      ageHours: r.ageHours != null ? Math.round(r.ageHours * 10) / 10 : null,
      restoreDurationMs: r.restoreDurationMs,
      integrity: r.integrity ? { ok: r.integrity.ok, tables: r.integrity.tables, rows: r.integrity.rows, sentinelOk: r.integrity.sentinelOk } : null,
      reason: r.reason,
    },
  });

  let finding: { title: string; severity: "high" | "critical" | "medium"; rec: string } | null = null;
  if (r.status === "failed") {
    // GENUINE failure only: the restore RAN and the backup did not come back. This is the one critical FAILED.
    finding = { title: "Off-box backup restore-test FAILED", severity: "critical", rec: `The latest off-box DB backup (${ageStr}) was restored into an isolated scratch database and did NOT come back cleanly: ${r.reason}. Your backups may not actually recover. Investigate the backup job and the dump integrity.` };
  } else if (couldNotRun) {
    // A real backup exists but the restore-test could not run: honest-UNDETERMINED, never a false FAILED.
    finding = { title: "Off-box backup recovery is UNVERIFIED", severity: "high", rec: `A real off-box DB backup exists (${ageStr}) but the restore-test could NOT run, so recovery is not yet proven: ${r.reason}. This is NOT a confirmed backup failure - it is an unverified state. Let the restore-test run against a throwaway scratch database (e.g. grant the DB role CREATEDB, or provide a scratch target) so recovery can be proven.` };
  } else if (missing) {
    finding = { title: "Off-box backup missing or unreachable", severity: "high", rec: `No off-box DB backup was found: ${r.reason}. A recovery cannot be assured. Confirm the backup job is running and uploading to B2.` };
  } else if (r.status === "verified" && r.ageHours != null && r.ageHours > STALE_HOURS) {
    finding = { title: "Off-box backup is stale", severity: "high", rec: `The most recent verified off-box backup is ${ageStr} (older than ${STALE_HOURS}h). Restore tested clean, but a stale backup loses recent data on recovery. Check the backup cadence.` };
  }

  const inputs: CapabilityFindingInput[] = finding
    ? [{ title: clean(finding.title).slice(0, 200), severity: finding.severity, recommendation: clean(finding.rec) }]
    : [];

  // A run RESOLVES prior findings only when it actually determined the current recovery state: verified (proven
  // recoverable), failed (proven not), couldNotRun (a backup exists but is unverifiable -> replaces a stale
  // FAILED with the honest UNVERIFIED), or missing (looked, none). A run that could not even look does NOT
  // touch prior findings (never a fabricated resolution). This is what auto-corrects the old false FAILED: the
  // next daily run reads couldNotRun and reconciles the finding set to the honest UNVERIFIED.
  const looked = !couldNotLook;
  await reconcileCapabilityFindings(
    orgId,
    { sourceAgent: BACKUP_VERIFY_AGENT, entityType: "platform", entityId: orgId },
    { scanRan: looked, findings: inputs, scanEventId: ev.id }
  );
}

// The latest recorded backup-verify state for this org, or null when none has run.
// Drives the honest agent card and the Backups tile: a real "verified"/"failed"
// state with the last-verified timestamp, or "unavailable" when B2/the restore
// could not run.
export type BackupVerifyStateInfo = {
  status: BackupVerifyStatus;
  // A backup WAS found but the restore-test could not run (undetermined) -- distinct from a genuine FAILED and
  // from a never-run pending. Lets the dashboard show an honest "unverified" rather than a misleading FAILED.
  couldNotRun: boolean;
  ageHours: number | null;
  restoreDurationMs: number | null;
  integrityOk: boolean;
  verifiedAt: Date;
  // The actual off-box backup time the test last saw in B2 (null when it could not look). The truthful
  // "last off-box backup" source, independent of the BackupRun ledger.
  backupAt: Date | null;
};
export async function backupVerifyState(orgId: string): Promise<BackupVerifyStateInfo | null> {
  const ev = await prisma.event.findFirst({
    where: { orgId, source: BACKUP_VERIFY_AGENT, type: "backup.verified" },
    orderBy: { createdAt: "desc" },
    select: { payload: true, createdAt: true },
  });
  if (!ev) return null;
  const p = (ev.payload ?? {}) as Record<string, unknown>;
  const status: BackupVerifyStatus = p.status === "verified" || p.status === "failed" || p.status === "unavailable" ? (p.status as BackupVerifyStatus) : "unavailable";
  const integrity = p.integrity as { ok?: boolean } | null;
  const backupAt = typeof p.backupAt === "string" ? new Date(p.backupAt) : null;
  return {
    status,
    // Undetermined: unavailable, but a real backup was seen (backupAt present) -- the restore just could not run.
    couldNotRun: status === "unavailable" && backupAt != null,
    ageHours: typeof p.ageHours === "number" ? p.ageHours : null,
    restoreDurationMs: typeof p.restoreDurationMs === "number" ? p.restoreDurationMs : null,
    integrityOk: integrity?.ok === true,
    verifiedAt: ev.createdAt,
    backupAt: backupAt && !Number.isNaN(backupAt.getTime()) ? backupAt : null,
  };
}

export async function backupVerifyHasRun(orgId: string): Promise<boolean> {
  const s = await backupVerifyState(orgId);
  return s != null && s.status !== "unavailable";
}
