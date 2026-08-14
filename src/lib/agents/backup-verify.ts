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
  backup: BackupMeta | null;
  ageHours: number | null;
  restoreDurationMs: number | null;
  integrity: IntegrityResult | null;
  reason: string; // safe, content-free explanation
};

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
): Promise<{ restored: boolean; durationMs: number; integrity: IntegrityResult; reason: string }> {
  if (targetsProd(prod, scratchDb)) {
    return { restored: false, durationMs: 0, integrity: { ok: false, tables: 0, rows: 0, sentinelOk: false, detail: "refused" }, reason: "refused: scratch target resolves to production" };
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
    // Surface the REAL Postgres error, classified into a specific actionable mode
    // (role lacks CREATEDB, already exists, unreachable), so the finding evidence is
    // diagnosable rather than an opaque "could not create the scratch database".
    return { restored: false, durationMs: 0, integrity: { ok: false, tables: 0, rows: 0, sentinelOk: false, detail: "scratch create failed" }, reason: classifyCreatedbError(created) };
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
  return { restored, durationMs, integrity, reason };
}

// Default B2 fetch of the latest backup under BACKUP_PREFIX (read-only, native B2
// API). Returns null when B2 is not configured or unreachable, or no backup is
// found, so the status resolves to "unavailable". Never throws.
async function defaultFetchBackup(): Promise<{ meta: BackupMeta; gzipped: Buffer } | null> {
  const keyId = process.env.B2_KEY_ID;
  const appKey = process.env.B2_APP_KEY;
  const bucket = process.env.B2_BUCKET;
  const prefix = process.env.BACKUP_PREFIX ?? "";
  if (!keyId || !appKey || !bucket) return null;
  try {
    const auth = await fetch("https://api.backblazeb2.com/b2api/v3/b2_authorize_account", {
      headers: { Authorization: `Basic ${Buffer.from(`${keyId}:${appKey}`).toString("base64")}` },
      signal: AbortSignal.timeout(10_000),
    });
    if (!auth.ok) return null;
    const a = (await auth.json()) as { authorizationToken: string; accountId?: string; apiInfo?: { storageApi?: { apiUrl?: string; downloadUrl?: string } }; apiUrl?: string; downloadUrl?: string };
    const apiUrl = a.apiInfo?.storageApi?.apiUrl ?? a.apiUrl;
    const downloadUrl = a.apiInfo?.storageApi?.downloadUrl ?? a.downloadUrl;
    if (!apiUrl || !downloadUrl || !a.accountId) return null;
    const buckets = await fetch(`${apiUrl}/b2api/v3/b2_list_buckets`, {
      method: "POST",
      headers: { Authorization: a.authorizationToken, "content-type": "application/json" },
      body: JSON.stringify({ accountId: a.accountId, bucketName: bucket }),
      signal: AbortSignal.timeout(10_000),
    }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
    const bucketId = (buckets as { buckets?: { bucketId: string; bucketName: string }[] } | null)?.buckets?.find((b) => b.bucketName === bucket)?.bucketId;
    if (!bucketId) return null;
    const list = await fetch(`${apiUrl}/b2api/v3/b2_list_file_names`, {
      method: "POST",
      headers: { Authorization: a.authorizationToken, "content-type": "application/json" },
      body: JSON.stringify({ bucketId, prefix, maxFileCount: 1000 }),
      signal: AbortSignal.timeout(10_000),
    }).then((r) => (r.ok ? r.json() : null)).catch(() => null);
    const files = (list as { files?: { fileName: string; contentLength: number; uploadTimestamp: number }[] } | null)?.files ?? [];
    if (!files.length) return null;
    const latest = files.reduce((m, f) => (f.uploadTimestamp > m.uploadTimestamp ? f : m));
    const dl = await fetch(`${downloadUrl}/file/${bucket}/${encodeURIComponent(latest.fileName)}`, {
      headers: { Authorization: a.authorizationToken },
      signal: AbortSignal.timeout(120_000),
    });
    if (!dl.ok) return null;
    const buf = Buffer.from(await dl.arrayBuffer());
    return { meta: { key: latest.fileName, sizeBytes: latest.contentLength, lastModified: new Date(latest.uploadTimestamp) }, gzipped: buf };
  } catch {
    return null;
  }
}

export async function runBackupVerify(
  orgId: string,
  opts: {
    fetchBackup?: () => Promise<{ meta: BackupMeta; gzipped: Buffer } | null>;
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

  const unavailable = async (reason: string): Promise<BackupVerifyResult> => {
    const r: BackupVerifyResult = { status: "unavailable", backup: null, ageHours: null, restoreDurationMs: null, integrity: null, reason };
    await recordBackupVerifyFindings(orgId, r);
    return r;
  };

  if (opts.skip) return unavailable("backup-verify skipped in this environment");
  if (!prod) return unavailable("no database connection configured");

  // When B2 is simply not configured (e.g. the sandbox / dev), report an honest
  // "B2 not configured" unavailable with NO finding - we cannot assert a backup is
  // missing when we never attempted a reachable B2. A configured-but-empty/unreachable
  // B2 is a real "missing/unreachable" finding below.
  const b2Configured = Boolean(process.env.B2_KEY_ID && process.env.B2_APP_KEY && process.env.B2_BUCKET);
  const usingInjected = Boolean(opts.fetchBackup);
  if (!usingInjected && !b2Configured) return unavailable("B2 not configured");

  const fetchBackup = opts.fetchBackup ?? defaultFetchBackup;
  const found = await fetchBackup();
  if (!found) return unavailable("cannot reach B2 or no backup found");

  const ageHours = (now - found.meta.lastModified.getTime()) / 3_600_000;

  // Safety gate: refuse before touching anything if the scratch target resolves to
  // prod. (restoreIntoScratch enforces this again as defense in depth.)
  if (targetsProd(prod, scratchDb)) {
    const r: BackupVerifyResult = { status: "unavailable", backup: found.meta, ageHours, restoreDurationMs: null, integrity: null, reason: "refused: scratch target resolves to production" };
    await recordBackupVerifyFindings(orgId, r);
    return r;
  }

  let sql: string;
  try {
    sql = gunzipSync(found.gzipped).toString("utf8");
  } catch {
    // A backup that will not even decompress is a real failure, not unavailable.
    const r: BackupVerifyResult = { status: "failed", backup: found.meta, ageHours, restoreDurationMs: null, integrity: { ok: false, tables: 0, rows: 0, sentinelOk: false, detail: "decompress failed" }, reason: "the backup could not be decompressed (corrupt)" };
    await recordBackupVerifyFindings(orgId, r);
    return r;
  }

  const { restored, durationMs, integrity, reason } = await restoreIntoScratch(prod, scratchDb, sql);
  const status: BackupVerifyStatus = restored && integrity.ok ? "verified" : "failed";
  const result: BackupVerifyResult = { status, backup: found.meta, ageHours, restoreDurationMs: durationMs, integrity, reason };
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
  const stale = r.status === "unavailable" && /no backup/i.test(r.reason);
  const ageStr = r.ageHours != null ? `${Math.round(r.ageHours)}h old` : "age unknown";

  // The event is recorded FIRST so its id is the proof stored on any finding the Layer
  // 2 verification loop resolves this sweep. A successful restore-test ("verified") is
  // the passing scan that auto-resolves a prior FAILED/missing/stale finding.
  const ev = await recordEvent({
    orgId,
    source: BACKUP_VERIFY_AGENT,
    type: "backup.verified",
    severity: "info",
    entityType: "platform",
    entityId: orgId,
    payload: {
      status: r.status,
      // Metrics only, never backup contents.
      backupKey: r.backup?.key ?? null,
      sizeBytes: r.backup?.sizeBytes ?? null,
      ageHours: r.ageHours != null ? Math.round(r.ageHours * 10) / 10 : null,
      restoreDurationMs: r.restoreDurationMs,
      integrity: r.integrity ? { ok: r.integrity.ok, tables: r.integrity.tables, rows: r.integrity.rows, sentinelOk: r.integrity.sentinelOk } : null,
      reason: r.reason,
    },
  });

  let finding: { title: string; severity: "high" | "critical" | "medium"; rec: string } | null = null;
  if (r.status === "failed") {
    finding = { title: "Off-box backup restore-test FAILED", severity: "critical", rec: `The latest off-box DB backup (${ageStr}) did not restore cleanly into an isolated scratch database: ${r.reason}. Your backups may not actually recover. Investigate the backup job and the dump integrity.` };
  } else if (stale || (r.status === "unavailable" && /no backup/i.test(r.reason))) {
    finding = { title: "Off-box backup missing or unreachable", severity: "high", rec: `No off-box DB backup could be verified: ${r.reason}. A recovery cannot be assured. Confirm the backup job is running and uploading to B2.` };
  } else if (r.status === "verified" && r.ageHours != null && r.ageHours > STALE_HOURS) {
    finding = { title: "Off-box backup is stale", severity: "high", rec: `The most recent verified off-box backup is ${ageStr} (older than ${STALE_HOURS}h). Restore tested clean, but a stale backup loses recent data on recovery. Check the backup cadence.` };
  }

  const inputs: CapabilityFindingInput[] = finding
    ? [{ title: clean(finding.title).slice(0, 200), severity: finding.severity, recommendation: clean(finding.rec) }]
    : [];

  // The restore-test ran whenever B2 was reachable and a backup could be evaluated:
  // a "verified" (passing) or "failed" (definitive negative) read both ran. Only an
  // "unavailable" read (B2 unreachable / no backup found) did not run, and so never
  // resolves a prior finding (no fabricated recovery assurance).
  await reconcileCapabilityFindings(
    orgId,
    { sourceAgent: BACKUP_VERIFY_AGENT, entityType: "platform", entityId: orgId },
    { scanRan: r.status !== "unavailable", findings: inputs, scanEventId: ev.id }
  );
}

// The latest recorded backup-verify state for this org, or null when none has run.
// Drives the honest agent card and the Backups tile: a real "verified"/"failed"
// state with the last-verified timestamp, or "unavailable" when B2/the restore
// could not run.
export type BackupVerifyStateInfo = { status: BackupVerifyStatus; ageHours: number | null; restoreDurationMs: number | null; integrityOk: boolean; verifiedAt: Date };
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
  return {
    status,
    ageHours: typeof p.ageHours === "number" ? p.ageHours : null,
    restoreDurationMs: typeof p.restoreDurationMs === "number" ? p.restoreDurationMs : null,
    integrityOk: integrity?.ok === true,
    verifiedAt: ev.createdAt,
  };
}

export async function backupVerifyHasRun(orgId: string): Promise<boolean> {
  const s = await backupVerifyState(orgId);
  return s != null && s.status !== "unavailable";
}
