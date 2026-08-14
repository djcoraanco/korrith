import { execFile } from "node:child_process";
import path from "node:path";

import { prisma } from "@/lib/prisma";
import { listInternalAgents } from "@/lib/agents/control";
import { runScheduledSweeps } from "@/lib/sweep-schedule";
import { withSweepLock, newSweepHolder } from "@/lib/sweep-lock";
import { runAgentForOrg } from "@/lib/agents/registry";
import { triggerScheduledNewsFetch } from "@/lib/agents/news";
import { triggerScheduledKevFetch } from "@/lib/agents/kev";
import { runContinuousValidationTick } from "@/lib/agents/continuous-validation";
import { recordAudit } from "@/lib/audit";

/*
 * Internal scheduler. Runs inside the long-running app process, recovers all of
 * its state from the database on every tick, and fires each enabled agent on its
 * cadence with no human in the loop. It is idempotent across restarts (the next
 * run is recomputed from the last run in the audit log, so a restart never
 * double-fires), never stacks on a running sweep (the per-client in-flight lock),
 * and records every run it triggers as triggeredBy "schedule". /api/cron/sweep
 * stays as a manual and backup trigger.
 *
 * Auto-starts only when KORRITH_SCHEDULER is enabled. It starts from two places so
 * it is reliable in the Next.js standalone runtime: the instrumentation register
 * hook on boot, and a lazy start on the first authenticated request. In a
 * standalone build the instrumentation file is bundled separately from the route
 * handlers, so module-level state set by the scheduler is NOT visible to a page
 * render; the "running" indicator is therefore read from a DATABASE heartbeat the
 * tick writes, which is truthful regardless of which module instance is ticking.
 * The heartbeat also guards against two instances each starting a timer.
 */

// The built-in agents whose work is the posture sweep. When any of these is due
// the unified scheduled sweep runs (it records a SweepRun as triggeredBy
// schedule, updates the posture trend, and fires alerts on real breaches), and we
// record an agent.ran for each so the Agents page next/last-run stays honest.
const SWEEP_AGENTS = new Set(["argus-core", "site-posture", "cert-watch"]);

const HEARTBEAT_MODULE = "scheduler";

let localStarted = false;
let startedAt: number | null = null;
let ticking = false;
let timer: ReturnType<typeof setInterval> | null = null;

export type SchedulerStatus = { running: boolean; startedAt: number | null; lastTickAt: number | null };

function intervalMs(): number {
  return Math.max(15, Number(process.env.KORRITH_SCHEDULER_INTERVAL_SEC) || 60) * 1000;
}
function schedulerEnabled(): boolean {
  return process.env.KORRITH_SCHEDULER === "1" || process.env.KORRITH_SCHEDULER === "true";
}

// The honest scheduler configuration (read from the real environment) for the automation surface:
// whether the in-process scheduler is enabled and the tick interval. Never fabricated.
export function schedulerConfig(): { enabled: boolean; intervalSec: number } {
  return { enabled: schedulerEnabled(), intervalSec: Math.round(intervalMs() / 1000) };
}
// Whether an off-site backup target (Backblaze B2 or a generic S3) is configured, so the automation
// surface can honestly say the nightly backup runs only when there is somewhere off-site to write to.
export function offsiteBackupConfigured(): boolean {
  return offsiteConfigured();
}
// "Running" means a tick wrote a heartbeat recently (within two intervals). This
// is the slack window the indicator and the start-guard both use.
function freshWindowMs(): number {
  return intervalMs() * 2 + 30_000;
}

async function writeHeartbeat(orgId: string, lastTickAt: number): Promise<void> {
  try {
    const settings = { startedAt: startedAt ?? lastTickAt, lastTickAt };
    await prisma.moduleState.upsert({
      where: { orgId_moduleId: { orgId, moduleId: HEARTBEAT_MODULE } },
      create: { orgId, moduleId: HEARTBEAT_MODULE, settings },
      update: { settings },
    });
  } catch {
    // Heartbeat is best effort; a write failure never affects firing.
  }
}

// The honest scheduler status for one org, read from the database heartbeat the
// running tick writes. Truthful across the standalone module boundary, where the
// instrumentation-started scheduler lives in a different module instance than the
// page render.
export async function schedulerStatus(orgId: string): Promise<SchedulerStatus> {
  try {
    const row = await prisma.moduleState.findUnique({
      where: { orgId_moduleId: { orgId, moduleId: HEARTBEAT_MODULE } },
      select: { settings: true },
    });
    const s = (row?.settings ?? {}) as { startedAt?: number; lastTickAt?: number };
    const running = typeof s.lastTickAt === "number" && Date.now() - s.lastTickAt < freshWindowMs();
    return { running, startedAt: s.startedAt ?? null, lastTickAt: s.lastTickAt ?? null };
  } catch {
    return { running: false, startedAt: null, lastTickAt: null };
  }
}

// Is some scheduler instance already ticking (a recent heartbeat for any operator
// org)? Used so a second module instance does not start a duplicate timer.
async function heartbeatRecent(): Promise<boolean> {
  try {
    const rows = await prisma.moduleState.findMany({ where: { moduleId: HEARTBEAT_MODULE }, select: { settings: true } });
    const cutoff = Date.now() - freshWindowMs();
    return rows.some((r) => {
      const t = (r.settings as { lastTickAt?: number } | null)?.lastTickAt;
      return typeof t === "number" && t > cutoff;
    });
  } catch {
    return false;
  }
}

// Pure: is this agent due to run now? Enabled, and either never run or its last
// run plus its cadence has elapsed. Disabled agents are never due.
export function agentDue(
  a: { enabled: boolean; lastRunAt: Date | null; cadenceMinutes: number },
  now: number
): boolean {
  if (!a.enabled) return false;
  if (a.lastRunAt == null) return true;
  return a.lastRunAt.getTime() + a.cadenceMinutes * 60_000 <= now;
}

type TickResult = { orgId: string; fired: string[] };
type SweepFn = (orgId: string) => Promise<unknown>;
type RunAgentFn = (agentId: string, orgId: string) => Promise<unknown>;
type RunBackupFn = () => Promise<unknown>;

// Is an off-site backup target configured? Backblaze B2 (the target backup-verify
// reads), or any generic S3 provider. The nightly backup only runs when there is
// somewhere off-site to write to.
function offsiteConfigured(): boolean {
  const b2 = process.env.B2_KEY_ID && process.env.B2_APP_KEY && process.env.B2_BUCKET;
  const s3 = process.env.S3_ENDPOINT && process.env.S3_BUCKET && process.env.S3_ACCESS_KEY && process.env.S3_SECRET_KEY;
  return Boolean(b2 || s3);
}

// Pure cadence: is a nightly DB backup due now? At most once per ~20h, biased to a
// UTC night window (02:00-05:59), with a >26h catch-up so a missed window still runs.
// Exported so the cadence is tested without spawning anything.
export function backupDue(lastBackupAt: Date | null, now: number): boolean {
  const hours = lastBackupAt ? (now - lastBackupAt.getTime()) / 3_600_000 : Infinity;
  if (hours < 20) return false;
  const hourUTC = new Date(now).getUTCHours();
  const inWindow = hourUTC >= 2 && hourUTC < 6;
  return inWindow || hours >= 26;
}

// Spawn the existing backup script (gzipped pg_dump -> off-site B2/S3). It records
// its own BackupRun (success or failed). NODE_PATH includes the migrator deps tree
// the standalone runtime ships the script's @prisma/client in, plus the local tree
// for dev. Never rejects; the script owns its own error reporting.
function defaultRunBackup(): Promise<void> {
  return new Promise((resolve) => {
    const cwd = process.cwd();
    const env = {
      ...process.env,
      NODE_PATH: [path.join(cwd, "migrator/node_modules"), path.join(cwd, "node_modules"), process.env.NODE_PATH || ""].filter(Boolean).join(":"),
    };
    execFile(process.execPath, ["scripts/backup.mjs"], { cwd, env, timeout: 30 * 60_000, maxBuffer: 16 * 1024 * 1024 }, () => resolve());
  });
}

// A backup can run for minutes (a full pg_dump), so it must NEVER be awaited inside
// a scheduler tick: the callers fire-and-forget it. This guard skips a concurrent
// backup while one is already running.
let backupInFlight = false;

// Trigger the nightly off-site DB backup. Fully isolated: it never blocks the caller
// (the callers do not await it), never throws (it always resolves), and a concurrent
// backup is skipped. Gated by an off-site target being configured and the nightly
// cadence. Called from BOTH scheduled paths - the in-process tick AND the cron route
// (/api/cron/sweep) - so backups are not silently gated to the in-process scheduler.
// The runner is injectable for tests; the default spawns scripts/backup.mjs, which
// records its own success/failed BackupRun and owns its own error reporting.
// After any backup ATTEMPT (success or failed), wait at least this long before
// running again, so a persistently failing backup retries at most every ~30 min
// rather than spawning a pg_dump every tick.
const RETRY_BACKOFF_MS = 30 * 60_000;

export async function triggerNightlyBackup(
  now: number = Date.now(),
  runBackup: RunBackupFn = defaultRunBackup
): Promise<{ ran: boolean }> {
  if (backupInFlight) return { ran: false };
  if (!offsiteConfigured()) return { ran: false };
  backupInFlight = true;
  try {
    const [lastSuccess, lastAttempt] = await Promise.all([
      prisma.backupRun.findFirst({ where: { kind: "backup", status: "success" }, orderBy: { createdAt: "desc" }, select: { createdAt: true } }),
      prisma.backupRun.findFirst({ where: { kind: "backup" }, orderBy: { createdAt: "desc" }, select: { createdAt: true } }),
    ]);
    // Nightly cadence is driven by the last SUCCESS (a failed backup is not a backup).
    if (!backupDue(lastSuccess?.createdAt ?? null, now)) return { ran: false };
    // But do not hammer: back off briefly after any attempt, so a failing backup
    // does not spawn a dump every minute.
    if (lastAttempt && now - lastAttempt.createdAt.getTime() < RETRY_BACKOFF_MS) return { ran: false };
    await runBackup();
    return { ran: true };
  } catch {
    // best effort; the backup script records a failed BackupRun on its own errors.
    return { ran: false };
  } finally {
    backupInFlight = false;
  }
}

async function recordAgentRan(orgId: string, agentId: string) {
  await recordAudit({
    orgId,
    actorType: "system",
    action: "agent.ran",
    entityType: "agent",
    entityId: agentId,
    after: { trigger: "schedule" },
  });
}

// The default scheduled sweep, guarded by the DB-authoritative SweepLock so a scheduled tick can never run a
// second sweep concurrently with a manual trigger (or another container's tick). Returns false when the lock
// is already held (a sweep is running) so the caller skips it WITHOUT recording a fabricated agent.ran. The
// lock is renewed as the sweep advances.
async function defaultScheduledSweep(orgId: string): Promise<unknown> {
  const holder = newSweepHolder("scheduler");
  const r = await withSweepLock(orgId, holder, ({ renew }) => runScheduledSweeps(orgId, { onProgress: () => { void renew(); } }));
  return r.ran ? (r.result ?? true) : false;
}

async function fireDue(
  orgId: string,
  dueIds: string[],
  opts: { sweep?: SweepFn; runAgent?: RunAgentFn }
): Promise<string[]> {
  const sweep = opts.sweep ?? defaultScheduledSweep;
  const runAgent = opts.runAgent ?? ((id: string, oid: string) => runAgentForOrg(id, oid));
  const fired: string[] = [];

  // If any sweep-class agent is due, run the unified scheduled sweep once (it
  // covers the posture and cert agents, records the run as schedule, updates the
  // trend and fires alerts), then record an agent.ran for each due sweep agent.
  // A skipped sweep (the lock is held by a running manual/other sweep) records no agent.ran (it did not run).
  const sweepDue = dueIds.filter((id) => SWEEP_AGENTS.has(id));
  if (sweepDue.length) {
    const outcome = await sweep(orgId);
    if (outcome !== false) {
      for (const id of sweepDue) {
        await recordAgentRan(orgId, id);
        fired.push(id);
      }
    }
  }

  // Any remaining due agents (custom) run individually; runAgentForOrg records
  // their agent.ran via the normal run path.
  for (const id of dueIds) {
    if (fired.includes(id) || SWEEP_AGENTS.has(id)) continue;
    await runAgent(id, orgId);
    fired.push(id);
  }
  return fired;
}

// One scheduler tick: for every operator org, fire the agents that are due. Never
// overlaps another tick. Returns what it fired, per org. The sweep and per-agent
// runners are injectable for tests.
export async function runSchedulerTick(
  now: number = Date.now(),
  opts: { sweep?: SweepFn; runAgent?: RunAgentFn; runBackup?: RunBackupFn; orgIds?: string[] } = {}
): Promise<TickResult[]> {
  if (ticking) return [];
  ticking = true;
  try {
    const orgs = await prisma.org.findMany({
      where: { type: "operator", ...(opts.orgIds ? { id: { in: opts.orgIds } } : {}) },
      select: { id: true },
    });
    // Heartbeat FIRST for every operator org, before any agent run and before the
    // backup, so the "scheduler active" indicator is truthful whenever a tick runs,
    // regardless of what any job does after. writeHeartbeat is itself best-effort.
    for (const o of orgs) await writeHeartbeat(o.id, now);

    const results: TickResult[] = [];
    for (const o of orgs) {
      try {
        const agents = await listInternalAgents(o.id);
        const dueIds = agents.filter((a) => agentDue(a, now)).map((a) => a.agentId);
        const fired = dueIds.length ? await fireDue(o.id, dueIds, opts) : [];
        results.push({ orgId: o.id, fired });
      } catch {
        // One org's agent run never blocks the others (the heartbeat is already written).
        results.push({ orgId: o.id, fired: [] });
      }
    }

    // Nightly off-site DB backup (global), FIRE-AND-FORGET: never awaited here, so it
    // can never block the tick or starve the heartbeat, and never throws into the tick.
    void triggerNightlyBackup(now, opts.runBackup);

    // Scheduled news fetch (global, default region, weekly by default), FIRE-AND-FORGET on the SAME
    // tick so there is no second scheduler. Gated by a configured key; it owns its own run log.
    void triggerScheduledNewsFetch(now);

    // Scheduled CISA KEV catalog refresh (global, daily cadence), FIRE-AND-FORGET on the SAME tick so
    // there is no second scheduler. It keeps its last-good catalog on a fetch failure and records a
    // KevFetchRun every run (ok, empty or stale), so the operator surface reads an honest run log.
    void triggerScheduledKevFetch(now);

    // Continuous validation (off by default, gated by KORRITH_CONTINUOUS_VALIDATION), FIRE-AND-FORGET on
    // the SAME tick so there is no second scheduler. It re-validates previously-proven exposures through
    // the autonomic safety governor on a cadence and refreshes each proof's recency; it is DENIED
    // without an active authorization and runs nothing unauthorized. It owns its own per-org cadence
    // and never throws into the tick.
    void runContinuousValidationTick(now, { orgIds: opts.orgIds });

    return results;
  } finally {
    ticking = false;
  }
}

// Ensure the in-process scheduler is running in THIS module instance. Idempotent
// per instance, gated by KORRITH_SCHEDULER, and safe to call from both the
// instrumentation hook (on boot) and a request path (lazy start): it does not
// start a second timer when another instance is already ticking (a recent
// heartbeat exists). Returns true only when it actually started a timer here.
export async function ensureSchedulerStarted(): Promise<boolean> {
  if (localStarted) return false;
  if (!schedulerEnabled()) return false;
  // Another instance is already ticking: rely on it (and the DB heartbeat for the
  // status), do not start a duplicate timer here.
  if (await heartbeatRecent()) return false;
  localStarted = true;
  startedAt = Date.now();
  // Tick on start (recovering state from the DB), then on the interval. Each tick
  // is best effort; an error never tears the scheduler down.
  const tick = () => {
    runSchedulerTick().catch(() => {});
  };
  timer = setInterval(tick, intervalMs());
  if (typeof timer.unref === "function") timer.unref();
  tick();
  return true;
}

export function stopScheduler(): void {
  if (timer) clearInterval(timer);
  timer = null;
  localStarted = false;
  startedAt = null;
}
