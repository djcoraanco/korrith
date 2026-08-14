import { prisma } from "@/lib/prisma";
import { runFullSweep, type SweepBatchTrigger, type ScheduledSweepResult, type SweepProgress } from "@/lib/sweep-schedule";
import { acquireSweepLock, releaseSweepLock, renewSweepLock, sweepLockHeld, newSweepHolder } from "@/lib/sweep-lock";
import { recordSweepRun, sweepTerminal } from "@/lib/sweep-history";

/*
 * Background manual sweep. A manual "Run sweep" is the SAME full-portfolio pipeline the scheduler runs
 * (every active client plus the estate, with an argus-core reasoning call per scope), which takes minutes.
 * It runs as a detached run on the long-lived app process and returns immediately, so it completes
 * regardless of whether the operator stays on the page. The UI reflects progress and completion from the
 * real sweep state (a database in-progress flag the run writes), never from a held-open request.
 *
 * NO DOUBLE-RUN (DB-authoritative): the trigger acquires the DB-backed SweepLock (an atomic compare-and-set,
 * sweep-lock.ts) before starting. If the lock is already held, the trigger reflects the running sweep rather
 * than starting a second concurrent one, even across two operators, two app containers sharing this
 * database, or an overlapping scheduled-plus-manual trigger. The same lock guards the scheduled tick. The
 * lock is renewed as the sweep advances; a crashed holder's lock simply expires after the 15-minute stale
 * window, after which a new trigger may take over (and reconcile the abandoned run to a terminal failed
 * state).
 *
 * HONEST STATES: a sweep-in-progress reads running from the held lock (authoritative across containers); a
 * finished one reads idle with the real finishedAt. A crashed run is never pinned "running" forever (the
 * lock expires).
 */

const SWEEP_FLAG_MODULE = "manual-sweep";
// A running flag older than this is treated as stale (a crashed or restarted run), so the flag never pins
// the indicator on forever after a process restart mid-run. Mirrors the DB lock's stale window.
const STALE_MS = 15 * 60_000;

// In-process map of the detached run promise per org, so a test can await real completion deterministically.
// The AUTHORITATIVE no-double-run guard is the DB SweepLock, not this map.
const inFlight = new Map<string, Promise<ScheduledSweepResult | null>>();

// Reconcile a crashed predecessor's abandoned run (we took over its expired lock) by recording a terminal
// "failed" estate run, so a crashed sweep is reconciled to a definitive terminal state rather than left
// open. Best effort, never blocks the new sweep.
async function reconcileAbandonedSweep(orgId: string): Promise<void> {
  try {
    await recordSweepRun(
      orgId,
      { kind: "estate" },
      { type: "system", label: "Reconcile" },
      sweepTerminal([], "the previous sweep did not finalize (process restart or crash); its lock was reclaimed after the stale window")
    );
  } catch {
    // best effort
  }
}

type SweepFlag = { status: "running" | "idle"; startedAt: number | null; finishedAt: number | null; progress: SweepProgress | null };

async function writeSweepFlag(orgId: string, settings: SweepFlag): Promise<void> {
  try {
    await prisma.moduleState.upsert({
      where: { orgId_moduleId: { orgId, moduleId: SWEEP_FLAG_MODULE } },
      create: { orgId, moduleId: SWEEP_FLAG_MODULE, settings },
      update: { settings },
    });
  } catch {
    // The flag is for the UI indicator only; a write failure never affects the sweep itself.
  }
}

function readProgress(v: unknown): SweepProgress | null {
  if (!v || typeof v !== "object") return null;
  const p = v as Record<string, unknown>;
  if (typeof p.scopesTotal !== "number" || typeof p.scopesDone !== "number") return null;
  const running = Array.isArray(p.running) ? p.running.filter((x): x is string => typeof x === "string") : [];
  return { scopesTotal: p.scopesTotal, scopesDone: p.scopesDone, running };
}

// The honest per-scope progress (scopes total, scopes done, current scope) plus running/finished state.
export type ManualSweepState = { running: boolean; startedAt: number | null; finishedAt: number | null; progress: SweepProgress | null };

// The honest manual-sweep state for an org, read from the in-process guard plus the database flag (truthful
// across the standalone module boundary and after a navigation, like the scheduler heartbeat). A stale
// running flag (older than STALE_MS with no finish) reads not-running rather than a fabricated forever-run.
export async function manualSweepState(orgId: string, now: number = Date.now()): Promise<ManualSweepState> {
  let flag: SweepFlag = { status: "idle", startedAt: null, finishedAt: null, progress: null };
  try {
    const row = await prisma.moduleState.findUnique({
      where: { orgId_moduleId: { orgId, moduleId: SWEEP_FLAG_MODULE } },
      select: { settings: true },
    });
    const s = (row?.settings ?? {}) as Partial<SweepFlag>;
    flag = {
      status: s.status === "running" ? "running" : "idle",
      startedAt: typeof s.startedAt === "number" ? s.startedAt : null,
      finishedAt: typeof s.finishedAt === "number" ? s.finishedAt : null,
      progress: readProgress(s.progress),
    };
  } catch {
    // fall through to the in-process view
  }
  // Running is authoritative from the DB lock (truthful across containers and after a navigation), with the
  // in-process map and the flag's stale window as fast-path fallbacks. A crashed run's lock expires, so it
  // is never pinned running forever.
  const lockHeld = await sweepLockHeld(orgId, now);
  const dbRunningFresh = flag.status === "running" && flag.startedAt != null && now - flag.startedAt < STALE_MS;
  return { running: lockHeld || inFlight.has(orgId) || dbRunningFresh, startedAt: flag.startedAt, finishedAt: flag.finishedAt, progress: flag.progress };
}

export type BackgroundSweepTrigger = { started: boolean; alreadyRunning: boolean };

// Start a manual full sweep in the background and return immediately. It first acquires the DB-authoritative
// SweepLock: if the lock is already held (a sweep is running anywhere, by any operator or container, or by
// the scheduler), the trigger reflects the running sweep and starts NO second run. When acquired, the
// detached run holds the lock (renewing it as it advances), writes the progress flag, runs the full pipeline
// (estate plus every active client), and releases the lock + clears the flag in a finally. The runner is
// injectable for tests; the default is the real runFullSweep.
export async function triggerBackgroundSweep(
  orgId: string,
  trigger?: SweepBatchTrigger,
  opts: {
    run?: (orgId: string, trigger?: SweepBatchTrigger, onProgress?: (p: SweepProgress) => void) => Promise<ScheduledSweepResult>;
    holder?: string;
  } = {}
): Promise<BackgroundSweepTrigger> {
  const holder = opts.holder ?? newSweepHolder("manual");
  const { acquired, tookOverFrom } = await acquireSweepLock(orgId, holder);
  if (!acquired) return { started: false, alreadyRunning: true };
  // We reclaimed a crashed predecessor's expired lock: reconcile its abandoned run to a terminal failed state.
  if (tookOverFrom) await reconcileAbandonedSweep(orgId).catch(() => {});

  const run = opts.run ?? runFullSweep;
  const startedAt = Date.now();
  let progress: SweepProgress | null = null;

  const p = (async (): Promise<ScheduledSweepResult | null> => {
    await writeSweepFlag(orgId, { status: "running", startedAt, finishedAt: null, progress });
    // Persist per-scope progress AND renew the lock as the sweep advances, so a long but live sweep keeps the
    // lock while the polled state shows "4 of 6" honestly.
    const onProgress = (pr: SweepProgress) => {
      progress = pr;
      void renewSweepLock(orgId, holder);
      void writeSweepFlag(orgId, { status: "running", startedAt, finishedAt: null, progress: pr });
    };
    try {
      return await run(orgId, trigger, onProgress);
    } catch {
      return null; // the per-scope run log records the real outcome; the batch never throws here
    } finally {
      await writeSweepFlag(orgId, { status: "idle", startedAt, finishedAt: Date.now(), progress });
      await releaseSweepLock(orgId, holder);
      inFlight.delete(orgId);
    }
  })();

  inFlight.set(orgId, p);
  // Do not let an unhandled rejection escape the detached run (it cannot reject: the body catches).
  p.catch(() => {});
  return { started: true, alreadyRunning: false };
}

// For tests and graceful shutdown: the in-flight background sweep promise for an org, or null when none is
// running. Lets a test await real completion deterministically without holding any request.
export function awaitBackgroundSweep(orgId: string): Promise<ScheduledSweepResult | null> | null {
  return inFlight.get(orgId) ?? null;
}
