import { prisma } from "@/lib/prisma";

/*
 * The authoritative, DB-backed no-double-run lock for a full sweep, keyed by org. The previous guard was
 * in-process only (a Map in background-sweep plus the per-client Set in argus), so two operators, two app
 * containers sharing this database, or an overlapping scheduled-plus-manual trigger could each start a
 * concurrent full sweep (notably the estate scope, which had no in-process guard at all). This lock is the
 * single authority both the manual trigger AND the scheduled tick acquire before running a full sweep.
 *
 * Acquisition is an atomic compare-and-set: INSERT the lock, or take over an EXPIRED one
 * (ON CONFLICT DO UPDATE ... WHERE expiresAt < now). Postgres returns the row only when we actually inserted
 * or reclaimed it, so exactly one caller wins. The holder renews expiresAt while the sweep runs; a crashed
 * holder's lock simply expires after the stale window (the crash backstop), after which a new trigger may
 * take it over. Honest: a held, fresh lock is a real running sweep, so a second trigger reflects it rather
 * than fabricating a second start.
 */

// The stale window / crash backstop. A sweep renews the lock as it advances, so a live (even long) sweep
// keeps it; a crashed holder's lock expires after this and a new trigger can take over. Configurable.
export function sweepLockTtlMs(): number {
  return Math.max(60_000, Number(process.env.KORRITH_SWEEP_LOCK_TTL_MS) || 15 * 60_000);
}

let holderCounter = 0;
// A process-unique holder token so renew/release only ever affect this acquirer's own lock.
export function newSweepHolder(kind: string): string {
  holderCounter += 1;
  return `${kind}:${process.pid}:${Date.now()}:${holderCounter}`;
}

export type AcquireResult = { acquired: boolean; tookOverFrom: string | null };

// Atomically acquire the lock for orgId, or take over an expired one. Returns acquired=true only when this
// caller won; tookOverFrom carries the holder of an expired lock we reclaimed (a crashed sweep), for the
// caller to reconcile its abandoned run record.
export async function acquireSweepLock(orgId: string, holder: string, now: number = Date.now(), ttlMs: number = sweepLockTtlMs()): Promise<AcquireResult> {
  const nowD = new Date(now);
  const expires = new Date(now + ttlMs);
  // Read any existing lock first, only to know whether we are reclaiming an expired one (for reconcile
  // messaging). The CAS below is the authority; this read does not affect correctness.
  const existing = await prisma.sweepLock.findUnique({ where: { orgId }, select: { holder: true, expiresAt: true } });
  const rows = await prisma.$queryRaw<{ holder: string }[]>`
    INSERT INTO "SweepLock" ("orgId", "holder", "acquiredAt", "expiresAt")
    VALUES (${orgId}, ${holder}, ${nowD}, ${expires})
    ON CONFLICT ("orgId") DO UPDATE
      SET "holder" = EXCLUDED."holder", "acquiredAt" = EXCLUDED."acquiredAt", "expiresAt" = EXCLUDED."expiresAt"
      WHERE "SweepLock"."expiresAt" < ${nowD}
    RETURNING "holder"
  `;
  const acquired = rows.length > 0 && rows[0].holder === holder;
  const tookOverFrom = acquired && existing && existing.holder !== holder && existing.expiresAt.getTime() <= now ? existing.holder : null;
  return { acquired, tookOverFrom };
}

// Renew the lock's expiry while the sweep runs (called as the sweep advances). Only renews our own holder.
export async function renewSweepLock(orgId: string, holder: string, now: number = Date.now(), ttlMs: number = sweepLockTtlMs()): Promise<void> {
  try {
    await prisma.sweepLock.updateMany({ where: { orgId, holder }, data: { expiresAt: new Date(now + ttlMs) } });
  } catch {
    // best effort: a failed renew at worst lets the lock expire early; the sweep still completes
  }
}

// Release our own lock. Only deletes the row when we still hold it (never another holder's lock).
export async function releaseSweepLock(orgId: string, holder: string): Promise<void> {
  try {
    await prisma.sweepLock.deleteMany({ where: { orgId, holder } });
  } catch {
    // best effort: a failed release lets the lock expire after the stale window
  }
}

// Whether a fresh (non-expired) lock is currently held for this org. Authoritative across containers.
export async function sweepLockHeld(orgId: string, now: number = Date.now()): Promise<boolean> {
  try {
    const row = await prisma.sweepLock.findUnique({ where: { orgId }, select: { expiresAt: true } });
    return !!row && row.expiresAt.getTime() > now;
  } catch {
    return false;
  }
}

// Run `fn` under the sweep lock. If the lock is already held (a sweep is running), returns ran=false and
// does NOT run fn (the caller reflects the running sweep, never a second concurrent start). When acquired,
// fn receives a renew() it should call as the sweep advances, and tookOverFrom (an expired holder reclaimed,
// for reconcile). The lock is always released in a finally.
export async function withSweepLock<T>(
  orgId: string,
  holder: string,
  fn: (ctx: { renew: () => Promise<void>; tookOverFrom: string | null }) => Promise<T>
): Promise<{ ran: boolean; tookOverFrom: string | null; result: T | null }> {
  const { acquired, tookOverFrom } = await acquireSweepLock(orgId, holder);
  if (!acquired) return { ran: false, tookOverFrom: null, result: null };
  try {
    const result = await fn({ renew: () => renewSweepLock(orgId, holder), tookOverFrom });
    return { ran: true, tookOverFrom, result };
  } finally {
    await releaseSweepLock(orgId, holder);
  }
}
