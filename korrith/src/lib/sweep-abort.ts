import { AsyncLocalStorage } from "node:async_hooks";

/*
 * Per-capability abort context. The sweep runs each Layer 2 capability through runFailSoftPool with a
 * per-capability time bound. withTimeout abandons a slow capability so the scope continues, but it does NOT
 * cancel the underlying work: the orphaned capability keeps running detached and could persist its results
 * LATER, after it was already marked incomplete, contradicting the honest-incomplete label.
 *
 * This module carries the capability's AbortSignal through an AsyncLocalStorage so two guarantees hold:
 *  - WRITE-GUARD (authoritative): the Prisma client extension reads the ambient signal and refuses any write
 *    once the capability has timed out, so a late result is discarded and the incomplete label and the
 *    stored data can never disagree, even for work that cannot be killed instantly.
 *  - BEST-EFFORT CANCELLATION: a runner can read the ambient signal (currentCapabilitySignal) to abort an
 *    in-flight child process or network call on timeout, stopping wasted work.
 */

// Pin the AsyncLocalStorage (and the abort-error class name) to a globalThis singleton so the write-guard
// and the pool share ONE store even if this module is evaluated more than once (path-aliased imports can
// duplicate a module under some loaders); a duplicated store would silently disable the guard.
const g = globalThis as unknown as { __korrithCapabilityAls?: AsyncLocalStorage<{ signal: AbortSignal }> };
const als: AsyncLocalStorage<{ signal: AbortSignal }> = g.__korrithCapabilityAls ?? (g.__korrithCapabilityAls = new AsyncLocalStorage<{ signal: AbortSignal }>());

// The stable name used to identify the abort error across module instances (instanceof is unreliable when a
// module is duplicated). Callers may match on err.name === CAPABILITY_ABORTED.
export const CAPABILITY_ABORTED = "CapabilityAbortedError";

// Whether an error is the write-guard's abort error, robust to module duplication.
export function isCapabilityAbortedError(e: unknown): boolean {
  return e instanceof CapabilityAbortedError || (typeof e === "object" && e != null && (e as { name?: string }).name === CAPABILITY_ABORTED);
}

// Run `fn` (a capability) inside its abort context. The AsyncLocalStorage store propagates across the
// capability's awaited continuations, so even a late continuation after a timeout still sees this signal.
export function runWithCapabilityAbort<T>(signal: AbortSignal, fn: () => Promise<T>): Promise<T> {
  return als.run({ signal }, fn);
}

// The current capability's abort signal, or undefined when not inside a capability (the orchestrator, an API
// route, a test calling a runner directly). A runner reads this for best-effort cancellation.
export function currentCapabilitySignal(): AbortSignal | undefined {
  return als.getStore()?.signal;
}

// Whether the current capability has been aborted (timed out / marked incomplete). The write-guard checks
// this before any write.
export function isCapabilityAborted(): boolean {
  return als.getStore()?.signal.aborted ?? false;
}

// Thrown by the write-guard when a timed-out capability attempts a late write. The detached capability's
// resulting rejection is expected and swallowed; the result is simply discarded, never persisted.
export class CapabilityAbortedError extends Error {
  constructor() {
    super("capability timed out: its late result is discarded and not persisted");
    this.name = CAPABILITY_ABORTED;
  }
}
