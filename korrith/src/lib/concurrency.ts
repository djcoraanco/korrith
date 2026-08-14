/*
 * Bounded-concurrency helpers for the sweep. The full-portfolio sweep was strictly sequential (every scope
 * one after another, and within a scope every Layer 2 capability one after another), so a run was the SUM of
 * every capability's latency across every scope. These helpers run independent work through a BOUNDED pool
 * so the wall-clock collapses toward the slowest item, without unbounded fan-out that would trip the
 * Anthropic rate limit, thrash the container, or hammer a client target. Nothing is skipped: every item runs
 * and returns its honest result; the bound only caps how many run AT ONCE.
 */

import { runWithCapabilityAbort } from "@/lib/sweep-abort";

// Run `fn` over `items` with at most `concurrency` in flight at once, preserving input order in the result.
// A bounded worker pool: workers pull from a shared cursor until the list is drained. `fn` is expected to
// settle (the sweep capabilities are fail-soft and never throw); if `fn` does reject, the rejection
// propagates so the caller can decide, matching Promise.all semantics.
export async function runPool<T, R>(
  items: readonly T[],
  concurrency: number,
  fn: (item: T, index: number) => Promise<R>
): Promise<R[]> {
  const n = items.length;
  const results = new Array<R>(n);
  if (n === 0) return results;
  const limit = Math.max(1, Math.min(concurrency, n));
  let cursor = 0;
  const worker = async () => {
    while (cursor < n) {
      const i = cursor++;
      results[i] = await fn(items[i], i);
    }
  };
  await Promise.all(Array.from({ length: limit }, () => worker()));
  return results;
}

// Run a labelled set of independent, FAIL-SOFT tasks through a bounded pool. Each task is wrapped so a
// failure (or a TIMEOUT, when timeoutMs is given) never aborts the others (the sweep discipline: one
// capability failing or hanging never breaks the sweep); the wrapper records nothing itself, the task owns
// its honest-state recording. `onStart` is called as each task begins (for the live stage label). When
// `timeoutMs` is set, any task exceeding it fails soft to honest-incomplete for that capability and the
// scope continues, so no single capability can hang a scope. Returns the ids (falling back to labels) of the
// tasks that failed or timed out, so the caller can record the run as "completed with N incomplete".
export async function runFailSoftPool(
  tasks: readonly { label: string; id?: string; run: (signal?: AbortSignal) => Promise<void> }[],
  concurrency: number,
  onStart?: (label: string) => void,
  timeoutMs?: number
): Promise<{ failed: string[] }> {
  const failed: string[] = [];
  await runPool(tasks, concurrency, async (t) => {
    onStart?.(t.label);
    if (!timeoutMs) {
      try { await t.run(); } catch { failed.push(t.id ?? t.label); }
      return;
    }
    // Run the capability inside its OWN abort context. On timeout the controller is aborted, which (a) lets
    // the write-guard discard any late write the orphaned work attempts, and (b) lets the runner read the
    // signal to cancel an in-flight child process / network call (best-effort). The detached work is run
    // inside the abort context so its late continuation still sees the (now aborted) signal.
    const controller = new AbortController();
    const work = runWithCapabilityAbort(controller.signal, () => t.run(controller.signal));
    // A late rejection from the detached work after a timeout (a discarded write, an aborted spawn) is
    // expected; swallow it so it is never an unhandled rejection.
    work.catch(() => {});
    try {
      await withTimeout(work, timeoutMs, t.label, () => controller.abort());
    } catch {
      // fail-soft: a single capability failing or exceeding its time bound never aborts the rest of the
      // scope; record it as incomplete. Abort the signal so any further write by this capability is guarded.
      controller.abort();
      failed.push(t.id ?? t.label);
    }
  });
  return { failed };
}

// Race a promise against a timeout. On timeout the returned promise REJECTS with a timeout error so the
// caller can fail-soft to an honest-incomplete state; `onTimeout` (when given) fires on the timeout so the
// caller can abort the underlying work. Pure helper.
export async function withTimeout<T>(p: Promise<T>, ms: number, label = "operation", onTimeout?: () => void): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | null = null;
  const timeout = new Promise<never>((_, reject) => {
    timer = setTimeout(() => { onTimeout?.(); reject(new Error(`${label} timed out after ${ms} ms`)); }, ms);
  });
  try {
    return await Promise.race([p, timeout]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}
