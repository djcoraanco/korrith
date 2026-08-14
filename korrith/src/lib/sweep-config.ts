/*
 * Sweep tuning knobs, all configurable at the deploy boundary so the safe ceilings can be matched to the
 * real Anthropic tier and container without a code change. The defaults are the safe ceilings:
 *
 *  - SCOPE concurrency (how many scopes, and therefore how many per-scope reasoning calls, run at once):
 *    bounded so concurrency never trips the Anthropic rate limit. Default 3.
 *  - CAPABILITY concurrency (how many independent Layer 2 capabilities run at once WITHIN a scope): bounded
 *    so the heavy scanners do not thrash CPU/memory and so probes against a single client target stay
 *    polite (within a client scope every probe hits that client's own domains). Default 4.
 *  - REASONING timeout: the per-scope reasoning call is bounded so one slow or hung model call reads
 *    honest-incomplete and the sweep continues rather than stalling the whole run. Default 120 s.
 *
 * Nothing here skips work: the pools cap how many run AT ONCE, every capability still runs for every scope.
 */

export function scopeConcurrency(): number {
  return Math.max(1, Number(process.env.KORRITH_SWEEP_SCOPE_CONCURRENCY) || 3);
}

export function capabilityConcurrency(): number {
  return Math.max(1, Number(process.env.KORRITH_SWEEP_CAP_CONCURRENCY) || 4);
}

export function reasoningTimeoutMs(): number {
  return Math.max(5_000, Number(process.env.KORRITH_SWEEP_REASONING_TIMEOUT_MS) || 120_000);
}

// The per-CAPABILITY hard time bound. Any single capability (a scanner, a probe, the per-candidate
// brand-impersonation lookups) that exceeds this fails soft to honest-incomplete for that capability and
// the scope continues, so no single capability can hang a scope. Generous by default (capabilities are
// individually bounded already); configurable at the deploy boundary. Default 180 s.
export function capabilityTimeoutMs(): number {
  return Math.max(5_000, Number(process.env.KORRITH_SWEEP_CAP_TIMEOUT_MS) || 180_000);
}
