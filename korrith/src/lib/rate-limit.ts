import { createHash } from "node:crypto";

/*
 * Client-login S3e -- RATE LIMITING. The LAST gate before a real client is invited.
 *
 * Two surfaces are protected (see auth.ts::authorize and actions.ts::setPasswordAction):
 *   - LOGIN, the credential brute-force path. The check sits at the top of authorize() -- the ONE chokepoint
 *     both the /login server action AND a direct POST to /api/auth/callback/credentials funnel through -- and
 *     runs BEFORE authenticateCredential -> verifyPassword -> bcrypt.compare. A blocked request never reaches
 *     bcrypt. Limited per (email) AND per (IP), counting FAILURES only, per-email cleared on a successful auth.
 *   - CONSUME (set-password), per (IP). Low-value hygiene, NOT anti-bcrypt: consumeClientUserInvite hashes the
 *     password AFTER token validation + the atomic single-use claim, so a bad-token flood costs only a sha256 +
 *     an indexed lookup, never bcrypt. This just bounds cheap abuse.
 *
 * ALGORITHM: fixed window. The key carries the window index -- `${scope}:${id}:${floor(now/windowMs)}` -- so a
 * new window is a new key that starts fresh; the old key expires out. Simple, correct enough at login volumes,
 * trivially testable.
 *
 * STORE: an in-process fixed-window counter behind the RateLimitStore interface. Korrith is single-instance, so
 * in-process is correct (not a compromise) and adds no request-path dependency to the most critical path. The
 * interface is the seam: a RedisRateLimitStore drops in as a localized change the day Korrith goes horizontal --
 * the same forward-compat-seam discipline as the auth-method / second-factor seams in auth-credentials.ts.
 *
 * FAIL-OPEN: every store call is wrapped; ANY thrown error ALLOWS the request and emits a structured console
 * line (never recordAudit -- audit needs an orgId we do not have for an unknown email, and writing a row only
 * for KNOWN emails is itself an enumeration side channel). A legitimate client locked out by a store blip is a
 * worse outcome than a brief unprotected window on a single-tenant-operator tool; the log keeps the gap visible.
 */

// The counter for one window, returned by a hit.
export type RateLimitHit = { count: number; resetAt: number };

// The store seam. `hit` increments the current window and returns the new count; `peek` reads the current count
// WITHOUT incrementing (needed for the failures-only, block-BEFORE-bcrypt flow -- we must know the standing
// failure count before we decide to run bcrypt, and hit() alone cannot express a read); `reset` clears a key
// (clear-on-success). A RedisRateLimitStore implements the same three against INCR/EXPIRE + a TTL.
export interface RateLimitStore {
  hit(key: string): RateLimitHit;
  peek(key: string): number;
  reset(key: string): void;
}

export type RateLimitConfig = { limit: number; windowMs: number };

const FIFTEEN_MIN_MS = 15 * 60 * 1000;

// Failures-only. Per-email catches an attacker targeting a known account; per-IP catches a distributed attack
// rotating emails. Generous enough not to lock out a legitimate user who mistyped, strict enough to stop a
// brute-force. The per-email bucket is CLEARED on a successful auth (see authorize), so a real user who fumbles
// their password a few times then succeeds is never throttled.
export const LOGIN_EMAIL_LIMIT: RateLimitConfig = { limit: 5, windowMs: FIFTEEN_MIN_MS };
export const LOGIN_IP_LIMIT: RateLimitConfig = { limit: 20, windowMs: FIFTEEN_MIN_MS };
// Consume is cheap-abuse hygiene only (see the header note): per-IP, generous.
export const CONSUME_IP_LIMIT: RateLimitConfig = { limit: 10, windowMs: FIFTEEN_MIN_MS };

const DEFAULT_MAX_ENTRIES = 10_000;

/*
 * The in-process store. The per-email key is ATTACKER-CONTROLLED input, so an unbounded Map is a
 * memory-exhaustion vector: a flood of distinct emails would grow it without limit. Two defenses, together:
 *   1) per-entry TTL -- each window entry carries an expiresAt (== creation + windowMs); an expired entry reads
 *      as absent (peek returns 0) and is reclaimed on access.
 *   2) a HARD CAP on entry count (maxEntries). When a new key would exceed the cap we first reclaim any expired
 *      windows, then evict least-recently-hit keys until under the cap.
 * hit() touches the key to the most-recently-used position (Map preserves insertion order; delete+reinsert
 * moves it to the back), so a HOT key -- the per-IP bucket under a rotating-email flood, hit on every request --
 * is never the eviction target and keeps counting. The unique per-email keys are the cold keys that get evicted.
 */
export class InProcessRateLimitStore implements RateLimitStore {
  private readonly map = new Map<string, { count: number; expiresAt: number }>();
  private readonly ttlMs: number;
  private readonly maxEntries: number;
  private readonly now: () => number;

  constructor(opts: { ttlMs: number; maxEntries?: number; now?: () => number }) {
    this.ttlMs = opts.ttlMs;
    this.maxEntries = opts.maxEntries ?? DEFAULT_MAX_ENTRIES;
    this.now = opts.now ?? (() => Date.now());
  }

  hit(key: string): RateLimitHit {
    const now = this.now();
    const existing = this.map.get(key);
    if (existing && existing.expiresAt > now) {
      // Live window: bump, and move to MRU so a hot key is never the eviction target.
      this.map.delete(key);
      existing.count += 1;
      this.map.set(key, existing);
      return { count: existing.count, resetAt: existing.expiresAt };
    }
    if (existing) this.map.delete(key); // expired window -> drop
    if (this.map.size >= this.maxEntries) this.evictForCap(now);
    const fresh = { count: 1, expiresAt: now + this.ttlMs };
    this.map.set(key, fresh);
    return { count: 1, resetAt: fresh.expiresAt };
  }

  peek(key: string): number {
    const entry = this.map.get(key);
    if (!entry) return 0;
    if (entry.expiresAt <= this.now()) {
      this.map.delete(key); // lazily reclaim the expired window
      return 0;
    }
    return entry.count;
  }

  reset(key: string): void {
    this.map.delete(key);
  }

  // Test/introspection: current live entry count.
  get size(): number {
    return this.map.size;
  }

  // Reclaim expired windows first; if still at the cap, evict least-recently-hit keys until under it.
  private evictForCap(now: number): void {
    for (const [k, v] of this.map) {
      if (v.expiresAt <= now) {
        this.map.delete(k);
        if (this.map.size < this.maxEntries) return;
      }
    }
    while (this.map.size >= this.maxEntries) {
      const oldest = this.map.keys().next().value as string | undefined;
      if (oldest === undefined) return;
      this.map.delete(oldest);
    }
  }
}

// The one process-wide store, shared by all three limiters (keys are scoped by prefix). windowMs is uniform
// (15 min) so a single TTL fits every limiter. Lazily built so importing this module has no side effect.
let sharedStore: RateLimitStore | null = null;
export function getRateLimitStore(): RateLimitStore {
  if (!sharedStore) sharedStore = new InProcessRateLimitStore({ ttlMs: FIFTEEN_MIN_MS, maxEntries: DEFAULT_MAX_ENTRIES });
  return sharedStore;
}

// The fixed-window key: the window index is baked in, so a new window is a new key that starts at 1.
function windowKey(scope: string, id: string, windowMs: number, now: number): string {
  return `${scope}:${id}:${Math.floor(now / windowMs)}`;
}

// ---- The three operations, each fail-OPEN -------------------------------------------------------------------

// Read-only: is this id already AT/OVER the limit for its current window? Never increments. Fail-open (a store
// error reads as "not limited" so the request proceeds).
export function isRateLimited(store: RateLimitStore, scope: string, id: string, cfg: RateLimitConfig, now: number = Date.now()): boolean {
  try {
    return store.peek(windowKey(scope, id, cfg.windowMs, now)) >= cfg.limit;
  } catch (err) {
    logRateLimitFailOpen(scope, id, err);
    return false; // FAIL OPEN
  }
}

// Record ONE failure against the id's current window. Best-effort: a store error is logged and swallowed (a
// failure we could not record must not block the request).
export function recordRateLimitFailure(store: RateLimitStore, scope: string, id: string, cfg: RateLimitConfig, now: number = Date.now()): void {
  try {
    store.hit(windowKey(scope, id, cfg.windowMs, now));
  } catch (err) {
    logRateLimitFailOpen(scope, id, err);
  }
}

// Clear the id's current window (clear-on-success). Best-effort.
export function clearRateLimit(store: RateLimitStore, scope: string, id: string, cfg: RateLimitConfig, now: number = Date.now()): void {
  try {
    store.reset(windowKey(scope, id, cfg.windowMs, now));
  } catch {
    // A failed clear only means a successful user keeps a few failure counts; harmless, and never blocks.
  }
}

// ---- IP extraction ------------------------------------------------------------------------------------------

// The client IP from request headers. Mirrors the pattern already used in app/authorize/[token]/actions.ts:
// first hop of x-forwarded-for, else x-real-ip. Accepts either a Web Headers (authorize's request.headers) or
// Next's ReadonlyHeaders (a server action's `await headers()`) -- both expose .get().
export function clientIpFromHeaders(headers?: { get(name: string): string | null } | null): string | null {
  if (!headers) return null;
  const fwd = headers.get("x-forwarded-for");
  if (fwd) {
    const first = fwd.split(",")[0]?.trim();
    if (first) return first;
  }
  const real = headers.get("x-real-ip");
  return real && real.trim() ? real.trim() : null;
}

// ---- Structured logging (mirrors sweep-log.ts's plain console lines) -----------------------------------------

// An email id is PII, so it is hashed in logs; an IP is standard operational data and logged as-is (it is
// already in the proxy's logs). Scope tells them apart.
function safeId(scope: string, id: string): string {
  if (scope.includes("email")) return `sha256:${createHash("sha256").update(id).digest("hex").slice(0, 12)}`;
  return id;
}

export function logRateLimitFailOpen(scope: string, id: string, err: unknown): void {
  const msg = err instanceof Error ? err.message : String(err);
  console.warn(`[rate-limit] FAIL-OPEN scope=${scope} id=${safeId(scope, id)} err=${msg} -- request ALLOWED (store error)`);
}

export function logRateLimitBlock(surface: string, scope: string, id: string): void {
  console.warn(`[rate-limit] BLOCK surface=${surface} scope=${scope} id=${safeId(scope, id)} -- over limit, request rejected before bcrypt`);
}
