/*
 * Client-login S3e -- RATE LIMITING. The LAST gate before a real client is invited. Pure (no DB): the store and
 * the fail-open helpers are exercised directly with an injected clock, and the bypass-proof/pre-bcrypt guarantee
 * is proven both behaviorally (a verify spy is NEVER reached when over limit) and structurally (the guard sits
 * before authenticateCredential in auth.ts).
 *
 * Every test is forced to BITE:
 *   - within-limit -> allowed; over-limit -> blocked;
 *   - resets after the window (injected clock);
 *   - FAIL-OPEN: a throwing store -> ALLOWED and LOGGED, never blocked;
 *   - two emails on one IP -> independent per-email buckets;
 *   - per-IP bites on a rotating-email attack;
 *   - a successful auth CLEARS the email bucket;
 *   - BOUNDED store: flood > cap -> memory bounded, still functional, the hot per-IP bucket still bites;
 *   - WIRING: when over limit, bcrypt is NEVER reached (spy) + auth.ts orders the guard before verifyPassword.
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion.
 * Harness: `npx tsx test/rate-limit.test.mts` (no .env.test / DB needed).
 */
import { readFileSync } from "node:fs";

import {
  InProcessRateLimitStore,
  isRateLimited,
  recordRateLimitFailure,
  clearRateLimit,
  clientIpFromHeaders,
  logRateLimitFailOpen,
  type RateLimitStore,
  type RateLimitConfig,
  LOGIN_EMAIL_LIMIT,
  LOGIN_IP_LIMIT,
} from "@/lib/rate-limit";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const WINDOW = LOGIN_EMAIL_LIMIT.windowMs; // 15 min
const EMAIL_CFG = LOGIN_EMAIL_LIMIT;       // limit 5
const IP_CFG = LOGIN_IP_LIMIT;             // limit 20

// Capture console.warn so the FAIL-OPEN log assertions bite.
function captureWarn<T>(fn: () => T): { result: T; lines: string[] } {
  const orig = console.warn;
  const lines: string[] = [];
  console.warn = (...args: unknown[]) => { lines.push(args.map(String).join(" ")); };
  try {
    return { result: fn(), lines };
  } finally {
    console.warn = orig;
  }
}

// A store whose every method throws -- to prove fail-open.
const throwingStore: RateLimitStore = {
  hit() { throw new Error("store down"); },
  peek() { throw new Error("store down"); },
  reset() { throw new Error("store down"); },
};

function main() {
  // ---- 1) within-limit -> allowed, 2) over-limit -> blocked -----------------------------------------------
  {
    let clock = 0;
    const store = new InProcessRateLimitStore({ ttlMs: WINDOW, maxEntries: 10_000, now: () => clock });
    const email = "target@example.test";
    // 4 failures: still under 5 -> allowed.
    for (let i = 0; i < 4; i++) recordRateLimitFailure(store, "login-email", email, EMAIL_CFG, clock);
    assert(isRateLimited(store, "login-email", email, EMAIL_CFG, clock) === false, "within limit (4 failures) -> allowed");
    // 5th failure reaches the limit -> the next attempt is blocked.
    recordRateLimitFailure(store, "login-email", email, EMAIL_CFG, clock);
    assert(isRateLimited(store, "login-email", email, EMAIL_CFG, clock) === true, "over limit (5 failures) -> blocked");
  }

  // ---- 3) resets after the window (injected clock) --------------------------------------------------------
  {
    let clock = 0;
    const store = new InProcessRateLimitStore({ ttlMs: WINDOW, maxEntries: 10_000, now: () => clock });
    const email = "target@example.test";
    for (let i = 0; i < 5; i++) recordRateLimitFailure(store, "login-email", email, EMAIL_CFG, clock);
    assert(isRateLimited(store, "login-email", email, EMAIL_CFG, clock) === true, "blocked at end of window 0");
    clock += WINDOW; // step into the next fixed window -> a new key that starts fresh
    assert(isRateLimited(store, "login-email", email, EMAIL_CFG, clock) === false, "next window -> counter reset -> allowed");
  }

  // ---- 4) FAIL-OPEN: a throwing store -> ALLOWED and LOGGED, never blocked --------------------------------
  {
    const { result: limited, lines } = captureWarn(() =>
      isRateLimited(throwingStore, "login-email", "x@example.test", EMAIL_CFG, 0)
    );
    assert(limited === false, "fail-open: store.peek throws -> NOT limited (request allowed)");
    assert(lines.some((l) => l.includes("FAIL-OPEN")), "fail-open: the store error is logged (structured warn)");

    // recordRateLimitFailure must also swallow + log a store error (a failure we cannot record must not throw).
    const rec = captureWarn(() => {
      recordRateLimitFailure(throwingStore, "login-email", "x@example.test", EMAIL_CFG, 0);
      return true;
    });
    assert(rec.result === true && rec.lines.some((l) => l.includes("FAIL-OPEN")), "fail-open: recordFailure swallows + logs a store error");

    // A raw fail-open log line must not carry the plaintext email (PII is hashed).
    const raw = captureWarn(() => { logRateLimitFailOpen("login-email", "secret@example.test", new Error("boom")); return true; });
    assert(raw.lines.some((l) => l.includes("sha256:")) && !raw.lines.some((l) => l.includes("secret@example.test")), "fail-open: email PII is hashed in the log, never plaintext");
  }

  // ---- 5) two emails on one IP -> independent per-email buckets -------------------------------------------
  {
    let clock = 0;
    const store = new InProcessRateLimitStore({ ttlMs: WINDOW, maxEntries: 10_000, now: () => clock });
    const a = "alice@example.test";
    const b = "bob@example.test";
    for (let i = 0; i < 5; i++) recordRateLimitFailure(store, "login-email", a, EMAIL_CFG, clock);
    assert(isRateLimited(store, "login-email", a, EMAIL_CFG, clock) === true, "alice's bucket bites");
    assert(isRateLimited(store, "login-email", b, EMAIL_CFG, clock) === false, "bob's per-email bucket is independent -> NOT limited");
  }

  // ---- 6) per-IP bites on a rotating-email attack --------------------------------------------------------
  {
    let clock = 0;
    const store = new InProcessRateLimitStore({ ttlMs: WINDOW, maxEntries: 10_000, now: () => clock });
    const ip = "203.0.113.7";
    // 20 failures, each a DIFFERENT email (so no per-email bucket ever bites) but all one IP.
    let everyEmailUnderOwnLimit = true;
    for (let i = 0; i < 20; i++) {
      const email = `victim${i}@example.test`;
      recordRateLimitFailure(store, "login-email", email, EMAIL_CFG, clock);
      recordRateLimitFailure(store, "login-ip", ip, IP_CFG, clock);
      if (isRateLimited(store, "login-email", email, EMAIL_CFG, clock) !== false) everyEmailUnderOwnLimit = false;
    }
    assert(everyEmailUnderOwnLimit, "each rotated email stays under its own per-email limit");
    assert(isRateLimited(store, "login-ip", ip, IP_CFG, clock) === true, "per-IP bucket bites on a rotating-email attack (20 failures/IP)");
  }

  // ---- 7) a successful auth CLEARS the email bucket ------------------------------------------------------
  {
    let clock = 0;
    const store = new InProcessRateLimitStore({ ttlMs: WINDOW, maxEntries: 10_000, now: () => clock });
    const email = "fumbler@example.test";
    for (let i = 0; i < 4; i++) recordRateLimitFailure(store, "login-email", email, EMAIL_CFG, clock); // mistyped 4x
    clearRateLimit(store, "login-email", email, EMAIL_CFG, clock); // then succeeded
    assert(isRateLimited(store, "login-email", email, EMAIL_CFG, clock) === false, "success clears the email bucket (a fumbling real user is not throttled)");
    // And the counter genuinely restarts: 5 more failures are needed to bite again.
    for (let i = 0; i < 4; i++) recordRateLimitFailure(store, "login-email", email, EMAIL_CFG, clock);
    assert(isRateLimited(store, "login-email", email, EMAIL_CFG, clock) === false, "post-clear counter restarts from zero");
  }

  // ---- 8) BOUNDED store: flood > cap -> memory bounded, still functional, hot per-IP bucket still bites ---
  {
    let clock = 0;
    const CAP = 100;
    const store = new InProcessRateLimitStore({ ttlMs: WINDOW, maxEntries: CAP, now: () => clock });
    const ipKey = "login-ip:198.51.100.9:0"; // the hot key, hit every iteration
    const FLOOD = 5000; // >> cap distinct attacker-controlled email keys
    for (let i = 0; i < FLOOD; i++) {
      store.hit(ipKey);                                  // hot per-IP bucket
      store.hit(`login-email:flood${i}@example.test:0`); // unique cold key
    }
    assert(store.size <= CAP, `store bounded: ${store.size} entries <= cap ${CAP} despite ${FLOOD} distinct keys`);
    assert(store.peek(ipKey) === FLOOD, "the hot per-IP bucket survives eviction and still counts every hit");
    // Still functional after the flood: a fresh key works normally.
    assert(store.hit("login-email:fresh@example.test:0").count === 1, "store still functional after a flood (new key -> count 1)");
  }

  // ---- 9a) WIRING (behavioral): when over limit, the verify step (bcrypt) is NEVER reached ----------------
  {
    let clock = 0;
    const store = new InProcessRateLimitStore({ ttlMs: WINDOW, maxEntries: 10_000, now: () => clock });
    const email = "brute@example.test";
    const ip = "192.0.2.44";
    let verifyCalls = 0;
    // Mirrors authorize()'s exact sequence: check both buckets -> if over, return null WITHOUT verifying.
    const runAuthorizeFlow = (): "verified" | "blocked" | "rejected" => {
      const overEmail = isRateLimited(store, "login-email", email, EMAIL_CFG, clock);
      const overIp = isRateLimited(store, "login-ip", ip, IP_CFG, clock);
      if (overEmail || overIp) return "blocked"; // BEFORE the verify spy (which stands in for bcrypt.compare)
      verifyCalls++;
      // simulate a wrong password: count a failure on both buckets
      recordRateLimitFailure(store, "login-email", email, EMAIL_CFG, clock);
      recordRateLimitFailure(store, "login-ip", ip, IP_CFG, clock);
      return "rejected";
    };
    let allRejectedUnderLimit = true;
    for (let i = 0; i < 5; i++) if (runAuthorizeFlow() !== "rejected") allRejectedUnderLimit = false;
    assert(allRejectedUnderLimit && verifyCalls === 5, "under limit -> verify (bcrypt) IS reached on every attempt");
    const callsBefore = verifyCalls;
    const outcome = runAuthorizeFlow(); // 6th attempt: email bucket now at 5 -> blocked
    assert(outcome === "blocked", "over limit -> attempt blocked");
    assert(verifyCalls === callsBefore, "over limit -> the verify spy (bcrypt) is NEVER reached (pre-bcrypt guarantee)");
  }

  // ---- 9b) WIRING (structural): auth.ts orders the guard BEFORE authenticateCredential --------------------
  {
    const authSrc = readFileSync(new URL("../src/auth.ts", import.meta.url), "utf8");
    const guardIdx = authSrc.indexOf("isRateLimited(");
    const nullIdx = authSrc.indexOf("return null", guardIdx);
    const verifyIdx = authSrc.indexOf("authenticateCredential(");
    assert(guardIdx !== -1 && verifyIdx !== -1, "auth.ts wires the rate-limit guard and authenticateCredential");
    assert(guardIdx < verifyIdx && nullIdx !== -1 && nullIdx < verifyIdx, "auth.ts: the over-limit guard returns null BEFORE authenticateCredential -> verifyPassword -> bcrypt");
    assert(/authorize\(raw, request\)/.test(authSrc), "auth.ts: authorize takes `request` (so x-forwarded-for is available at the bypass-proof point)");

    const actionsSrc = readFileSync(new URL("../src/lib/actions.ts", import.meta.url), "utf8");
    const cGuard = actionsSrc.indexOf("isRateLimited(store, \"consume-ip\"");
    const cConsume = actionsSrc.indexOf("consumeClientUserInvite(");
    assert(cGuard !== -1 && cConsume !== -1 && cGuard < cConsume, "actions.ts: the consume per-IP guard runs before consumeClientUserInvite");
  }

  // ---- IP extraction (the header pattern the limiter depends on) ------------------------------------------
  {
    const h = (map: Record<string, string>) => ({ get: (k: string) => map[k.toLowerCase()] ?? null });
    assert(clientIpFromHeaders(h({ "x-forwarded-for": "1.1.1.1, 2.2.2.2" })) === "1.1.1.1", "IP: first hop of x-forwarded-for");
    assert(clientIpFromHeaders(h({ "x-real-ip": "3.3.3.3" })) === "3.3.3.3", "IP: falls back to x-real-ip");
    assert(clientIpFromHeaders(h({})) === null, "IP: none present -> null (per-IP limiter simply skipped)");
    assert(clientIpFromHeaders(null) === null, "IP: missing headers -> null");
  }

  console.log(`\nrate-limit: ${passed} assertions passed`);
}

main();
