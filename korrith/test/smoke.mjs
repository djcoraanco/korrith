#!/usr/bin/env node
/*
 * RECONSTRUCTED end-to-end smoke test.
 *
 * The original test/smoke.mjs was never part of the prod-runtime recovery (the
 * canonical copy lives in the suspended GitHub repo). This is a faithful
 * reconstruction whose specification is the validated end-to-end dry-run: against
 * an ALREADY-RUNNING standalone server it drives the full Auth.js credentials flow
 * and confirms the authenticated app renders against the seeded database.
 *
 * HARNESS CONTRACT (reverse-engineered from scripts/gate.mjs step 3):
 *   - Run with `node test/smoke.mjs` (plain ESM, no tsx).
 *   - The server is already up; SMOKE_BASE_URL points at it (default 127.0.0.1:3000).
 *   - SMOKE_EMAIL / SMOKE_PASSWORD come from .env.test (loaded by the gate).
 *   - Exit 0 on pass, non-zero on the first failed check.
 *
 * It does NOT start a server and does NOT touch the database directly; it exercises
 * the running app exactly as a browser would.
 */

const BASE = (process.env.SMOKE_BASE_URL || "http://127.0.0.1:3000").replace(/\/+$/, "");
const EMAIL = process.env.SMOKE_EMAIL;
const PASSWORD = process.env.SMOKE_PASSWORD;

let passed = 0;
const ok = (msg) => { passed++; console.log(`  ✓ ${msg}`); };
const fail = (msg) => { console.error(`  ✗ ${msg}`); process.exit(1); };
const assert = (cond, msg) => (cond ? ok(msg) : fail(msg));

if (!EMAIL || !PASSWORD) fail("SMOKE_EMAIL and SMOKE_PASSWORD must be set (from .env.test)");

// --- minimal cookie jar (fetch does not persist cookies) ---
const jar = new Map();
function store(res) {
  const setCookies = typeof res.headers.getSetCookie === "function" ? res.headers.getSetCookie() : [];
  for (const c of setCookies) {
    const pair = c.split(";")[0];
    const idx = pair.indexOf("=");
    if (idx > 0) jar.set(pair.slice(0, idx).trim(), pair.slice(idx + 1).trim());
  }
}
const cookieHeader = () => [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");

async function req(path, { method = "GET", body, useCookies = true, headers = {} } = {}) {
  const h = { ...headers };
  if (useCookies && jar.size) h.cookie = cookieHeader();
  // redirect: "manual" so the login 302 and the unauth-gate 307 are observable.
  const res = await fetch(`${BASE}${path}`, { method, body, headers: h, redirect: "manual" });
  store(res);
  return res;
}

console.log(`== reconstructed smoke against ${BASE} ==`);

// 1) Negative gate: an unauthenticated page request must be redirected to /login.
{
  const res = await fetch(`${BASE}/dashboard`, { redirect: "manual" });
  const loc = res.headers.get("location") || "";
  assert(
    (res.status === 307 || res.status === 302) && /\/login/.test(loc),
    `unauthenticated /dashboard is gated to /login (status ${res.status})`,
  );
}

// 2) CSRF token (also seeds the csrf cookie for the login POST).
let csrfToken;
{
  const res = await req("/api/auth/csrf");
  assert(res.status === 200, `GET /api/auth/csrf -> 200 (got ${res.status})`);
  const json = await res.json().catch(() => ({}));
  csrfToken = json.csrfToken;
  assert(typeof csrfToken === "string" && csrfToken.length > 0, "csrfToken issued");
}

// 3) Credentials login (bcrypt verify against the seeded owner).
{
  const form = new URLSearchParams({
    csrfToken,
    email: EMAIL,
    password: PASSWORD,
    callbackUrl: `${BASE}/dashboard`,
  });
  const res = await req("/api/auth/callback/credentials", { method: "POST", body: form });
  const loc = res.headers.get("location") || "";
  assert(res.status === 302, `credentials login -> 302 (got ${res.status})`);
  assert(!/[?&]error=/i.test(loc), `login succeeded, no error in redirect (location: ${loc || "<none>"})`);
  assert(jar.has("authjs.session-token"), "authjs.session-token cookie set");
}

// 4) Session reflects the org-scoped owner identity.
{
  const res = await req("/api/auth/session");
  assert(res.status === 200, `GET /api/auth/session -> 200 (got ${res.status})`);
  const s = await res.json().catch(() => ({}));
  assert(s?.user?.email === EMAIL, `session user email is ${EMAIL} (got ${s?.user?.email ?? "<none>"})`);
  assert(Boolean(s?.user?.orgId), `session carries orgId (${s?.user?.orgId ?? "<none>"})`);
  assert(Boolean(s?.user?.role), `session carries role (${s?.user?.role ?? "<none>"})`);
}

// 5) Authenticated dashboard renders a full document.
{
  const res = await req("/dashboard");
  const html = await res.text();
  assert(res.status === 200, `authenticated /dashboard -> 200 (got ${res.status})`);
  assert(html.length > 1000, `dashboard returned a full HTML document (${html.length} bytes)`);
}

// 6) Authenticated asset-model route renders (DB-backed, phases 0050/0051).
{
  const res = await req("/assets");
  const html = await res.text();
  assert(res.status === 200, `authenticated /assets -> 200 (got ${res.status})`);
  assert(/asset/i.test(html), "assets page renders asset-model content");
}

// 7) Health endpoint responds.
{
  const res = await req("/api/health", { useCookies: false });
  assert(res.status === 200, `GET /api/health -> 200 (got ${res.status})`);
}

console.log(`\nSMOKE OK: ${passed} checks passed against ${BASE}`);
process.exit(0);
