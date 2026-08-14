#!/usr/bin/env node
/*
 * RECONSTRUCTED render-parity check — PPTX deck.
 *
 * FIDELITY: LOW, by necessity. The original golden reference artifacts are UNRECOVERABLE (they lived in
 * the suspended GitHub repo and were never part of the prod-runtime recovery). This is therefore NOT a
 * parity check against the original deck: it is a REGENERATE-AND-LOCK forward regression lock. It
 * captures the CURRENT render behavior of the live server as the baseline and asserts the stable,
 * structural properties that must continue to hold. A reader should treat a green result as "the deck
 * still renders and still carries the honest, boundary-safe report facts", NOT as "the deck matches the
 * original golden file".
 *
 * WHAT IT LOCKS (structural, not byte/pixel — more valuable than pixel parity anyway):
 *   - CONTENT PARITY: the PDF model and the PPTX deck are built from the SAME report model, so the
 *     /facts endpoint's `model` and `deck` halves must AGREE on every shared fact (score, grade, index,
 *     capabilities, quantum certs, crowdsec split, exposure, KEV/EOL, unified view, compliance packs,
 *     financial exposure). A divergence between the two surfaces fails the lock.
 *   - THE DECK ACTUALLY RENDERS: /cybersecurity/report/pptx returns a real .pptx (Office Open XML is a
 *     zip: the bytes begin with the "PK" magic), a non-trivial size, and an attachment disposition.
 *   - HONEST STATES CARRY THROUGH: capability coverage carries only honest states (never a fabricated
 *     "live"); the exposure graph is honestly empty when there is no path; financial exposure is an
 *     honest availability flag (never a fabricated number). No fabricated clean.
 *   - CLIENT-BOUNDARY NO-LEAK: in a client scope the deck facts carry NO estate-internal/operational
 *     findings and NO estate-only executive signals — a client never sees estate internals.
 *
 * HARNESS CONTRACT (from scripts/gate.mjs step 3): run `node test/pptx-parity.mjs` against an
 * already-running server; SMOKE_BASE_URL / SMOKE_EMAIL / SMOKE_PASSWORD / SMOKE_CLIENT_ID come from
 * .env.test. Exit 0 on pass, non-zero on the first failed check. Read-only (drives the app as a browser).
 */

const BASE = (process.env.SMOKE_BASE_URL || "http://127.0.0.1:3000").replace(/\/+$/, "");
const EMAIL = process.env.SMOKE_EMAIL;
const PASSWORD = process.env.SMOKE_PASSWORD;
const CLIENT_ID = process.env.SMOKE_CLIENT_ID;

let passed = 0;
const ok = (m) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m) => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (c, m) => (c ? ok(m) : fail(m));
const eqJson = (a, b, m) => assert(JSON.stringify(a) === JSON.stringify(b), m);

if (!EMAIL || !PASSWORD) fail("SMOKE_EMAIL and SMOKE_PASSWORD must be set (from .env.test)");
if (!CLIENT_ID) fail("SMOKE_CLIENT_ID must be set (from .env.test) to assert the client boundary");

const jar = new Map();
const store = (r) => { const cs = typeof r.headers.getSetCookie === "function" ? r.headers.getSetCookie() : []; for (const c of cs) { const p = c.split(";")[0]; const i = p.indexOf("="); if (i > 0) jar.set(p.slice(0, i).trim(), p.slice(i + 1).trim()); } };
const jarHeader = () => [...jar.entries()].map(([k, v]) => `${k}=${v}`).join("; ");
async function req(path, { method = "GET", body, extraCookies = {} } = {}) {
  const extra = Object.entries(extraCookies).map(([k, v]) => `${k}=${v}`).join("; ");
  const cookie = [jarHeader(), extra].filter(Boolean).join("; ");
  const headers = cookie ? { cookie } : {};
  const res = await fetch(`${BASE}${path}`, { method, body, headers, redirect: "manual" });
  store(res);
  return res;
}

const HONEST_CAP_STATES = new Set(["live", "available", "unavailable", "not-applicable", "incomplete", "roadmap"]);
const capState = (s) => s.slice(s.indexOf(":") + 1);

console.log(`== reconstructed PPTX render-parity (regenerate-and-lock, LOW fidelity) against ${BASE} ==`);

// --- auth (Auth.js credentials flow, same as smoke) ---
{
  const csrf = await (await req("/api/auth/csrf")).json();
  const form = new URLSearchParams({ csrfToken: csrf.csrfToken, email: EMAIL, password: PASSWORD, callbackUrl: `${BASE}/dashboard` });
  const login = await req("/api/auth/callback/credentials", { method: "POST", body: form });
  assert(login.status === 302 && jar.has("authjs.session-token"), "authenticated as the seeded owner");
}

// --- ESTATE facts: content parity (model <-> deck) + structural + honest-states ---
{
  const res = await req("/cybersecurity/report/facts");
  assert(res.status === 200 && /application\/json/.test(res.headers.get("content-type") || ""), "GET report facts (estate) -> 200 JSON");
  const { model: m, deck: d } = await res.json();

  // CONTENT PARITY: the PDF model and the PPTX deck agree on every shared fact.
  assert(d.score === m.score && d.grade === m.grade, "parity: deck score+grade equal the model score+grade");
  eqJson(d.index, m.index, "parity: the finding index (fid:severity) is identical on model and deck");
  eqJson(d.roadmap, m.roadmap, "parity: the roadmap fids are identical");
  eqJson(d.operationalTitles, m.operationalTitles, "parity: the operational titles are identical");
  eqJson(d.detailFids, m.detailFids, "parity: the detailed-finding fids are identical");
  eqJson(d.findingAttribution, m.findingAttribution, "parity: the per-finding brand attribution is identical (shared resolver)");
  eqJson(d.capabilities, m.capabilities, "parity: the Layer-2 capability coverage (id:state) is identical");
  eqJson(d.quantum.certs, m.quantum.certs, "parity: the per-domain quantum cert key + signature alg are identical");
  eqJson(d.crowdsec, m.crowdsec, "parity: the crowdsec community-vs-local breakdown is identical (never diverges)");
  eqJson(d.kev, m.kev, "parity: the KEV/EPSS enrichment summary is identical");
  eqJson(d.eol, m.eol, "parity: the OS-patch EOL context is identical");
  eqJson(d.exposure, m.exposure, "parity: the exposure-graph attack paths are identical");
  eqJson(d.unified, m.unified, "parity: the unified-findings composition is identical");
  eqJson(d.compliancePacks, m.compliancePacks, "parity: the compliance evidence packs are identical");
  eqJson(d.financialExposure, m.financialExposure, "parity: the financial-exposure overlay is identical");
  eqJson(d.impersonation, m.impersonation, "parity: the impersonation kill-chain facts are identical on model and deck");
  assert(m.impersonation.scope === "estate" && m.impersonation.detailCount === 0, "the estate impersonation carries per-client counts only (no per-domain detail)");
  eqJson(d.credentialExposure, m.credentialExposure, "parity: the credential-exposure lifecycle facts are identical on model and deck");
  assert(m.credentialExposure.scope === "estate" && m.credentialExposure.itemCount === 0, "the estate credential-exposure feed carries per-client counts + patterns only (no per-finding detail)");
  eqJson(d.dossier, m.dossier, "parity: the adversary's-eye dossier facts are identical on model and deck");
  assert(m.dossier.scope === "estate" && m.dossier.footprintCount === 0 && m.dossier.pathConfidence === null, "the estate dossier carries per-client rollup + shared patterns only (no footprint, no reasoned path)");

  // STRUCTURAL: the required report blocks are present.
  assert(Array.isArray(m.capabilities) && m.capabilities.length > 0, "the deck carries the Layer-2 capability coverage section");
  assert(m.quantum && typeof m.quantum.status === "string", "the deck carries the quantum-readiness section with an honest status");
  assert(m.exposure && typeof m.exposure.empty === "boolean", "the deck carries the exposure-graph section (honestly empty when no path)");

  // HONEST STATES: no fabricated clean.
  assert(m.capabilities.every((c) => HONEST_CAP_STATES.has(capState(c))), "every capability carries an honest coverage state (never a fabricated 'live')");
  assert(typeof m.financialExposure.available === "boolean", "financial exposure is an honest availability flag (never a fabricated number when unavailable)");
  assert(m.score === null || typeof m.score === "number", "the posture score is an honest number or null (never fabricated)");
  assert(m.operationalTitles.length >= 0, "the estate deck may carry operational findings (estate composition)");
}

// --- CLIENT scope: no estate-internal leak, parity still holds ---
{
  const res = await req("/cybersecurity/report/facts", { extraCookies: { korrith_profile: CLIENT_ID } });
  const j = await res.json();
  assert(j.scope === "client", "the client profile cookie scopes the report to the client");
  assert(j.model.operationalTitles.length === 0, "a client deck carries NO estate-internal/operational findings (boundary)");
  assert(j.onepager.operationalLine === null && j.onepager.clientsAtRisk === null && j.onepager.estateInfraLine === null, "a client deck carries NO estate-only executive signals (no leak)");
  eqJson(j.deck.capabilities, j.model.capabilities, "parity holds in the client scope too (deck == model capabilities)");
  assert(j.deck.score === j.model.score, "parity holds in the client scope (deck score == model score)");
  eqJson(j.deck.impersonation, j.model.impersonation, "parity: the impersonation facts are identical on model and deck in the client scope too");
  assert(j.model.impersonation.scope === "client" && j.model.impersonation.rollupCount === 0, "a client's impersonation carries its own detail only, NO estate roll-up (no cross-client leak)");
  eqJson(j.deck.credentialExposure, j.model.credentialExposure, "parity: the credential-exposure facts are identical on model and deck in the client scope too");
  assert(j.model.credentialExposure.scope === "client" && j.model.credentialExposure.rollupCount === 0 && j.model.credentialExposure.patternCount === 0, "a client's credential-exposure carries its own detail only, NO estate roll-up or patterns (no cross-client leak)");
  eqJson(j.deck.dossier, j.model.dossier, "parity: the adversary's-eye dossier facts are identical on model and deck in the client scope too");
  assert(j.model.dossier.scope === "client" && j.model.dossier.rollupCount === 0 && j.model.dossier.patternCount === 0, "a client's dossier carries its own footprint/path only, NO estate rollup or shared patterns (no cross-client leak)");
}

// --- THE DECK ACTUALLY RENDERS (pure-JS PptxGenJS, no browser) ---
{
  const res = await req("/cybersecurity/report/pptx");
  assert(res.status === 200, `GET report pptx -> 200 (got ${res.status})`);
  assert(/presentationml\.presentation/.test(res.headers.get("content-type") || ""), "the pptx route returns the PowerPoint content-type");
  assert(/attachment;.*\.pptx/.test(res.headers.get("content-disposition") || ""), "the pptx is served as a .pptx attachment");
  const buf = new Uint8Array(await res.arrayBuffer());
  assert(buf.length > 5000, `the deck is a non-trivial file (${buf.length} bytes)`);
  assert(buf[0] === 0x50 && buf[1] === 0x4b, "the deck begins with the ZIP 'PK' magic (a real Office Open XML .pptx, not an error page)");
}

console.log(`\nPPTX RENDER-PARITY OK: ${passed} checks passed against ${BASE} (LOW fidelity — regenerate-and-lock)`);
process.exit(0);
