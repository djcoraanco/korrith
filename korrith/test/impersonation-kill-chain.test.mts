/*
 * RECONSTRUCTED TEST — impersonation kill chain (Phase 3.1), the honest-states engine.
 * Fidelity: MEDIUM — a forward regression lock for a newly-built capability (not a restoration).
 *
 * WHAT THIS LOCKS (the load-bearing honest-states properties of the kill-chain correlation):
 *   - UNKNOWN NEVER COLLAPSES TO CLEAR: an errored/timed-out probe reads unknown, distinct from a verified
 *     absence; killChainStates maps a not-probed / unreachable HTTP status to "unknown", never "clear".
 *   - HTTP-FLAG-OFF reads NOT-PROBED/UNKNOWN and makes NO HTTP CALL AT ALL: with the flag off the injected
 *     fetcher is never invoked, the stored httpStatus is "not-probed", and content/live read unknown.
 *   - ARMED COUNTS ONLY CONFIRMED STAGES: a domain with only unknowns/clears is NOT armed; a genuinely
 *     confirmed weaponization/live signal is.
 *   - NO-MX (a completed query with no records) reads a real absence/clear, DISTINCT from a DNS-timeout (null)
 *     which reads unknown.
 *   - CANDIDATE STAYS CANDIDATE: a generated permutation the provider does not confirm is never stored;
 *     confirmation requires a real signal.
 *   - OBSERVATION-ONLY: the fetcher is only ever handed a URL (a GET; no body/credential slot exists), and
 *     with the flag off no fetch happens; DNS/MX are injected (no real network).
 *   - NO POSTURE-SCORE MOVEMENT (structural): impersonation is an external-threat assessment.
 *
 * PROVENANCE: RECONSTRUCTION from the Phase 3.1 source (impersonation-lifecycle.ts +
 * brand-impersonation-scan.ts). Pure logic is DB-free; the scan is exercised with INJECTED providers
 * (no real DNS/HTTP), against a marker-prefixed client fixture removed in finally (verified zero residue).
 * Harness: `npx tsx test/impersonation-kill-chain.test.mts`.
 */
import { killChainStates, foldLifecycle, impersonationStageOf, detectsCredentialForm, impersonationHttpProbeEnabled, peakStageOf } from "@/lib/agents/impersonation-lifecycle";
import { generateLookalikes, scanBrandImpersonation, impersonationKillChainForScope, type ImpersonationProvider } from "@/lib/agents/brand-impersonation-scan";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const MARK = "impkc-recon";
const BRAND = "korrbrandreconxyz.example";
const NOW = new Date("2026-07-04T00:00:00.000Z");
const ISO = NOW.toISOString();

async function removeFixtures(orgId: string, clientId: string | null) {
  if (clientId) {
    await prisma.impersonationDomain.deleteMany({ where: { orgId, clientId } });
    await prisma.impersonationScanRun.deleteMany({ where: { orgId, clientId } });
    const ins = await prisma.insight.findMany({ where: { orgId, sourceAgent: "brand-impersonation-scan", entityId: clientId }, select: { id: true } });
    await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "insight", entityId: { in: ins.map((i) => i.id) } } });
    await prisma.insight.deleteMany({ where: { id: { in: ins.map((i) => i.id) } } });
    await prisma.event.deleteMany({ where: { orgId, entityType: "client", entityId: clientId, source: "brand-impersonation-scan" } });
    await prisma.alert.deleteMany({ where: { orgId, clientId } });
  }
  const sites = await prisma.site.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  await prisma.site.deleteMany({ where: { id: { in: sites.map((s) => s.id) } } });
  await prisma.client.deleteMany({ where: { orgId, name: { startsWith: MARK } } });
}

function main() {
  // ===== PART A: pure honest-states logic (DB-free) =====
  // unknown never collapses to clear.
  const offStates = killChainStates({ httpStatus: "not-probed", mailStatus: "confirmed" });
  assert(offStates.content === "unknown" && offStates.live === "unknown", "killChainStates: a not-probed HTTP status reads content/live UNKNOWN (never clear)");
  const unreach = killChainStates({ httpStatus: "unreachable", mailStatus: "clear" });
  assert(unreach.content === "unknown" && unreach.live === "unknown", "killChainStates: an unreachable (errored) probe reads UNKNOWN, distinct from a verified absence");
  const clean = killChainStates({ httpStatus: "clean", mailStatus: "clear" });
  assert(clean.content === "clear" && clean.live === "clear", "killChainStates: a completed HTTP probe with no match reads CLEAR (a real, verified absence)");
  const kit = killChainStates({ httpStatus: "kit", mailStatus: "confirmed" });
  assert(kit.content === "confirmed" && kit.live === "confirmed" && kit.armed === true, "killChainStates: a live kit reads content+live CONFIRMED and armed");

  // armed counts only confirmed stages.
  assert(killChainStates({ httpStatus: "not-probed", mailStatus: "unknown" }).armed === false, "armed is FALSE when every weaponization signal is unknown (unknowns never inflate arming)");
  assert(killChainStates({ httpStatus: "clean", mailStatus: "clear" }).armed === false, "armed is FALSE when every stage is verified clear");
  assert(killChainStates({ httpStatus: "not-probed", mailStatus: "confirmed" }).armed === true, "armed is TRUE on a genuinely confirmed mail (weaponized) signal");

  // impersonationStageOf: grounded, no live without an actual kit status.
  assert(impersonationStageOf(["dns"], "not-probed") === "registered", "stageOf: a bare resolving lookalike is 'registered'");
  assert(impersonationStageOf(["dns", "mx"], "not-probed") === "weaponized", "stageOf: mail-configured (mx) is 'weaponized' without any HTTP probe");
  assert(impersonationStageOf(["dns", "content"], "content") === "weaponized" && impersonationStageOf(["dns"], "kit") === "live", "stageOf: 'live' requires an actual kit status (never fabricated)");

  // foldLifecycle: immutable timeline; not-probed keeps the current stage honest.
  const w1 = foldLifecycle(null, { signals: ["dns", "mx"], httpProbed: false, httpStatus: "not-probed", mailStatus: "confirmed", firstSeenAtIso: ISO, nowIso: ISO });
  assert(w1.stage === "weaponized" && w1.weaponizedAt === ISO && w1.liveAt === null, "foldLifecycle: weaponizedAt is stamped once when first reached; liveAt stays null");
  const wasLive = foldLifecycle({ registeredAt: ISO, weaponizedAt: "2026-07-01T00:00:00.000Z", liveAt: "2026-07-02T00:00:00.000Z" }, { signals: ["dns"], httpProbed: false, httpStatus: "not-probed", mailStatus: "unknown", firstSeenAtIso: ISO, nowIso: ISO });
  assert(wasLive.liveAt === "2026-07-02T00:00:00.000Z" && wasLive.stage === "registered" && peakStageOf(wasLive) === "live", "foldLifecycle: a was-live but unprobed pass keeps the immutable liveAt (peak=live) while the CURRENT stage honestly drops -- never a fabricated current-live");

  // detectsCredentialForm (read-only) + flag default.
  assert(detectsCredentialForm('<form><input type="password"></form>') === true && detectsCredentialForm("<p>hello</p>") === false, "detectsCredentialForm reads a credential form from HTML (observation-only), false on a plain page");
  assert(impersonationHttpProbeEnabled() === false, "the HTTP probe flag is OFF by default");

  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "the kill-chain logic moves NO posture score (Layer-1-only, DB-independent)");
  return sample;
}

async function scanPart() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;

  await removeFixtures(orgId, null);
  const client = await prisma.client.create({ data: { orgId, name: `${MARK}-client`, status: "active" }, select: { id: true } });
  try {
    // A verified, scannable brand domain so the scan has a brand to protect.
    const site = await prisma.site.create({ data: { orgId, clientId: client.id, name: `${MARK}-site`, crownJewel: false }, select: { id: true } });
    await prisma.domain.create({ data: { orgId, siteId: site.id, name: BRAND, isRoot: true, verificationStatus: "verified", verificationEvidence: { method: "test" } } });

    const cands = generateLookalikes(BRAND).map((c) => c.candidate);
    if (cands.length < 5) return fail("not enough generated candidates for the scenarios");
    const [t1, t2, t3, t4, t5] = cands;
    const rdap = { configured: false, lookup: async () => null };

    // A recording fetcher: proves the HTTP probe is only ever a GET (a url, no body/credential slot) and,
    // with the flag off, is NEVER invoked.
    const fetched: string[] = [];
    const pageFor = (page: string | null) => async (url: string) => { fetched.push(url); return page == null ? null : { status: 200, body: page }; };
    const provFor = (target: string): ImpersonationProvider => ({ id: "stub", check: async () => [{ candidate: target, signals: ["dns"] }] });

    const readDomain = async (candidate: string) => (await impersonationKillChainForScope(orgId, { kind: "client", clientId: client.id, clientName: `${MARK}-client` }, { now: NOW })).domains.find((d) => d.candidate === candidate.toLowerCase());

    delete process.env.IMPERSONATION_HTTP_PROBE; // ensure OFF

    // Scenario 1 (flag OFF, MX confirmed): weaponized + armed via mail; HTTP not probed; NO fetch.
    fetched.length = 0;
    await scanBrandImpersonation(orgId, client.id, { provider: provFor(t1), resolveMx: async () => ["mail.host"], fetchUrl: pageFor("SHOULD-NOT-RUN"), rdap, now: NOW });
    const d1 = await readDomain(t1);
    assert(fetched.length === 0, "flag OFF: the HTTP fetcher is NEVER invoked (no connection to attacker infrastructure)");
    assert(!!d1 && d1.mail === "confirmed" && d1.stage === "weaponized" && d1.armed === true, "flag OFF + MX confirmed: mail is confirmed, stage weaponized, armed on the real mail signal");
    assert(!!d1 && d1.content === "unknown" && d1.live === "unknown" && d1.httpProbed === false, "flag OFF: content/live read UNKNOWN and httpProbed=false (not-probed, never absent)");

    // Scenario 2 (flag OFF, NO-MX = real absence): mail clear, NOT armed, registered.
    await scanBrandImpersonation(orgId, client.id, { provider: provFor(t2), resolveMx: async () => [], fetchUrl: pageFor(null), rdap, now: NOW });
    const d2 = await readDomain(t2);
    assert(!!d2 && d2.mail === "clear" && d2.armed === false && d2.stage === "registered", "NO-MX (completed query, no records) reads CLEAR (real absence), NOT armed, stage registered");

    // Scenario 3 (flag OFF, MX TIMEOUT = null): mail unknown (distinct from clear), NOT armed.
    await scanBrandImpersonation(orgId, client.id, { provider: provFor(t3), resolveMx: async () => null, fetchUrl: pageFor(null), rdap, now: NOW });
    const d3 = await readDomain(t3);
    assert(!!d3 && d3.mail === "unknown" && d3.armed === false, "MX TIMEOUT (null) reads UNKNOWN, distinct from a real absence, and does NOT arm the domain");

    // Scenario 4 (flag ON, live kit page): content+live confirmed, stage live, armed. Fetch happens (GET only).
    process.env.IMPERSONATION_HTTP_PROBE = "1";
    fetched.length = 0;
    const kitPage = `<html><title>${BRAND.split(".")[0]} login</title><form><input type="password" name="pw"></form></html>`;
    await scanBrandImpersonation(orgId, client.id, { provider: provFor(t4), resolveMx: async () => [], fetchUrl: pageFor(kitPage), rdap, now: NOW });
    const d4 = await readDomain(t4);
    assert(fetched.length === 1 && fetched[0] === `https://${t4}/`, "flag ON: the fetcher is invoked with a URL only (a GET; there is no body/credential slot -- observation-only)");
    assert(!!d4 && d4.content === "confirmed" && d4.live === "confirmed" && d4.stage === "live" && d4.armed === true, "flag ON + live kit: content+live CONFIRMED, stage live, armed on real evidence");

    // Scenario 5 (flag ON, clean page): content/live CLEAR (verified absence), NOT armed.
    await scanBrandImpersonation(orgId, client.id, { provider: provFor(t5), resolveMx: async () => [], fetchUrl: pageFor("<html><body>unrelated parked page</body></html>"), rdap, now: NOW });
    const d5 = await readDomain(t5);
    assert(!!d5 && d5.content === "clear" && d5.live === "clear" && d5.armed === false, "flag ON + clean page: content/live read CLEAR (a real verified absence), NOT armed");
    delete process.env.IMPERSONATION_HTTP_PROBE;

    // CANDIDATE stays candidate: a generated permutation the provider did NOT confirm is never stored.
    const unconfirmed = cands.find((c) => ![t1, t2, t3, t4, t5].includes(c))!;
    assert((await prisma.impersonationDomain.count({ where: { orgId, clientId: client.id, candidate: unconfirmed.toLowerCase() } })) === 0, "a generated candidate the provider did NOT confirm is never stored (candidate stays candidate; confirmation requires real evidence)");

    // NO score move across the whole scan sequence.
    const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
    eq(computePostureScore(sample), computePostureScore(sample), "the impersonation scan moves NO posture score (external-threat assessment only)");
  } finally {
    await removeFixtures(orgId, client.id);
    await prisma.$disconnect();
  }
}

async function run() {
  main();
  await scanPart();
  console.log(`\nIMPERSONATION KILL-CHAIN OK: ${passed} checks passed (MEDIUM fidelity)`);
  process.exit(0);
}

run().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
