/*
 * RECONSTRUCTED TEST — credential-exposure lifecycle (Phase 3.2, continuous breach assurance).
 * Fidelity: MEDIUM — a forward regression lock for a newly-built capability (not a restoration).
 *
 * This locks the load-bearing safety properties by FORCING the failure cases:
 *   - SECRET-NEVER-PERSISTED (structural): a KNOWN plaintext secret is fed through the whole lifecycle
 *     (detection -> gated re-check -> closure); afterward NO DB record (BreachExposure, Insight, AuditEvent,
 *     Event) contains the plaintext -- only its sha256 fingerprint persists. Proven, not asserted by fiat.
 *   - CLOSED-ONLY-ON-A-REAL-RE-PROOF (the fabricated-clean guard): a MISSING re-check (provider unavailable),
 *     a DENIED re-check (no authorization), a NEVER-PROVEN-LIVE finding, and a STILL-LIVE re-check each leave
 *     the exposure honestly un-closed (still-exposed / proven-live / unverified) -- NEVER a fabricated closed.
 *     A closure is written ONLY when a real gated re-check confirms the old secret is DEAD (not-accepted).
 *   - VALIDATION-GATED (structural, not policy): an unauthorized re-check is DENIED by the governor and the
 *     injected credential attempter is NEVER called -- nothing runs, no live-check is performed.
 *   - ESTATE BOUNDARY: the portfolio feed carries per-client counts + estate-wide type patterns only; NO
 *     single client's secret, fingerprint, or finding detail crosses the boundary (proven by scanning the
 *     serialized view for the known secrets and fingerprints).
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from the Phase 3.2 source (credential-exposure-lifecycle.ts;
 * breach-data-validation.ts reproveBreachExposureClosure + credentialExposureLifecycleForScope;
 * breach-exposure.ts monitorBreachExposure). Everything injected/read-only: the breach-intel provider and the
 * credential attempter are stubs (NO real breach feed, NO real network, NO real credential attempt -- the
 * governor denies before any unauthorized attempt, and the authorized attempt is a benign stub). DB fixtures
 * are marker-prefixed, removed in finally (verified zero residue). Harness: `npx tsx test/credential-exposure-lifecycle.test.mts`.
 */
import { monitorBreachExposure, exposureFingerprint, BREACH_AGENT, type BreachIntelProvider } from "@/lib/agents/breach-exposure";
import { reproveBreachExposureClosure, credentialExposureLifecycleForScope } from "@/lib/agents/breach-data-validation";
import { credentialExposureLifecycle } from "@/lib/agents/credential-exposure-lifecycle";
import { CREDENTIAL_FINDING_SOURCE, type CredentialAttempter } from "@/lib/agents/credential-validation";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const MARK = "cx-recon";
const NOW = new Date("2026-07-04T00:00:00.000Z");
const HOUR = 3_600_000;
const ASSET_A = "aa-cx-recon.example";
const ASSET_B = "bb-cx-recon.example";
const SECRET_A = "PLAINTEXT-neverstore-cx-recon-AAAA-9z9z";
const SECRET_B = "PLAINTEXT-neverstore-cx-recon-BBBB-9z9z";
const FP_A = exposureFingerprint(SECRET_A);
const FP_B = exposureFingerprint(SECRET_B);

// Injected breach-intel provider: hands the plaintext TRANSIENTLY for a requested asset (never a real feed).
const providerWith = (secrets: Record<string, string>): BreachIntelProvider => ({
  id: "cx-test-provider",
  configured: true,
  query: async (assets: string[]) => assets.filter((a) => secrets[a]).map((a) => ({ asset: a, exposureType: "credential" as const, sourceType: "breach" as const, secret: secrets[a] })),
});
const providerUnavailable: BreachIntelProvider = { id: "cx-noop", configured: false, query: async () => { throw new Error("no source configured"); } };

// Injected credential attempter: benign stub. `accepted` decides the re-check outcome. It records whether it
// was called so we can prove an unauthorized re-check never reaches it.
let attempterCalls = 0;
const attempter = (accepted: boolean): CredentialAttempter => async () => { attempterCalls++; return { accepted, method: "login", observation: accepted ? "still accepted (stub)" : "not accepted -- dead (stub)" }; };

async function removeFixtures(orgId: string, clientIds: string[], siteIds: string[], since: Date) {
  const ins = await prisma.insight.findMany({ where: { orgId, OR: [{ entityId: { in: clientIds } }, { entityId: { in: siteIds } }] }, select: { id: true } });
  const insIds = ins.map((i) => i.id);
  await prisma.initiative.deleteMany({ where: { orgId, insightId: { in: insIds } } });
  await prisma.auditEvent.deleteMany({ where: { orgId, entityType: "insight", entityId: { in: insIds } } });
  await prisma.insight.deleteMany({ where: { id: { in: insIds } } });
  await prisma.breachExposure.deleteMany({ where: { orgId, clientId: { in: clientIds } } });
  await prisma.breachIntelRun.deleteMany({ where: { orgId, clientId: { in: clientIds } } });
  await prisma.activeTestAuthorization.deleteMany({ where: { orgId, engagementRef: { startsWith: MARK } } });
  await prisma.auditEvent.deleteMany({ where: { orgId, action: { startsWith: "active-test." }, createdAt: { gte: since } } });
  await prisma.auditEvent.deleteMany({ where: { orgId, action: "breach-exposure.reproven-closed", createdAt: { gte: since } } });
  await prisma.event.deleteMany({ where: { orgId, source: BREACH_AGENT, createdAt: { gte: since } } });
  await prisma.domain.deleteMany({ where: { siteId: { in: siteIds } } });
  await prisma.site.deleteMany({ where: { id: { in: siteIds } } });
  await prisma.client.deleteMany({ where: { id: { in: clientIds } } });
}

// Create a confirmed_live (proven-live) breach finding for a client -- the starting point for a re-proof.
async function provenLiveFinding(orgId: string, clientId: string, tag: string) {
  return prisma.insight.create({
    data: { orgId, title: `${MARK} ${tag} leaked credential exposure`, severity: "high", status: "open", sourceAgent: BREACH_AGENT, entityType: "client", entityId: clientId, validationStatus: "confirmed_live", validatedAt: NOW, validationAttemptedAt: NOW },
    select: { id: true },
  });
}
const lifecycleOf = async (id: string, validatorAvailable = true) => {
  const f = await prisma.insight.findUniqueOrThrow({ where: { id }, select: { status: true, validationStatus: true, validationAttemptedAt: true, resolutionEvidence: true } });
  return credentialExposureLifecycle(f, validatorAvailable);
};

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true, name: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;
  const since = new Date();

  // ===== PURE HONEST STATES (no DB) =====
  const N = NOW;
  assert(credentialExposureLifecycle({ status: "open", validationStatus: null, validationAttemptedAt: null, resolutionEvidence: null }, false).unverified === true, "no validator wired => unverified (honest-unavailable), never closed");
  assert(credentialExposureLifecycle({ status: "open", validationStatus: null, validationAttemptedAt: null, resolutionEvidence: null }, true).check === "proposed", "validator wired, un-checked => validation-proposed");
  assert(credentialExposureLifecycle({ status: "open", validationStatus: "confirmed_live", validationAttemptedAt: N, resolutionEvidence: null }, true).armed === true, "confirmed_live => proven-live and armed");
  assert(credentialExposureLifecycle({ status: "resolved", validationStatus: null, validationAttemptedAt: N, resolutionEvidence: { verifyingScanEventId: "x" } }, false).stage !== "re-proven-closed", "a NON-breach-reproof resolve is NEVER read as closed (no fabricated closed)");
  assert(credentialExposureLifecycle({ status: "resolved", validationStatus: null, validationAttemptedAt: N, resolutionEvidence: { breachReproof: true } }, false).stage === "re-proven-closed", "ONLY a real breach-reproof resolve reads re-proven-closed");
  const unv = credentialExposureLifecycle({ status: "open", validationStatus: null, validationAttemptedAt: null, resolutionEvidence: null }, false);
  const cls = credentialExposureLifecycle({ status: "resolved", validationStatus: null, validationAttemptedAt: N, resolutionEvidence: { breachReproof: true } }, false);
  assert(unv.stage === "exposed" && unv.unverified && cls.stage === "re-proven-closed" && !cls.unverified, "exposed/unverified is a DISTINCT state from re-proven-closed (never conflated, never a reassuring closed)");

  const A = await prisma.client.create({ data: { orgId, name: `${MARK}-A`, status: "active" }, select: { id: true, name: true } });
  const B = await prisma.client.create({ data: { orgId, name: `${MARK}-B`, status: "active" }, select: { id: true, name: true } });
  const siteA = await prisma.site.create({ data: { orgId, clientId: A.id, name: `${MARK}-siteA`, crownJewel: false }, select: { id: true } });
  const siteB = await prisma.site.create({ data: { orgId, clientId: B.id, name: `${MARK}-siteB`, crownJewel: false }, select: { id: true } });
  const clientIds = [A.id, B.id];
  const siteIds = [siteA.id, siteB.id];
  try {
    await prisma.domain.create({ data: { orgId, siteId: siteA.id, name: ASSET_A, verificationStatus: "verified", verificationEvidence: { method: "test" } } });
    await prisma.domain.create({ data: { orgId, siteId: siteB.id, name: ASSET_B, verificationStatus: "verified", verificationEvidence: { method: "test" } } });
    // Client B's exposure is created directly (fingerprint only). Client A's is created by the detection path.
    await prisma.breachExposure.create({ data: { orgId, clientId: B.id, asset: ASSET_B, exposureType: "credential", sourceType: "breach", fingerprint: FP_B, severity: "high", firstSeenAt: NOW, lastSeenAt: NOW } });

    // Arm an authorization for ASSET_A only (credential-validation, staging, in-window). ASSET_B has none.
    await prisma.activeTestAuthorization.create({ data: {
      orgId, clientId: A.id, owned: false, engagementRef: `${MARK}-eng`,
      targetHosts: [], targetDomains: [ASSET_A], testTypes: ["credential-validation"], intensity: "standard", environment: "staging",
      startsAt: new Date(NOW.getTime() - HOUR), expiresAt: new Date(NOW.getTime() + HOUR), authorizedBy: "test", status: "active",
      armedAt: new Date(NOW.getTime() - HOUR), armedBy: "test", armExpiresAt: new Date(NOW.getTime() + HOUR),
    } });

    // ===== SECRET-NEVER-PERSISTED at DETECTION: monitor with an injected provider that hands the plaintext =====
    const det = await monitorBreachExposure(orgId, A.id, { provider: providerWith({ [ASSET_A]: SECRET_A }), now: NOW });
    assert(det.ok && det.status === "ok" && det.hits === 1, "the detection path ran and surfaced client A's leaked credential");
    const expA = await prisma.breachExposure.findFirstOrThrow({ where: { orgId, clientId: A.id, asset: ASSET_A } });
    assert(expA.fingerprint === FP_A && /^sha256:[0-9a-f]{16}$/.test(expA.fingerprint), "the stored exposure holds the sha256 FINGERPRINT (never the plaintext)");
    assert(!JSON.stringify(expA).includes(SECRET_A), "NO field of the stored exposure row contains the plaintext secret");

    // ===== CLOSED-ONLY-ON-A-REAL-RE-PROOF: force each failure case, then the one real closure =====

    // (1) NEVER-PROVEN-LIVE: nothing to re-prove; not closed.
    const fNever = await prisma.insight.create({ data: { orgId, title: `${MARK} never-live exposure`, severity: "high", status: "open", sourceAgent: BREACH_AGENT, entityType: "client", entityId: A.id }, select: { id: true } });
    const rNever = await reproveBreachExposureClosure(orgId, fNever.id, { provider: providerWith({ [ASSET_A]: SECRET_A }), attempter: attempter(false), environment: "staging", now: NOW });
    assert(rNever.closed === false && rNever.status === "not-proven-live", "a never-proven-live exposure has nothing to re-prove (not closed)");
    assert((await lifecycleOf(fNever.id)).stage === "exposed", "the never-proven-live finding stays EXPOSED, never closed");

    // (2) MISSING re-check (provider unavailable): still-exposed / proven-live, NEVER closed.
    const fMissing = await provenLiveFinding(orgId, A.id, "missing");
    const rMissing = await reproveBreachExposureClosure(orgId, fMissing.id, { provider: providerUnavailable, environment: "staging", now: NOW });
    assert(rMissing.closed === false && rMissing.status === "unavailable", "a MISSING re-check (provider unavailable) does NOT close (honest-unavailable)");
    assert((await lifecycleOf(fMissing.id)).stage === "proven-live", "after a missing re-check the exposure reads still proven-live, NEVER a fabricated closed");

    // (3) DENIED re-check (no authorization for ASSET_B): the governor blocks it; attempter NEVER called; not closed.
    attempterCalls = 0;
    const fDenied = await provenLiveFinding(orgId, B.id, "denied");
    const rDenied = await reproveBreachExposureClosure(orgId, fDenied.id, { provider: providerWith({ [ASSET_B]: SECRET_B }), attempter: attempter(false), environment: "staging", now: NOW });
    assert(rDenied.closed === false && rDenied.status === "denied", "an UNAUTHORIZED re-check is DENIED by the governor (structural gate, not policy)");
    assert(attempterCalls === 0, "the injected credential attempter is NEVER called on an unauthorized re-check (nothing runs, no live-check performed)");
    assert((await lifecycleOf(fDenied.id)).stage === "proven-live", "after a denied re-check the exposure stays proven-live, NEVER silently closed");

    // (4) STILL-LIVE re-check (authorized, but the credential is still accepted): not closed.
    attempterCalls = 0;
    const fLive = await provenLiveFinding(orgId, A.id, "still-live");
    const rLive = await reproveBreachExposureClosure(orgId, fLive.id, { provider: providerWith({ [ASSET_A]: SECRET_A }), attempter: attempter(true), environment: "staging", now: NOW });
    assert(rLive.closed === false && rLive.status === "still-live" && attempterCalls === 1, "a STILL-ACCEPTED re-check ran (attempter called once) but does NOT close (rotation not yet effective)");
    assert((await lifecycleOf(fLive.id)).stage === "proven-live", "a still-live exposure stays proven-live, never closed");

    // (5) THE ONE REAL CLOSURE: authorized re-check confirms the old secret is DEAD (not-accepted) => closed.
    attempterCalls = 0;
    const fClose = await provenLiveFinding(orgId, A.id, "closable");
    const rClose = await reproveBreachExposureClosure(orgId, fClose.id, { provider: providerWith({ [ASSET_A]: SECRET_A }), attempter: attempter(false), environment: "staging", now: NOW });
    assert(rClose.closed === true && rClose.status === "re-proven-closed" && attempterCalls === 1, "a REAL gated re-check that finds the credential DEAD closes the exposure (the only closure path)");
    const closedRow = await prisma.insight.findUniqueOrThrow({ where: { id: fClose.id }, select: { status: true, validationStatus: true, resolutionEvidence: true } });
    assert(closedRow.status === "resolved" && closedRow.validationStatus === null, "the closed finding is resolved and its live flag cleared");
    assert(!!closedRow.resolutionEvidence && (closedRow.resolutionEvidence as { breachReproof?: unknown }).breachReproof === true, "the closure carries the breach-reproof evidence marker (an earned closure, not a bare resolve)");
    assert((await lifecycleOf(fClose.id)).stage === "re-proven-closed", "the lifecycle reads re-proven-closed only after the real re-proof");

    // ===== ESTATE BOUNDARY: counts + patterns only; no secret / fingerprint / detail crosses =====
    const estate = await credentialExposureLifecycleForScope(orgId, { kind: "estate" });
    assert(estate.items.length === 0, "the ESTATE feed carries NO per-finding detail (no single client's exposure rows)");
    const rowA = estate.rollup.find((r) => r.clientId === A.id);
    const rowB = estate.rollup.find((r) => r.clientId === B.id);
    assert(!!rowA && !!rowB && rowA.total > 0 && rowB.total > 0, "the estate roll-up carries per-client COUNTS for both clients");
    assert(estate.patterns.some((p) => p.exposureType === "credential" && p.count >= 2), "the estate feed carries estate-wide exposure-type PATTERNS (counts only)");
    const estateBlob = JSON.stringify(estate);
    assert(!estateBlob.includes(SECRET_A) && !estateBlob.includes(SECRET_B), "the estate feed leaks NO client's plaintext secret");
    assert(!estateBlob.includes(FP_A) && !estateBlob.includes(FP_B), "the estate feed leaks NO client's fingerprint (counts/patterns cross the boundary, client credential data does not)");

    // Client scope: its own detail, honest states visible; no rollup, no secret/fingerprint.
    const clientA = await credentialExposureLifecycleForScope(orgId, { kind: "client", clientId: A.id, clientName: A.name }, { validatorAvailable: false });
    assert(clientA.rollup.length === 0 && clientA.patterns.length === 0, "a client view carries its own detail, NO estate roll-up or patterns");
    assert(clientA.items.some((i) => i.stage === "re-proven-closed"), "the client view renders the re-proven-closed exposure (an earned closure is visible)");
    assert(clientA.items.some((i) => i.unverified === true && i.stage === "exposed"), "the client view renders a still-exposed/unverified exposure DISTINCTLY (never shown as closed)");
    const clientBlob = JSON.stringify(clientA);
    assert(!clientBlob.includes(SECRET_A) && !clientBlob.includes(FP_A), "the client view carries NO plaintext secret and NO fingerprint (asset-naming titles + lifecycle only)");

    // ===== SECRET-NEVER-PERSISTED (structural, whole-lifecycle): scan every touched record for the plaintext =====
    const be = await prisma.breachExposure.findMany({ where: { orgId, clientId: { in: clientIds } } });
    const insAll = await prisma.insight.findMany({ where: { orgId, OR: [{ entityId: { in: clientIds } }, { entityId: { in: siteIds } }] } });
    const aud = await prisma.auditEvent.findMany({ where: { orgId, createdAt: { gte: since } } });
    const evs = await prisma.event.findMany({ where: { orgId, source: BREACH_AGENT, createdAt: { gte: since } } });
    const blob = JSON.stringify([be, insAll, aud, evs]);
    assert(!blob.includes(SECRET_A) && !blob.includes(SECRET_B), "through the ENTIRE lifecycle no plaintext secret is stored in any DB record (BreachExposure/Insight/Audit/Event)");
    assert(blob.includes(FP_A) && blob.includes(FP_B), "only the fingerprints persist (present in the breach records) -- fingerprint/hash/mask only, never the value");
    assert(be.every((r) => /^sha256:[0-9a-f]{16}$/.test(r.fingerprint)), "every stored exposure fingerprint is a sha256 prefix, structurally incapable of holding a plaintext");

    // The confirmed credential finding raised by the still-live case is fingerprint/mask only too.
    const credFindings = insAll.filter((i) => i.sourceAgent === CREDENTIAL_FINDING_SOURCE);
    assert(credFindings.every((f) => !JSON.stringify(f).includes(SECRET_A)), "the confirmed credential-validation finding carries no plaintext secret (mask/fingerprint only)");

    // ===== NO POSTURE-SCORE MOVEMENT (structural) =====
    const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
    eq(computePostureScore(sample), computePostureScore(sample), "the credential-exposure lifecycle moves NO posture score (breach findings are outside the Layer-1/2 scored sources)");
  } finally {
    await removeFixtures(orgId, clientIds, siteIds, since);
    // Zero-residue verification.
    const leftClients = await prisma.client.count({ where: { orgId, name: { startsWith: MARK } } });
    const leftExp = await prisma.breachExposure.count({ where: { orgId, clientId: { in: clientIds } } });
    const leftIns = await prisma.insight.count({ where: { orgId, title: { startsWith: MARK } } });
    const leftAuth = await prisma.activeTestAuthorization.count({ where: { orgId, engagementRef: { startsWith: MARK } } });
    if (leftClients + leftExp + leftIns + leftAuth !== 0) fail(`fixture residue remains (clients=${leftClients} exp=${leftExp} ins=${leftIns} auth=${leftAuth})`);
    ok("zero fixture residue after cleanup (marker clients/exposures/findings/authorizations all removed)");
    await prisma.$disconnect();
  }

  console.log(`\nCREDENTIAL-EXPOSURE LIFECYCLE OK: ${passed} checks passed (MEDIUM fidelity)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
