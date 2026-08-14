/*
 * Remediation verification loop -- the honesty locks (Stage 3). Each case FORCES a failure mode; if the
 * guarantee breaks, the test goes red. The red-test rule is absolute: a red here means fix the CODE, never
 * weaken the assertion.
 *
 * PROVENANCE: written for the remediation verification loop (Stages 1-2, dddc6ad / c71d80e). Pure cases
 * drive the exported classifier assessRemediation with crafted rows; integration cases compose the REAL gate
 * (retestFinding -> validateFinding -> canRunActiveTest) and the REAL signer/verifier.
 * Harness: `npx tsx test/remediation-verification.test.mts`.
 */
import { Prisma } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import {
  assessRemediation,
  remediationVerificationForScope,
  buildRemediationClaims,
  buildRemediationAttestation,
  estateRemediationCounts,
} from "@/lib/agents/remediation-verification";
import { retestFinding } from "@/lib/agents/remediation-retest";
import { verifyAttestation, type SharedAttestation } from "@/lib/agents/attestation-verifier";
import type { SignedAttestation } from "@/lib/agents/posture-attestation";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { provisionTestSigner } from "./_signer-fixture.mts";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const MARK = "RVTEST";
const D0 = new Date("2026-01-01T00:00:00.000Z"); // found
const D1 = new Date("2026-02-01T00:00:00.000Z"); // proven-closed / re-ran

type Row = Parameters<typeof assessRemediation>[0];
const baseRow: Row = {
  id: "f1", title: "TLS weak", severity: "high", sourceAgent: "site-posture", entityType: "site", entityId: "s1",
  status: "open", createdAt: D0, eventId: null, validatedAt: null, resolvedAt: null, validationStatus: null,
  validationEvidence: null, resolutionEvidence: null, lastRetestAt: null, lastRetestOutcome: null,
};
function frow(over: Partial<Row>): Row { return { ...baseRow, ...over }; }

function toShared(a: SignedAttestation): SharedAttestation {
  return { attestationId: a.id, kind: a.kind, body: a.body, contentHash: a.contentHash, signature: a.signature, algorithm: a.algorithm, postQuantum: a.postQuantum, publicKey: a.publicKey, publicKeyId: a.publicKeyId };
}

async function pureCases() {
  // ===== 1. PROVEN-CLOSED IS UNREPRESENTABLE WITHOUT A REAL RE-VALIDATION =====
  const pcSweep = assessRemediation(frow({ status: "resolved", resolvedAt: D1, validatedAt: D0, resolutionEvidence: { verifyingScanEventId: "scan-123" } }), null);
  assert(pcSweep.state === "proven-closed" && pcSweep.reValidation.kind === "sweep-reverify" && pcSweep.reValidation.verifyingScanEventId === "scan-123", "1a: a real passing re-scan reads proven-closed carrying the mandatory sweep re-validation ref");

  const pcBreach = assessRemediation(frow({ status: "resolved", resolvedAt: D1, resolutionEvidence: { breachReproof: true, reCheckedAt: D1.toISOString() } }), null);
  assert(pcBreach.state === "proven-closed" && pcBreach.reValidation.kind === "breach-reproof" && pcBreach.reValidation.reCheckedAt.length > 0, "1b: a real breach re-proof reads proven-closed carrying the breach-reproof ref");

  const claimedNoMarker = assessRemediation(frow({ status: "resolved", resolvedAt: D1, resolutionEvidence: {} }), null);
  assert(claimedNoMarker.state === "claimed-fixed-unverified", "1c: resolved with NO real re-validation reads claimed-fixed-unverified, NEVER proven-closed");

  const claimedSuperseded = assessRemediation(frow({ status: "resolved", resolvedAt: D1, resolutionEvidence: { supersededBy: "host-agent cms" } }), null);
  assert(claimedSuperseded.state === "claimed-fixed-unverified", "1c2: a superseding close is claimed-fixed-unverified (not a re-run of the specific validation), never proven-closed");

  // The sole-constructor + runtime backstop: a malformed proven-closed (breachReproof marker with NO
  // reCheckedAt) is REJECTED at construction -- proven-closed is impossible, not merely absent.
  let threw = false;
  try { assessRemediation(frow({ status: "resolved", resolvedAt: D1, resolutionEvidence: { breachReproof: true } }), null); } catch { threw = true; }
  assert(threw, "1d: the runtime backstop REJECTS proven-closed built from a malformed/empty re-validation ref (breachReproof with no reCheckedAt throws) -- impossible, not merely absent");

  const emptyScanId = assessRemediation(frow({ status: "resolved", resolvedAt: D1, resolutionEvidence: { verifyingScanEventId: "" } }), null);
  assert(emptyScanId.state === "claimed-fixed-unverified", "1d2: an EMPTY verifyingScanEventId is not a real re-validation -> claimed-fixed-unverified, never proven-closed");

  // ===== 2. THE "re-validated"-MEANS-STILL-LIVE TRAP =====
  const trap = assessRemediation(frow({ status: "open", validationStatus: "confirmed_live", lastRetestAt: D1, lastRetestOutcome: "re-validated" }), null);
  assert(trap.state === "re-validation-failed", "2: L3 lastRetestOutcome 're-validated' means STILL LIVE -> re-validation-failed, NEVER proven-closed/close");
  assert(trap.state === "re-validation-failed" && trap.stillExposed.via === "gated-re-check-still-live", "2b: the trap maps to gated-re-check-still-live still-exposed evidence");

  // ===== 3. re-validation-failed SURFACES THE STILL-OPEN TRUTH =====
  const failedSweep = assessRemediation(frow({ status: "open", lastRetestAt: D1, lastRetestOutcome: "still-present" }), null);
  assert(failedSweep.state === "re-validation-failed" && failedSweep.stillExposed.via === "sweep-still-present", "3: re-ran and still present -> re-validation-failed with still-exposed evidence, not softened to claimed/could-not");

  // ===== 5. THE FOUR STATES ARE DISTINCT (none collapses) =====
  const proven = assessRemediation(frow({ status: "resolved", resolvedAt: D1, resolutionEvidence: { verifyingScanEventId: "x" } }), null);
  const claimed = assessRemediation(frow({ status: "resolved", resolvedAt: D1, resolutionEvidence: {} }), null);
  const failed = assessRemediation(frow({ status: "open", lastRetestAt: D1, lastRetestOutcome: "still-present" }), null);
  const couldNot = assessRemediation(frow({ status: "open", lastRetestAt: D1, lastRetestOutcome: "scan-unavailable" }), null);
  assert("reValidation" in proven && !("reValidation" in claimed) && !("reValidation" in failed) && !("reValidation" in couldNot), "5a: ONLY proven-closed carries reValidation");
  assert("stillExposed" in failed && !("stillExposed" in proven) && !("stillExposed" in claimed) && !("stillExposed" in couldNot), "5b: ONLY re-validation-failed carries still-exposed evidence");
  assert("reason" in couldNot && !("reason" in proven) && !("reason" in claimed) && !("reason" in failed), "5c: ONLY could-not-re-validate carries a blocked reason");
  assert(new Set([proven.state, claimed.state, failed.state, couldNot.state]).size === 4, "5d: the four states are all distinct");

  // ===== 6. THE HONEST SCOPE BOUNDARY (an L3 type with no re-proof-to-closed runner) =====
  const exploitMarkedFixed = assessRemediation(frow({ sourceAgent: "exploit-validation", validationStatus: "confirmed_live", status: "resolved", resolvedAt: D1, resolutionEvidence: {} }), null);
  assert(exploitMarkedFixed.state === "claimed-fixed-unverified", "6a: an exploit-validation finding marked fixed WITHOUT a real re-validation CANNOT be proven-closed (no re-proof runner for its type)");
  const exploitReran = assessRemediation(frow({ sourceAgent: "exploit-validation", validationStatus: "confirmed_live", status: "open", lastRetestAt: D1, lastRetestOutcome: "re-validated" }), null);
  assert(exploitReran.state === "re-validation-failed", "6b: an exploit-validation re-check that finds it still live reads re-validation-failed, never proven-closed");

  // ===== 9 (pure part). NO SCORE SHORTCUT =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  assert(JSON.stringify(computePostureScore(sample)) === JSON.stringify(computePostureScore(sample)), "9a: computePostureScore is deterministic (the remediation reader moves no score, structural)");
}

async function dbCases() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;
  await provisionTestSigner(orgId); // signing key behind the Signer seam: active public record + injected FakeSigner

  const A = await prisma.client.create({ data: { name: `${MARK}-A`, orgId, status: "active" }, select: { id: true, name: true } });
  const B = await prisma.client.create({ data: { name: `${MARK}-B`, orgId, status: "active" }, select: { id: true, name: true } });
  const C = await prisma.client.create({ data: { name: `${MARK}-C`, orgId, status: "active" }, select: { id: true, name: true } });
  const siteA = await prisma.site.create({ data: { orgId, clientId: A.id, name: `${MARK}-siteA`, crownJewel: false }, select: { id: true } });
  await prisma.domain.create({ data: { orgId, siteId: siteA.id, name: `${MARK.toLowerCase()}a.example` } });
  const siteB = await prisma.site.create({ data: { orgId, clientId: B.id, name: `${MARK}-siteB`, crownJewel: false }, select: { id: true } });

  const createdAttIds: string[] = [];
  const scopeA = { kind: "client" as const, clientId: A.id, clientName: A.name };

  try {
    // Fixtures.
    const provenLive = await prisma.insight.create({ data: { orgId, title: `${MARK} live cred`, severity: "high", status: "open", sourceAgent: "exposed-service", entityType: "site", entityId: siteA.id, validationStatus: "confirmed_live", validatedAt: D0, validationAttemptedAt: D0 }, select: { id: true } });
    const proven = await prisma.insight.create({ data: { orgId, title: `${MARK} proven-closed TLS`, severity: "high", status: "resolved", sourceAgent: "site-posture", entityType: "site", entityId: siteA.id, validatedAt: D0, resolvedAt: D1, resolutionEvidence: { verifyingScanEventId: "scan-A-abc" } }, select: { id: true } });
    await prisma.insight.create({ data: { orgId, title: `${MARK} claimed TLS`, severity: "medium", status: "resolved", sourceAgent: "site-posture", entityType: "site", entityId: siteA.id, resolvedAt: D1, resolutionEvidence: {} } });
    await prisma.insight.create({ data: { orgId, title: `${MARK} failed hdr`, severity: "high", status: "open", sourceAgent: "site-posture", entityType: "site", entityId: siteA.id, lastRetestAt: D1, lastRetestOutcome: "still-present" } });
    const provenB = await prisma.insight.create({ data: { orgId, title: `${MARK} proven-closed B`, severity: "high", status: "resolved", sourceAgent: "site-posture", entityType: "site", entityId: siteB.id, validatedAt: D0, resolvedAt: D1, resolutionEvidence: { verifyingScanEventId: "scan-B-xyz" } }, select: { id: true } });

    // ===== 4. ACTIVE RE-VALIDATION BLOCKED WITHOUT AUTHORIZATION (compose the real gate) =====
    const r = await retestFinding(orgId, provenLive.id, { environment: "staging" });
    assert(r.ran === false && r.status === "denied", "4a: retest of a proven L3 finding with NO authorization is DENIED by the gate (never a silent close)");
    const afterOpen = await prisma.insight.findUnique({ where: { id: provenLive.id }, select: { status: true, resolutionEvidence: true } });
    assert(afterOpen?.status === "open" && afterOpen?.resolutionEvidence == null, "4b: the denied finding stays OPEN with no resolution evidence (no fabricated close)");
    const mA0 = await remediationVerificationForScope(orgId, scopeA);
    const e4 = mA0.entries.find((e) => e.findingId === provenLive.id);
    assert(!!e4 && e4.verification.state === "could-not-re-validate" && e4.verification.reason === "gate-denied", "4c: the reader surfaces the gate-denied re-validation as could-not-re-validate: gate-denied, NEVER proven-closed");

    // ===== 8. ESTATE/CLIENT BOUNDARY (no cross-client leak) =====
    const mA = await remediationVerificationForScope(orgId, scopeA);
    const mB = await remediationVerificationForScope(orgId, { kind: "client", clientId: B.id, clientName: B.name });
    assert(mA.entries.some((e) => e.findingId === proven.id) && !mA.entries.some((e) => e.findingId === provenB.id), "8a: client A's reader returns A's findings and NOT client B's (no cross-client leak)");
    assert(mB.entries.some((e) => e.findingId === provenB.id) && !mB.entries.some((e) => e.findingId === proven.id), "8b: client B's reader returns only its own findings");
    const counts = await estateRemediationCounts(orgId, D1);
    assert(typeof counts.clientCount === "number" && typeof counts.totalProvenClosed === "number" && counts.totalProvenClosed >= 2, "8c: the estate proof is counts/distribution only (clientCount + totalProvenClosed >= the two seeded proven-closed)");
    const leakKeys = counts as unknown as Record<string, unknown>;
    assert(!("claims" in leakKeys) && !("findingId" in leakKeys) && !("title" in leakKeys) && !("entries" in leakKeys), "8d: the estate portfolio carries NO single client's finding (no claims/findingId/title/entries)");
    const attEstate = await buildRemediationAttestation(orgId, { kind: "estate" }); createdAttIds.push(attEstate.id);
    assert(attEstate.body.claims.length === 0 && attEstate.body.portfolio !== null, "8e: the estate proof-of-remediation attestation carries counts-only portfolio, no per-finding claims");

    // ===== 9 (DB part). the reader output carries no score field =====
    assert(!("score" in mA) && !("posture" in mA) && mA.entries.every((e) => !("score" in e)), "9b: the remediation reader output carries no score/posture field (no remediation-specific score hook)");

    // ===== 7. THE PROOF-OF-REMEDIATION IS BOUNDED + SIGNED + OFFLINE-VERIFIABLE =====
    const claims = await buildRemediationClaims(orgId, scopeA);
    assert(claims.length === 1 && claims[0].findingId === proven.id, "7a: a proof-of-remediation claim is produced ONLY for a real proven-closed (not claimed-fixed, not re-validation-failed)");
    const att = await buildRemediationAttestation(orgId, scopeA); createdAttIds.push(att.id);
    const shared = toShared(att);
    const vGenuine = await verifyAttestation(shared);
    assert(vGenuine.status === "genuine" && vGenuine.genuine, "7b: the signed proof-of-remediation verifies GENUINE offline (signature + integrity, no account)");
    const tampered = { ...shared, body: { ...shared.body, claims: shared.body.claims.map((c) => ({ ...c, title: `${c.title} TAMPERED` })) } };
    const vInvalid = await verifyAttestation(tampered);
    assert(vInvalid.status === "invalid", "7c: a tampered proof (a bound field changed) verifies INVALID (signature/integrity no longer holds)");
    // Stale: the exposure reappears -> the proven-closed claim no longer holds against the current ledger.
    await prisma.insight.update({ where: { id: proven.id }, data: { status: "open", resolvedAt: null, resolutionEvidence: Prisma.DbNull } });
    const vStale = await verifyAttestation(shared, { ledger: true });
    assert(vStale.status === "stale", "7d: a claim whose exposure reappeared verifies STALE (the proof hash no longer matches the current ledger)");
    // Honest-empty: a client with nothing proven-closed -> an empty proof, never a fabricated clean.
    const attEmpty = await buildRemediationAttestation(orgId, { kind: "client", clientId: C.id, clientName: C.name }); createdAttIds.push(attEmpty.id);
    assert(attEmpty.empty === true && attEmpty.body.claims.length === 0, "7e: honest-empty -- nothing proven-closed yields an empty proof, never a fabricated clean");
  } finally {
    for (const key of [`client:${A.id}`, `client:${B.id}`, `client:${C.id}`]) {
      await prisma.remediationClaim.deleteMany({ where: { orgId, scopeKey: key } });
    }
    if (createdAttIds.length) {
      await prisma.attestationVerification.deleteMany({ where: { attestationId: { in: createdAttIds } } });
      await prisma.attestation.deleteMany({ where: { id: { in: createdAttIds } } });
    }
    const ins = await prisma.insight.findMany({ where: { orgId, title: { startsWith: MARK } }, select: { id: true } });
    const insIds = ins.map((i) => i.id);
    await prisma.auditEvent.deleteMany({ where: { orgId, entityId: { in: insIds } } });
    await prisma.insight.deleteMany({ where: { id: { in: insIds } } });
    await prisma.domain.deleteMany({ where: { name: { startsWith: MARK.toLowerCase() } } });
    await prisma.site.deleteMany({ where: { orgId, name: { startsWith: MARK } } });
    await prisma.client.deleteMany({ where: { orgId, name: { startsWith: MARK } } });
  }
}

async function main() {
  await pureCases();
  await dbCases();
  await prisma.$disconnect();
  console.log(`\nREMEDIATION VERIFICATION OK: ${passed} checks passed (9 forced honesty cases)`);
  process.exit(0);
}

main().catch(async (e) => {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  try { await prisma.$disconnect(); } catch { /* ignore */ }
  process.exit(1);
});
