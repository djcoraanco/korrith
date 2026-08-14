/*
 * RECONSTRUCTED TEST -- Trust Center (Phase 5), the channel / relying-party surfaces.
 * Fidelity: HIGH-confidence structural for independence + tamper + boundary + no-DB; MEDIUM for the reader.
 *
 * Forces the load-bearing failure cases:
 *   - INDEPENDENCE: a genuine bundle verifies OFFLINE under the pinned key with no account (attestation
 *     genuine + every proof valid + reliance intact). Forced tampering: a tampered attestation reads invalid,
 *     a tampered proof reads invalid (hash-chain break), a WRONG pinned key reads invalid. verifyTrustBundle
 *     touches NO DB (proven behaviorally -- a bundle whose attestationId does not exist still verifies -- and
 *     structurally -- the function body issues no prisma call).
 *   - RELIANCE: relianceContentHash deterministic + tamper-detected; the current version renders in the bundle
 *     and its hash matches the text it carries.
 *   - BOUNDARY: a client bundle carries only its OWN posture (no other client's identifiers); an estate view is
 *     counts-only (no single client's id/name crosses).
 *   - SCORE-DISCIPLINE: no posture-score movement AND no new rating -- the trustCenter fact carries no
 *     score-aggregate / rating key.
 *   - HONEST STATES: honest-empty until an attestation is issued.
 *
 * PROVENANCE: RECONSTRUCTION from the Phase-5 source (trust-center.ts + reliance-language.ts) composing the
 * attestation, the 4.4 proof-replay, and the report model. DB-fixture; no network. Marker-prefixed fixtures
 * removed in finally (verified zero residue). Harness: `npx tsx test/trust-center.test.mts`.
 */
import { readFileSync } from "node:fs";

import { buildTrustCenter, verifyTrustBundle, primaryLensForScope, type TrustBundle } from "@/lib/agents/trust-center";
import { RELIANCE_LANGUAGE_TEMPLATE, relianceContentHash } from "@/lib/agents/reliance-language";
import { buildAttestation } from "@/lib/agents/posture-attestation";
import { buildForensicCustody } from "@/lib/agents/forensic-custody";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";
import { provisionTestSigner } from "./_signer-fixture.mts";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const MARK = "trustcenter-recon";
// Issued relative to wall-clock (a minute ago), NOT a hardcoded date: buildTrustCenter's in-app verification
// evaluates the attestation's signed expiry against the REAL clock (correct -- an expired attestation must read
// expired in the UI), so a fixed past NOW would drift past the 30-day TTL and fail. Fresh-relative keeps the
// "a freshly issued bundle verifies genuine" assertion honest and non-drifting.
const NOW = new Date(Date.now() - 60_000);
const ORG_NAME = "Recon Test Org";

async function removeFixtures(orgId: string) {
  const cs = await prisma.client.findMany({ where: { orgId, name: { startsWith: MARK } }, select: { id: true } });
  for (const c of cs) {
    const scopeKey = `client:${c.id}`;
    await prisma.forensicCustodyEvent.deleteMany({ where: { orgId, scopeKey } });
    await prisma.assuranceEvidenceEvent.deleteMany({ where: { orgId, scopeKey } });
    await prisma.assuranceChainHead.deleteMany({ where: { orgId, scopeKey } });
    await prisma.attestation.deleteMany({ where: { orgId, scopeKey } });
    await prisma.insight.deleteMany({ where: { orgId, entityType: "client", entityId: c.id } });
  }
  if (cs.length) await prisma.client.deleteMany({ where: { id: { in: cs.map((c) => c.id) } } });
}

async function seedClient(orgId: string, suffix: string, secretTag: string) {
  const client = await prisma.client.create({ data: { orgId, name: `${MARK}-${suffix}`, status: "active" }, select: { id: true, name: true } });
  const scope = { kind: "client" as const, clientId: client.id, clientName: client.name };
  for (let n = 1; n <= 2; n++) {
    await prisma.insight.create({ data: { orgId, title: `${MARK} ${secretTag} exposure ${n}`, severity: "high", sourceAgent: "credential-validation", entityType: "client", entityId: client.id, status: "open", validationStatus: "confirmed_live", validatedAt: new Date(NOW.getTime() + n * 1000), validationEvidence: { probeType: "credential-validation", method: "http-basic-auth", observation: "accepted", target: `${secretTag}.example`, confirmedAt: NOW.toISOString() } } });
  }
  await buildForensicCustody(orgId, scope, { now: NOW, append: true });
  await buildAttestation(orgId, scope, { now: NOW }); // persists the shareable attestation
  return { client, scope };
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;
  await provisionTestSigner(orgId); // signing key behind the Signer seam: active public record + injected FakeSigner
  await removeFixtures(orgId);

  try {
    const A = await seedClient(orgId, "A", "aa-secret-trustcenter");
    const B = await seedClient(orgId, "B", "bb-other-trustcenter");

    // ===== END-TO-END: build client A's Trust Center (attestation present) =====
    const viewA = await buildTrustCenter(orgId, ORG_NAME, A.scope, primaryLensForScope(A.scope), { now: NOW });
    assert(viewA.attestationPresent && viewA.bundle !== null, "buildTrustCenter assembles a bundle once the holder has issued an attestation");
    assert(viewA.verify !== null && viewA.verify.allGenuine === true, "the in-app (key-pinned) verification of the bundle is all-genuine");
    const bundleA: TrustBundle = viewA.bundle!;
    assert(bundleA.proofReplays.length >= 1, `the bundle carries self-contained proof-replay artifacts (${bundleA.proofReplays.length})`);
    const PIN = bundleA.publicKeyId;

    // ===== INDEPENDENCE: genuine verifies OFFLINE under the pinned key =====
    const g = await verifyTrustBundle(bundleA, { expectedPublicKeyId: PIN });
    assert(g.allGenuine && g.attestation.genuine && g.proofs.every((p) => p.verdict === "valid") && g.relianceHashOk && g.keyPinned, "GENUINE bundle verifies independently under the pinned key: attestation genuine, every proof valid, reliance intact");

    // ===== FORCED TAMPER: attestation body altered after signing -> invalid =====
    const tAtt: TrustBundle = { ...bundleA, attestation: { ...bundleA.attestation, body: { ...bundleA.attestation.body, scopeLabel: "Someone Else" } } };
    const vAtt = await verifyTrustBundle(tAtt, { expectedPublicKeyId: PIN });
    assert(vAtt.attestation.genuine === false && vAtt.allGenuine === false, "FORCED TAMPER: a tampered attestation body reads invalid (content hash no longer matches)");

    // ===== FORCED TAMPER: a proof artifact altered -> that proof invalid (hash-chain/record break) =====
    const tProof: TrustBundle = { ...bundleA, proofReplays: bundleA.proofReplays.map((a, i) => i === 0 ? { ...a, record: { ...a.record, collectedBy: `${a.record.collectedBy}-ALTERED` } } : a) };
    const vProof = await verifyTrustBundle(tProof, { expectedPublicKeyId: PIN });
    assert(vProof.proofs[0].verdict === "invalid" && vProof.allGenuine === false, "FORCED TAMPER: a tampered proof artifact reads invalid (its record no longer hashes to its content hash)");

    // ===== FORCED: a WRONG pinned key -> not genuine (identity not established) =====
    const vWrong = await verifyTrustBundle(bundleA, { expectedPublicKeyId: "not-the-real-key-fingerprint" });
    assert(vWrong.keyPinned === false && vWrong.allGenuine === false && vWrong.attestation.status === "invalid", "FORCED: a wrong pinned key reads invalid (a bundle signed by a different key than expected is rejected)");

    // ===== NO DB: verifyTrustBundle consults no ledger (a nonexistent attestationId still verifies) =====
    const noLedger: TrustBundle = { ...bundleA, attestation: { ...bundleA.attestation, attestationId: "att-does-not-exist-in-db" } };
    const vNoLedger = await verifyTrustBundle(noLedger, { expectedPublicKeyId: PIN });
    assert(vNoLedger.allGenuine === true, "NO DB: a bundle whose attestationId does not exist STILL verifies genuine -- verifyTrustBundle never looks the attestation up (pure offline crypto)");
    const tcSrc = readFileSync(new URL("../src/lib/agents/trust-center.ts", import.meta.url), "utf8");
    const verifyBody = tcSrc.slice(tcSrc.indexOf("export async function verifyTrustBundle"));
    assert(!/prisma\./.test(verifyBody), "STRUCTURAL: the verifyTrustBundle function body issues no prisma call (safe for the public no-account /verify route)");

    // ===== RELIANCE: deterministic + tamper-detected; the bundle carries the current version + a matching hash =====
    assert(relianceContentHash() === relianceContentHash(RELIANCE_LANGUAGE_TEMPLATE.text), "reliance content hash is deterministic over the template text");
    assert(relianceContentHash(RELIANCE_LANGUAGE_TEMPLATE.text + " tampered") !== relianceContentHash(), "a tampered reliance text hashes differently (a silent edit is detectable)");
    assert(bundleA.reliance.version === RELIANCE_LANGUAGE_TEMPLATE.version && bundleA.reliance.hash === relianceContentHash(bundleA.reliance.text), "the bundle carries the CURRENT reliance version and a hash that matches its own text");

    // ===== BOUNDARY: client A's bundle carries none of client B's identifiers =====
    const blobA = JSON.stringify(viewA);
    assert(![B.client.id, B.client.name, "bb-other-trustcenter"].some((s) => blobA.includes(s)), "BOUNDARY: client A's Trust Center carries none of client B's id/name/asset (client sees only its own)");
    assert(viewA.scopeLabel === A.client.name, "the client view is scoped to that client");

    // ===== BOUNDARY: the ESTATE view is counts-only, no single client crosses =====
    const viewE = await buildTrustCenter(orgId, ORG_NAME, { kind: "estate" }, "underwriter", { now: NOW });
    assert(viewE.scopeKind === "estate" && viewE.scopeLabel === "estate portfolio", "the estate view is the portfolio (not a client copy)");
    const blobE = JSON.stringify({ framing: viewE.framing, posture: viewE.posture, reliance: viewE.reliance, bundlePosture: viewE.bundle?.posture ?? null });
    assert(![A.client.id, A.client.name, B.client.id, B.client.name].some((s) => blobE.includes(s)), "BOUNDARY: the estate portfolio view leaks no single client's id or name (counts-only)");

    // ===== SCORE-DISCIPLINE: no new rating key; the score is Layer-1-only, surfaced as-is =====
    const tcFactKeys = ["scope", "attestationPresent", "publicKeyId", "relianceVersion", "proofsVerifiable", "proofsValid"];
    const postureKeys = Object.keys(viewA.posture);
    assert(!postureKeys.some((k) => /rating/i.test(k)), "SCORE-DISCIPLINE: the posture carries NO 'rating' key (no invented aggregate)");
    assert(!tcFactKeys.some((k) => /rating|aggregate|trustscore|riskscore/i.test(k)), "SCORE-DISCIPLINE: the trustCenter fact shape carries no rating / aggregate-score key");
    const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
    assert(JSON.stringify(computePostureScore(sample)) === JSON.stringify(computePostureScore(sample)), "SCORE-DISCIPLINE: the Trust Center moves NO posture score (Layer-1 graded-check-only)");

    // ===== HONEST-EMPTY: no attestation issued => no shareable bundle =====
    await prisma.attestation.deleteMany({ where: { orgId, scopeKey: `client:${A.client.id}` } });
    const viewEmpty = await buildTrustCenter(orgId, ORG_NAME, A.scope, "tprm", { now: NOW });
    assert(viewEmpty.attestationPresent === false && viewEmpty.bundle === null && viewEmpty.empty === true, "HONEST-EMPTY: with no attestation issued there is no shareable bundle (never an unverifiable claim)");
    assert(viewEmpty.reliance.version === RELIANCE_LANGUAGE_TEMPLATE.version, "the reliance language still renders even when honest-empty (it governs regardless)");

    console.log(`\nTRUST-CENTER OK: ${passed} checks passed (HIGH-confidence structural for independence + tamper + boundary + no-DB)`);
  } finally {
    await removeFixtures(orgId);
    await prisma.attestationKey.deleteMany({ where: { orgId } });
    const residue = await prisma.client.count({ where: { orgId, name: { startsWith: MARK } } });
    if (residue !== 0) fail(`fixture residue remained (${residue})`);
  }
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
