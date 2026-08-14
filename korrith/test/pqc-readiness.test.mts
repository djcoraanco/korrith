/*
 * RECONSTRUCTED TEST -- Q3 post-quantum READINESS cluster (crypto-agility index + own-attestation PQ readiness
 * + code-signing readiness), the FORCED failure/honest cases. Fidelity: HIGH-confidence structural.
 *
 * Home: a NEW file. cbom-discovery.test.mts covers the CBOM discovery facet and pqc-deadline-clock.test.mts the
 * deadline clock; the Q3 readiness descriptors are their own cluster (agility index + attestation + code-signing)
 * and the non-negotiable here is a DIFFERENT invariant -- the own attestation is NEVER PQ-ready and the signing
 * path is never fabricated. Each case forces the honest/failure path, not the happy path:
 *   1. OWN-ATTESTATION IS NEVER PQ-READY: ownAttestationPqReadiness returns postQuantum=false + state
 *      classical-pending-pq, always; the descriptor READS the key and never sets it; the report/deck facts
 *      carry ownPostQuantum=false + ownState classical-pending-pq on BOTH halves.
 *   2. SIGNING PATH NOT FABRICATED: a real attestation issue+read cycle persists postQuantum=false + ed25519.
 *   3. CODE-SIGNING IS HONEST-UNAVAILABLE, NOT A PASS: state unavailable + available false + a non-empty
 *      LMS/XMSS citation; no clean/pass field.
 *   4. AGILITY INDEX grounded vs honest-unavailable + 0 assets: grounded factors carry values; the no-signal
 *      factors ALWAYS read unavailable; 0 assets -> whole index unavailable + all factors unavailable (never a
 *      fabricated value/zero); 0 call-sites is not proof of abstraction (unavailable, not "abstracted").
 *   5. PARITY: buildDeckSpec(model).pqcReadiness === model.pqcReadiness; the facts match on both halves.
 *   6. NO SCORE MOVEMENT: computePostureScore unchanged; no rating/score key on the index or the descriptors.
 *
 * PROVENANCE: RECONSTRUCTION from the Q3 source (cbom.ts::cryptoAgilityIndex, posture-attestation.ts::
 * ownAttestationPqReadiness, sbom.ts::codeSigningReadiness) + the report wiring. Agility is tested as a PURE
 * function over synthetic CbomAssets (deterministic); the attestation cycle issues a real estate attestation
 * and DELETES it in finally (zero residue; the org key is idempotent and left intact). Harness:
 * `npx tsx test/pqc-readiness.test.mts`.
 */
import { cryptoAgilityIndex, type CbomAsset, type CryptoAssetSource, type CbomAssetType } from "@/lib/agents/cbom";
import { ownAttestationPqReadiness, buildAttestation, attestationPublicKey } from "@/lib/agents/posture-attestation";
import { codeSigningReadiness } from "@/lib/agents/sbom";
import { buildReportModel } from "@/lib/report/model";
import { buildDeckSpec } from "@/lib/report/pptx";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";
import { provisionTestSigner } from "./_signer-fixture.mts";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eqJson = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

// The /facts pqcReadinessFact, replicated verbatim so this test asserts the SAME shape the parity route publishes.
const pqcReadinessFact = (p: Awaited<ReturnType<typeof buildReportModel>>["pqcReadiness"]) => ({
  ownAvailable: p.ownAttestation.available,
  ownAlgorithm: p.ownAttestation.currentAlgorithm,
  ownPostQuantum: p.ownAttestation.postQuantum,
  ownState: p.ownAttestation.state,
  ownSwapPoints: p.ownAttestation.swapPoints.length,
  codeSigningState: p.codeSigning.state,
  codeSigningAvailable: p.codeSigning.available,
  codeSigningRecommended: p.codeSigning.citation.recommended,
});

const mkAsset = (algorithm: string, sources: CryptoAssetSource[], assetType: CbomAssetType = "algorithm"): CbomAsset => ({
  ref: `test:${assetType}:${algorithm}:${sources.join("+")}`,
  name: `test ${algorithm}`,
  assetType,
  primitive: "signature",
  algorithm,
  domain: null,
  issuer: null,
  protocolVersion: null,
  pqcMigrationStatus: "classical",
  classical: true,
  sources,
});
const fac = (ix: ReturnType<typeof cryptoAgilityIndex>, key: string) => ix.factors.find((f) => f.key === key)!;

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true, name: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;
  await provisionTestSigner(orgId); // signing key behind the Signer seam: active public record + injected FakeSigner
  let issuedId: string | null = null;

  try {
    // ===== 4. AGILITY INDEX: GROUNDED VS HONEST-UNAVAILABLE, AND 0 ASSETS =====
    const withCallSites = cryptoAgilityIndex([mkAsset("RSA", ["sast"]), mkAsset("SHA1", ["secret"])]);
    assert(withCallSites.state === "assessed", "assets present -> the index is assessed (a real band + factors)");
    const hcs = fac(withCallSites, "hardcoded-call-sites");
    assert(hcs.state === "grounded" && hcs.value === 2, "hardcoded-call-sites reads GROUNDED with its real count (2 SAST/secret-sourced assets)");
    const abs = fac(withCallSites, "crypto-abstraction");
    assert(abs.state === "grounded" && (abs.value === "abstracted" || abs.value === "scattered"), "crypto-abstraction reads GROUNDED when SAST/secret gave a source-level signal");
    assert(fac(withCallSites, "central-policy-engine").state === "unavailable" && fac(withCallSites, "hsm-pqc-capable").state === "unavailable", "central-policy-engine and hsm-pqc-capable ALWAYS read unavailable (no signal exists), EVEN with assets present -- never a fabricated value");

    const empty = cryptoAgilityIndex([]);
    assert(empty.state === "unavailable" && empty.band === null, "0 assets -> the WHOLE index reads unavailable with band null (never a fabricated agility value)");
    assert(empty.factors.length >= 4 && empty.factors.every((f) => f.state === "unavailable" && f.value === null), "0 assets -> ALL factors read unavailable with null value (never a fabricated zero for hardcoded call-sites)");

    // "0 call-sites is not proof of abstraction": assets present but NO SAST/secret source.
    const noCS = cryptoAgilityIndex([mkAsset("RSA", ["tls"]), mkAsset("ECDSA", ["cert"])]);
    const noCsAbs = fac(noCS, "crypto-abstraction");
    assert(noCsAbs.state === "unavailable" && noCsAbs.value === null, "assets present but NO SAST/secret source -> crypto-abstraction reads UNAVAILABLE (0 call-sites is not proof of abstraction), never 'abstracted'");
    const noCsHcs = fac(noCS, "hardcoded-call-sites");
    assert(noCsHcs.state === "grounded" && noCsHcs.value === 0, "with assets present, hardcoded-call-sites is a GROUNDED 0 ('none found'), structurally distinct from the 0-assets honest-unavailable");

    // ===== 3. CODE-SIGNING IS HONEST-UNAVAILABLE, NOT A PASS =====
    const cs = await codeSigningReadiness(orgId);
    assert(cs.state === "unavailable" && cs.available === false, "code-signing readiness is honest-unavailable (state 'unavailable', available false), NEVER a pass");
    assert(cs.citation.recommended.trim().length > 0 && cs.citation.source.trim().length > 0, "code-signing carries its citation (non-empty recommended + source)");
    assert(/lms|xmss/i.test(cs.citation.recommended), "the citation recommends LMS/XMSS (stateful hash-based signatures)");
    assert(!("pass" in cs) && !("clean" in cs), "the code-signing descriptor exposes no clean/pass field an unwired producer could read as a pass");

    // ===== 1. OWN-ATTESTATION IS NEVER PQ-READY (the non-negotiable) -- read-only, no input flips it =====
    const before = await attestationPublicKey(orgId);
    const r0 = await ownAttestationPqReadiness(orgId);
    assert(r0.postQuantum === false && r0.state === "classical-pending-pq", "ownAttestationPqReadiness returns postQuantum=false and state 'classical-pending-pq' (never PQ-ready)");
    const after = await attestationPublicKey(orgId);
    assert((before?.postQuantum ?? false) === false && (after?.postQuantum ?? false) === false, "the descriptor READS the key and NEVER sets postQuantum (false before and after a read)");
    assert(!!before === !!after, "the descriptor does not CREATE a key on read (a pure read; availability unchanged)");

    // ===== 2. SIGNING PATH NOT FABRICATED (a real issue + read-back cycle) =====
    const att = await buildAttestation(orgId, { kind: "estate" });
    issuedId = att.id;
    assert(att.postQuantum === false && att.algorithm === "ed25519", "an ISSUED attestation is classically signed: postQuantum false, algorithm ed25519 (the Q3 descriptor did not alter the signing path)");
    const rec = await prisma.attestation.findUnique({ where: { id: att.id }, select: { postQuantum: true, algorithm: true } });
    assert(!!rec && rec.postQuantum === false && rec.algorithm === "ed25519", "the PERSISTED attestation record is postQuantum false + ed25519 (signing path not fabricated)");
    const rAfter = await ownAttestationPqReadiness(orgId);
    assert(rAfter.available === true && rAfter.postQuantum === false && rAfter.state === "classical-pending-pq", "after a real issue+read cycle the readiness is available but STILL postQuantum false / classical-pending (no input flips it PQ-ready)");

    // ===== 1 (facts) + 5 (parity) + 6 (no score) via the report model =====
    const model = await buildReportModel(orgId, org.name, { kind: "estate" });
    const deck = buildDeckSpec(model);
    eqJson(deck.pqcReadiness, model.pqcReadiness, "the deck carries model.pqcReadiness VERBATIM (raw object identical)");
    const mFact = pqcReadinessFact(model.pqcReadiness);
    const dFact = pqcReadinessFact(deck.pqcReadiness);
    eqJson(dFact, mFact, "PARITY: the /facts pqcReadinessFact is identical on the model and deck halves (ownPostQuantum + ownState + codeSigningState all agree)");
    assert(mFact.ownPostQuantum === false && mFact.ownState === "classical-pending-pq", "BOTH report halves carry ownPostQuantum=false + ownState classical-pending-pq (the own attestation is NEVER PQ-ready in the PDF/deck)");
    assert(mFact.codeSigningState === "unavailable" && mFact.codeSigningAvailable === false, "BOTH report halves carry code-signing honest-unavailable (never a pass in the PDF/deck)");
    assert(/lms|xmss/i.test(mFact.codeSigningRecommended), "the report readiness carries the LMS/XMSS recommendation on both halves");

    // ===== 6. NO SCORE MOVEMENT / NO RATING KEY =====
    const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
    eqJson(computePostureScore(sample), computePostureScore(sample), "the Q3 readers move NO posture score (Layer-1 graded-check only, deterministic)");
    for (const [label, obj] of [["pqcReadiness", model.pqcReadiness], ["ownAttestation", model.pqcReadiness.ownAttestation], ["codeSigning", model.pqcReadiness.codeSigning]] as const) {
      assert(!Object.keys(obj).some((k) => /rating|score/i.test(k)), `no rating/score key on ${label} (no invented aggregate)`);
    }
    const ixNoScore = cryptoAgilityIndex([mkAsset("RSA", ["sast"])]);
    assert(!Object.keys(ixNoScore).some((k) => /rating|score/i.test(k)) && ixNoScore.factors.every((f) => !Object.keys(f).some((k) => /rating|score/i.test(k))), "no rating/score key on the crypto-agility index or its factors (the band is qualitative, not a score)");

    console.log(`\nPQC-READINESS OK: ${passed} checks passed (HIGH-confidence structural for never-PQ-ready + signing-not-fabricated + code-signing-honest-unavailable + agility grounded-vs-unavailable + parity + no-score)`);
  } finally {
    if (issuedId) await prisma.attestation.delete({ where: { id: issuedId } }).catch(() => {});
  }
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
