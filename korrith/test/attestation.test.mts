/*
 * RECONSTRUCTED TEST — attestation integrity + non-exposure grounding.
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. Locks the trust
 * properties of the attestation instrument:
 *   - INTEGRITY: a genuine, in-window, self-consistent attestation verifies; a TAMPERED body
 *     fails (content hash mismatch); an EXPIRED attestation reads expired (the expiry is SIGNED
 *     into the body, checkable offline); a key whose fingerprint does not match, or a pinned-key
 *     mismatch, is invalid. verifyAttestation WITHOUT ledger access is a pure offline check.
 *   - GROUNDED NON-EXPOSURE: a finding is "tested-absent" ONLY when a real verifying re-scan
 *     closed it; a resolved finding with no verifying evidence is "not-tested" (never a
 *     fabricated absent); an open finding is "present".
 *   - HONEST PQ CLAIM: the attestation is classically signed (Ed25519) and says so; it never
 *     fabricates a post-quantum claim.
 *
 * PROVENANCE: RECONSTRUCTION from source (posture-attestation.ts canonicalize/sign scheme;
 * attestation-verifier.ts coreVerify/verifyAttestation; non-exposure-attestation.ts
 * exposureStateOf), not a restore. verifyAttestation is driven with a SELF-SIGNED attestation
 * and no ledger option, so it is PURE -> DB-free. Harness: `npx tsx test/attestation.test.mts`.
 */
import { generateKeyPairSync, sign as nodeSign, createHash } from "node:crypto";

import { canonicalize, attestationTtlMs, ATTESTATION_VERSION, ATTESTATION_DISCLAIMER, PQ_STATUS_NOTE, type AttestationBody } from "@/lib/agents/posture-attestation";
import { verifyAttestation, type SharedAttestation } from "@/lib/agents/attestation-verifier";
import { exposureStateOf } from "@/lib/agents/non-exposure-attestation";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const NOW = new Date("2026-07-02T00:00:00.000Z");
const sha256hex = (s: string) => createHash("sha256").update(s).digest("hex");

async function main() {
  // A self-signed attestation, exactly as posture-attestation.ts signs one (Ed25519 over the
  // canonical body), so verifyAttestation's offline core can be exercised with no DB.
  const { publicKey, privateKey } = generateKeyPairSync("ed25519", { publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } });
  const publicKeyId = sha256hex(publicKey);

  const bodyAt = (expiresAt: string): AttestationBody => ({ version: ATTESTATION_VERSION, kind: "client", scopeLabel: "Northwind", issuedAt: NOW.toISOString(), expiresAt, custodyHead: "", custodyChainIntact: true, disclaimer: ATTESTATION_DISCLAIMER, pqStatus: PQ_STATUS_NOTE, empty: true, claims: [], portfolio: null });
  const sign = (body: AttestationBody) => { const canonical = canonicalize(body); return { contentHash: sha256hex(canonical), signature: nodeSign(null, Buffer.from(canonical), privateKey).toString("base64") }; };
  const shared = (body: AttestationBody, over: Partial<SharedAttestation> = {}): SharedAttestation => { const { contentHash, signature } = sign(body); return { kind: "client", body, contentHash, signature, algorithm: "ed25519", postQuantum: false, publicKey, publicKeyId, ...over }; };

  const validBody = bodyAt(new Date(NOW.getTime() + attestationTtlMs()).toISOString());

  // ===== INTEGRITY =====
  const genuine = await verifyAttestation(shared(validBody), { now: NOW });
  assert(genuine.status === "genuine" && genuine.genuine === true && genuine.signatureValid && genuine.integrityValid, "a genuine, in-window attestation verifies offline (signature + integrity)");

  const tamper = shared(validBody);
  tamper.body = { ...validBody, scopeLabel: "Someone Else" }; // change the body AFTER signing
  const tampered = await verifyAttestation(tamper, { now: NOW });
  assert(tampered.status === "invalid" && tampered.genuine === false && tampered.integrityValid === false, "a TAMPERED body fails verification (the content hash no longer matches)");

  const expired = await verifyAttestation(shared(bodyAt(new Date(NOW.getTime() - 1000).toISOString())), { now: NOW });
  assert(expired.status === "expired" && expired.genuine === false, "an EXPIRED attestation reads expired (the signed validity window has passed)");

  const wrongKey = await verifyAttestation(shared(validBody, { publicKeyId: "not-the-real-fingerprint" }), { now: NOW });
  assert(wrongKey.status === "invalid" && wrongKey.genuine === false, "a public key whose fingerprint does not match its key id is invalid (untrusted key)");

  const pinnedMismatch = await verifyAttestation(shared(validBody), { now: NOW, expectedPublicKeyId: "a-different-pinned-key" });
  assert(pinnedMismatch.status === "invalid" && pinnedMismatch.genuine === false, "a pinned-key mismatch is invalid (the verifier pinned a different key)");

  // ===== canonicalization determinism (the signed bytes) =====
  assert(canonicalize({ b: 1, a: 2 }) === canonicalize({ a: 2, b: 1 }), "canonicalize is key-order independent (a signature covers the same bytes regardless of key order)");

  // ===== GROUNDED NON-EXPOSURE =====
  assert(exposureStateOf({ status: "open", resolutionEvidence: null }) === "present", "an open finding is 'present' (never claimed absent)");
  assert(exposureStateOf({ status: "resolved", resolutionEvidence: { verifyingScanEventId: "ev-123" } }) === "tested-absent", "a finding closed by a REAL verifying re-scan is 'tested-absent' (grounded)");
  assert(exposureStateOf({ status: "resolved", resolutionEvidence: null }) === "not-tested", "a resolved finding with NO verifying evidence is 'not-tested', never a fabricated 'absent'");
  assert(exposureStateOf({ status: "resolved", resolutionEvidence: {} }) === "not-tested", "a resolved finding whose evidence carries no verifying scan id is 'not-tested'");

  // ===== HONEST PQ CLAIM =====
  assert(/ed25519|classical/i.test(PQ_STATUS_NOTE) && /never a fabricated pq/i.test(PQ_STATUS_NOTE), "the attestation states an honest CLASSICAL (Ed25519) signature and never fabricates a post-quantum claim");
  assert(genuine.postQuantum === false, "a genuine attestation reports postQuantum=false (honest: not a PQ signature)");
  assert(attestationTtlMs() > 0, "the attestation TTL is a positive, honest validity window");

  console.log(`\nATTESTATION OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
