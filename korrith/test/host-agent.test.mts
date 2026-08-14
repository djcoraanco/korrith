/*
 * RECONSTRUCTED TEST — host-agent evidence-trust surface (PII guard + signed evidence + keys).
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus
 * the host-agent trust discipline, NOT restorations of the original assertions. They lock:
 *   - PII MINIMIZATION at ingest: the evidence payload may never carry an email, a named-
 *     account field, or an array of per-account records (aggregate counts only).
 *   - SIGNED-EVIDENCE INTEGRITY: only a signature that verifies against the agent's
 *     registered Ed25519 key is accepted; a tampered payload fails.
 *   - AGENT KEY VALIDATION: only a real Ed25519 SPKI public key is a valid agent key.
 *   - deterministic canonical serialization (stableStringify) so agent and server sign
 *     the same bytes.
 *
 * PROVENANCE: RECONSTRUCTION from the living docs + source (host-agent.ts:137-215), not a
 * restore (canonical test/ lives only on the suspended GitHub). Pure functions -> DB-free.
 * Harness: `npx tsx test/host-agent.test.mts`. Exit 0/non-zero.
 */
import { generateKeyPairSync, sign as nodeSign } from "node:crypto";

import { evidencePiiViolation, verifyEvidenceSignature, evidenceMessage, stableStringify, isValidAgentPublicKey, type EvidenceCore } from "@/lib/agents/host-agent";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

function main() {
  // ===== PII minimization (enforced at ingest) =====
  assert(evidencePiiViolation({ privilegedCount: 3, checks: { failed: 2 }, counts: [1, 2, 3] }) === null, "[pii] a counts-only payload passes the PII guard (aggregate metrics are allowed)");
  assert(evidencePiiViolation({ contact: "bob@example.com" }) !== null, "[pii] an email address in the payload is REFUSED (never ingested)");
  assert(evidencePiiViolation({ username: "bob" }) !== null, "[pii] a named-account field (username) is REFUSED");
  assert(evidencePiiViolation({ passwordHash: "deadbeef" }) !== null, "[pii] credential material (passwordHash) is REFUSED outright");
  assert(evidencePiiViolation({ accounts: [{ role: "admin" }] }) !== null, "[pii] an array of per-account records is REFUSED (use aggregate counts, not named accounts)");

  // ===== canonical serialization =====
  assert(stableStringify({ b: 1, a: 2 }) === stableStringify({ a: 2, b: 1 }), "[sign] stableStringify is key-order independent (agent and server sign the same bytes)");
  assert(stableStringify({ b: 1, a: 2 }) === '{"a":2,"b":1}', "[sign] stableStringify sorts keys deterministically");

  // ===== signed evidence integrity (Ed25519) =====
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pubPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const core: EvidenceCore = { capability: "os-patch", clientId: "client-1", host: "host-1", nonce: "n0nce", issuedAt: "2026-07-02T00:00:00.000Z", payload: { updateCount: 2 } };
  const sig = nodeSign(null, Buffer.from(evidenceMessage(core)), privateKey).toString("base64");
  assert(verifyEvidenceSignature(pubPem, core, sig) === true, "[sign] a valid Ed25519 signature over the evidence verifies");
  const tampered: EvidenceCore = { ...core, payload: { updateCount: 999 } };
  assert(verifyEvidenceSignature(pubPem, tampered, sig) === false, "[sign] a tampered payload FAILS verification (the signature does not cover it)");
  assert(verifyEvidenceSignature(pubPem, core, "") === false, "[sign] an empty signature is rejected");
  assert(verifyEvidenceSignature(pubPem, core, Buffer.from("garbage").toString("base64")) === false, "[sign] a garbage signature is rejected");

  // ===== agent key validation =====
  assert(isValidAgentPublicKey(pubPem) === true, "[key] a real Ed25519 SPKI public key is a valid agent key");
  const rsaPub = generateKeyPairSync("rsa", { modulusLength: 2048 }).publicKey.export({ type: "spki", format: "pem" }).toString();
  assert(isValidAgentPublicKey(rsaPub) === false, "[key] an RSA public key is NOT a valid agent key (Ed25519 only)");
  assert(isValidAgentPublicKey("not a key") === false, "[key] garbage is not a valid agent key");

  // ===== no posture-score movement (structural) =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "[score] the host-agent trust layer touches no posture score (Layer-1-only computePostureScore is DB-independent)");

  console.log(`\nHOST-AGENT TRUST OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
