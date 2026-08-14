/*
 * Cross-language signing contract lock (Client Host Agent, Stage 1). The Go agent signs
 * evidence over the server's canonicalization (stableStringify) and the server verifies it.
 * This proves the SERVER side of that round trip against the SAME shared fixture the Go test
 * (agent/internal/canonical/canonical_test.go) locks the agent to:
 *
 *   agent/testdata/contract_fixture.json  (generated with Node -- the server's own crypto)
 *
 * Ed25519 is deterministic (RFC 8032): a correct Go signer reproducing the fixture key and
 * signing `canonical` produces `signature` byte-for-byte, and THIS test proves the real
 * server verifier (verifyEvidenceSignature) accepts that exact signature. If the server's
 * canonicalization or verification drifts from the contract, this goes red.
 *
 * Red-test rule absolute: a red means fix the CODE (or regenerate the fixture from BOTH
 * sides deliberately), never weaken the assertion. No DB. Harness: npx tsx test/...mts
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";

import {
  evidenceMessage,
  verifyEvidenceSignature,
  isValidAgentPublicKey,
  stableStringify,
  type EvidenceCore,
} from "@/lib/agents/host-agent";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

type Fixture = {
  publicKeyPem: string;
  core: EvidenceCore;
  canonical: string;
  signature: string;
};

function main() {
  const fx = JSON.parse(readFileSync(join(process.cwd(), "agent/testdata/contract_fixture.json"), "utf8")) as Fixture;

  // 1. The server's canonicalization matches the shared fixture byte-for-byte. Since the Go
  // test asserts the Go canonicalization ALSO equals this string, the two are transitively
  // byte-identical -- they sign the same bytes.
  const canon = evidenceMessage(fx.core);
  assert(canon === fx.canonical, "1a: evidenceMessage(core) is byte-identical to the shared fixture canonical (server and agent agree on WHAT is signed)");
  assert(evidenceMessage(fx.core) === stableStringify(fx.core), "1b: evidenceMessage is exactly stableStringify(core) (the signed bytes ARE the canonical form)");

  // 2. THE ROUND TRIP: the real server verifier accepts the Go-contract signature over the
  // real registered public key. This is the load-bearing proof.
  assert(isValidAgentPublicKey(fx.publicKeyPem), "2a: the fixture public key is a valid Ed25519 SPKI key (enrollAgent would accept it)");
  assert(verifyEvidenceSignature(fx.publicKeyPem, fx.core, fx.signature) === true, "2b: the server verifier ACCEPTS the agent's signature over the canonical core (Go -> server round trip proven)");

  // 3. Tamper detection: any change to the signed core must break verification (the signature
  // is not decorative). Mutate the payload and the host.
  const tamperedPayload: EvidenceCore = { ...fx.core, payload: { ...(fx.core.payload as Record<string, unknown>), updateCount: 4 } };
  assert(verifyEvidenceSignature(fx.publicKeyPem, tamperedPayload, fx.signature) === false, "3a: a mutated payload (updateCount 3->4) FAILS verification");
  const tamperedHost: EvidenceCore = { ...fx.core, host: "attacker-host" };
  assert(verifyEvidenceSignature(fx.publicKeyPem, tamperedHost, fx.signature) === false, "3b: a mutated host FAILS verification");

  // 4. Canonicalization escaping lock: '<', '>', '&' stay LITERAL in the signed bytes. Go's
  // agent relies on this (its serializer keeps them literal too); a switch to an HTML-escaping
  // serializer on the server would silently break every signature over such a payload.
  const litCore: EvidenceCore = { capability: "c", clientId: null, host: "h", nonce: "n", issuedAt: "t", payload: { s: "x<y>z&w/p" } };
  assert(evidenceMessage(litCore).includes(`"x<y>z&w/p"`), "4a: '<' '>' '&' '/' are LITERAL in the canonical bytes (no HTML-escaping; matches the Go serializer)");

  // 5. Null clientId (estate host) canonicalizes as null, not the string "null" or omitted.
  const estateCore: EvidenceCore = { capability: "os-patch", clientId: null, host: "estate-1", nonce: "n1", issuedAt: "t1", payload: { status: "clean" } };
  assert(evidenceMessage(estateCore).includes(`"clientId":null`), "5a: a null clientId (estate host) canonicalizes as null (the agent builds it identically)");

  console.log(`\nHOST-AGENT GO CONTRACT OK: ${passed} checks passed`);
  process.exit(0);
}

try {
  main();
} catch (e) {
  console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`);
  process.exit(1);
}
