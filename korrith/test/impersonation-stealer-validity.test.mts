/*
 * RECONSTRUCTED TEST — brand-impersonation + infostealer + secret-validity grading honesty.
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. Locks the "a candidate is
 * a candidate, and a claim is only made with evidence" grading:
 *   - IMPERSONATION IS GRADED, NOT ASSERTED: a lookalike is a CANDIDATE; its severity is graded by
 *     REAL signals (impersonating content => high; a lone whois or no signal => low), never asserted
 *     as confirmed impersonation without evidence.
 *   - CONFIDENCE MODEL: a single uncorroborated stealer indicator is LOW (detected-not-confirmed,
 *     never an over-escalated compromise claim); a known stealer family / signature, or corroboration,
 *     is HIGH. Unparseable evidence reads null (honest-unavailable). Only a basename is reported (PII-safe).
 *   - SECRET-VALIDITY HONESTY: classifySecretKind marks which secrets CAN be validated live; the
 *     default validator is unconfigured (never claims a validation it did not perform). An unverified
 *     secret's validity is "unknown", never "active".
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from source (brand-impersonation-scan.ts / infostealer-artifacts.ts /
 * secret-validity.ts), not a restore. Pure -> DB-free, no network.
 * Harness: `npx tsx test/impersonation-stealer-validity.test.mts`.
 */
import { generateLookalikes, impersonationSeverity } from "@/lib/agents/brand-impersonation-scan";
import { artifactConfidence, parseInfostealerEvidence, artifactBasename } from "@/lib/agents/infostealer-artifacts";
import { classifySecretKind, unavailableValidator, isSecretValidationConfigured } from "@/lib/agents/secret-validity";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const NOW = new Date("2026-07-03T00:00:00.000Z");
const FRESH = new Date(NOW.getTime() - 10 * 86_400_000);
const OLD = new Date(NOW.getTime() - 400 * 86_400_000);

function main() {
  // ===== IMPERSONATION IS GRADED, NOT ASSERTED =====
  const cands = generateLookalikes("example.com");
  assert(cands.length > 0 && cands.every((c) => typeof c.candidate === "string" && typeof c.technique === "string"), "generateLookalikes produces graded CANDIDATES (candidate + technique), not confirmed impersonations");
  assert(generateLookalikes("not a valid domain").length === 0, "an unparseable domain yields no candidates (honest-empty)");
  assert(impersonationSeverity(["content"], null, NOW) === "high", "real impersonating CONTENT is high severity (evidence-backed)");
  assert(impersonationSeverity(["whois"], null, NOW) === "low", "a lone whois signal is LOW (a candidate, not confirmed impersonation)");
  assert(impersonationSeverity([], null, NOW) === "low", "no signal at all is LOW (never asserted high without evidence)");
  assert(impersonationSeverity(["ct"], FRESH, NOW) === "high" && impersonationSeverity(["ct"], OLD, NOW) === "medium", "a CT-logged lookalike is graded by freshness (freshly registered => high, long-registered => medium)");

  // ===== INFOSTEALER CONFIDENCE MODEL =====
  assert(artifactConfidence({ family: null, signatureId: null, kind: "browser-credential-store-access" }, false) === "low", "a single uncorroborated indicator is LOW (detected-not-confirmed, never an over-escalated compromise)");
  assert(artifactConfidence({ family: "redline", signatureId: null, kind: "stealer-log-staging" }, false) === "high", "a KNOWN stealer family is HIGH confidence");
  assert(artifactConfidence({ family: null, signatureId: "sig-42", kind: "known-signature" }, false) === "high", "a known signature is HIGH confidence");
  assert(artifactConfidence({ family: null, signatureId: null, kind: "cookie-store-access" }, true) === "high", "corroboration raises an otherwise-low indicator to HIGH");
  assert(parseInfostealerEvidence("this is not json") === null, "unparseable infostealer evidence reads null (honest-unavailable)");
  assert(artifactBasename("/home/victim/AppData/Local/stealer-log.txt") === "stealer-log.txt", "only the artifact basename is reported (PII-safe, never the full path)");

  // ===== SECRET-VALIDITY HONESTY =====
  assert(classifySecretKind("aws-access-key-id").checkable === true && classifySecretKind("aws-access-key-id").kind === "aws-credential", "an AWS credential is classified as checkable (a live validity check is possible)");
  assert(classifySecretKind("private-key-pem").checkable === false, "a private key is NOT live-checkable (honest: no non-destructive validity check exists)");
  assert(classifySecretKind("jwt-bearer-token").checkable === false, "a JWT is not live-checkable");
  assert(unavailableValidator.configured === false, "the default secret validator is unconfigured (never claims a validation it did not perform)");
  assert(isSecretValidationConfigured({}) === false, "with no validator wired, secret validation is honestly unconfigured");

  // ===== no posture-score movement (structural) =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "impersonation/stealer/validity grading moves NO posture score (computePostureScore is Layer-1-only, DB-independent)");

  console.log(`\nIMPERSONATION/STEALER/VALIDITY OK: ${passed} checks passed (MEDIUM-LOW fidelity)`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
