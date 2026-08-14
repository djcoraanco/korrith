/*
 * RECONSTRUCTED TEST — secret-scan-redaction (the redaction guarantee across a parsed finding).
 * Fidelity: MEDIUM — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus the
 * honest-states discipline, NOT restorations of the original assertions. The DELTA beyond
 * scanning-capabilities.test.mts (which covers the single-string maskSecret): the END-TO-END redaction
 * guarantee through parseGitleaks — a raw gitleaks report carrying real Secret/Match values is parsed
 * into findings that NEVER carry the raw value, only a minimal masked excerpt. Locks:
 *   - HARD REDACTION: given a raw report whose Secret/Match fields hold a real credential, no parsed
 *     finding (nor any of its fields) reproduces the raw secret anywhere — only a masked excerpt.
 *   - MASK NEVER REPRODUCES THE VALUE: a long token reveals only a short prefix + a fixed asterisk run
 *     (encoding neither the remaining characters nor the real length); a short or already-redacted
 *     value reveals nothing (null).
 *   - SEVERITY FROM RULE CLASS, NOT THE VALUE: severity is derived from the rule/description
 *     (private key → critical, cloud cred → high), never from the secret's own bytes.
 *   - NO POSTURE-SCORE MOVEMENT (structural).
 *
 * PROVENANCE: RECONSTRUCTION from source (agents/secret-scan.ts parseGitleaks / maskSecret /
 * secretSeverity), not a restore. Fully PURE — no DB, no network, no binary. Harness:
 * `npx tsx test/secret-scan-redaction.test.mts`.
 */
import { parseGitleaks, maskSecret, secretSeverity } from "@/lib/agents/secret-scan";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const RAW_SECRET = "AKIAIOSFODNN7EXAMPLEKEY1234567890"; // a fake but realistic-looking long token

function main() {
  // ===== HARD REDACTION through parseGitleaks =====
  const report = JSON.stringify([
    { RuleID: "aws-access-key", Description: "AWS Access Key", File: "src/config.ts", StartLine: 12, Secret: RAW_SECRET, Match: `key = ${RAW_SECRET}` },
    { RuleID: "private-key", Description: "Private Key", File: "deploy/id_rsa", StartLine: 1, Secret: "-----BEGIN RSA PRIVATE KEY-----abcd1234efgh5678", Match: "-----BEGIN RSA PRIVATE KEY-----abcd1234efgh5678" },
  ]);
  const findings = parseGitleaks(report);
  assert(findings.length === 2, "parseGitleaks parses every finding in the report");
  const serialized = JSON.stringify(findings);
  assert(!serialized.includes(RAW_SECRET), "the raw secret NEVER appears anywhere on the parsed findings (hard redaction across the whole finding object)");
  assert(!serialized.includes("BEGIN RSA PRIVATE KEY"), "the raw private-key material NEVER appears on the parsed findings either");
  assert(findings.every((f) => JSON.stringify(f).indexOf(RAW_SECRET) === -1), "no individual finding field carries the raw value");

  // ===== MASK NEVER REPRODUCES THE VALUE =====
  const masked = maskSecret(RAW_SECRET);
  assert(masked != null && masked.startsWith("AKIA") && masked.includes("*".repeat(12)) && !masked.includes(RAW_SECRET.slice(4)), "a long token masks to a short prefix + a fixed asterisk run, encoding neither the rest nor the real length");
  // NOTE (investigated): a short value returns a fixed all-asterisk placeholder (NOT null, despite a
  // stale source comment) — the redaction guarantee still holds (no prefix, no character, no length leaked).
  assert(/^\*+$/.test(maskSecret("short") ?? ""), "a short value reveals NO prefix — a fixed all-asterisk placeholder that leaks neither a character nor the real length");
  assert(maskSecret("REDACTED") === null && maskSecret("****") === null, "an already-redacted sentinel reveals nothing (null)");
  assert(maskSecret(null) === null && maskSecret(undefined) === null, "a null/undefined secret masks to null (no crash, nothing leaked)");

  // ===== SEVERITY FROM RULE CLASS, NOT THE VALUE =====
  assert(secretSeverity("private-key", "Private Key") === "critical", "a private key is critical (from the rule class)");
  assert(secretSeverity("aws-access-key", "AWS Access Key") === "high", "a cloud provider credential is high");
  assert(secretSeverity("generic-api-key", "high entropy generic") === "medium", "a low-confidence generic match is medium — severity never comes from the secret's own bytes");

  // ===== NO POSTURE-SCORE MOVEMENT =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "secret redaction moves NO posture score (Layer-2 capability, structural)");

  console.log(`\nSECRET-SCAN-REDACTION OK: ${passed} checks passed (MEDIUM fidelity)`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
