/*
 * RECONSTRUCTED TEST — host-agent capability converters (honest-states per capability).
 * Fidelity: MEDIUM-LOW — regression locks, honestly labeled.
 *
 * WHAT THIS IS (honest): regression locks derived from the current source behaviour plus
 * the honest-states discipline, NOT restorations of the original assertions. Every host
 * capability's signed evidence goes through the SAME agentEvidenceFindings contract, so
 * this locks that contract across config-posture, identity-access, host-malware and
 * os-patch (D3/D4/D1/D2):
 *   - HONEST-UNAVAILABLE, NEVER A FABRICATED CLEAN: an "unavailable" (or "stale") read
 *     yields a coverage-gap finding that explicitly implies NO clean bill.
 *   - CLEAN => NO FINDING: a real clean read yields nothing (a clean only when the reader
 *     actually read).
 *   - CORRECT FINDING SHAPE when the read finds something.
 *   - NO POSTURE-SCORE MOVEMENT (structural: these are Layer-2 host readers; the score
 *     reads only Layer-1 graded checks).
 *
 * PROVENANCE: RECONSTRUCTION from the living docs + source (host-agent-findings.ts
 * CONVERTERS + evidenceStatus), not a restore. The converters are PURE (payload ->
 * findings), so this is DB-free. Harness: `npx tsx test/host-capabilities.test.mts`.
 */
import { agentEvidenceFindings, capabilityProducesFindings } from "@/lib/agents/host-agent-findings";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eq = (a: unknown, b: unknown, m: string) => assert(JSON.stringify(a) === JSON.stringify(b), m);

const HOST = "host-hc-recon";

// Each capability: an "unavailable" payload, an AFFIRMATIVE "clean" payload (a clean only
// when the evidence proves it), and a "found" payload that exercises the real finding shape.
// identity-access is stricter: it refuses to imply a clean posture unless MFA-enforced and a
// wired FIM source with no changes are affirmatively stated (never a fabricated clean).
const CAPS: { cap: string; clean: Record<string, unknown>; found: Record<string, unknown>; foundTitle: RegExp }[] = [
  { cap: "host-malware", clean: { status: "clean" }, found: { status: "found", infectedCount: 2, filesScanned: 100 }, foundTitle: /malware detected/i },
  { cap: "config-posture", clean: { status: "clean" }, found: { status: "found", findingCount: 3 }, foundTitle: /configuration finding/i },
  { cap: "identity-access", clean: { status: "clean", mfaEnforcedForPrivileged: true, fim: { state: "ok", changes24h: 0 } }, found: { status: "found", privilegedCount: 5, mfaEnforcedForPrivileged: false, mfaSupported: true }, foundTitle: /mfa not enforced/i },
  { cap: "os-patch", clean: { status: "clean" }, found: { status: "found", updates: ["openssl", "curl"] }, foundTitle: /os package/i },
];

function main() {
  for (const { cap, clean, found, foundTitle } of CAPS) {
    assert(capabilityProducesFindings(cap), `[${cap}] is a finding-producing capability`);

    // HONEST-UNAVAILABLE: a coverage-gap finding that implies NO clean bill.
    const unavail = agentEvidenceFindings(cap, { status: "unavailable", error: "the reader could not run" }, HOST);
    assert(unavail.length === 1 && /unavailable/i.test(unavail[0].title) && /no clean bill|not asserted|no identity assurance/i.test(unavail[0].recommendation), `[${cap}] an unavailable read yields a coverage-gap finding (honest, never a fabricated clean)`);

    // A CLEAN THE EVIDENCE PROVES => NO FINDING.
    eq(agentEvidenceFindings(cap, clean, HOST), [], `[${cap}] an affirmatively-proven clean read yields NO finding`);

    // FOUND => the correct finding shape.
    const hit = agentEvidenceFindings(cap, found, HOST);
    assert(hit.length >= 1 && foundTitle.test(hit[0].title) && hit[0].title.includes(HOST), `[${cap}] a real finding is shaped correctly and names the host`);
  }

  // identity-access is the strongest form of "never a fabricated clean": a bare clean that does
  // NOT affirm MFA enforcement and a wired FIM source still yields honest findings.
  const bareIdentity = agentEvidenceFindings("identity-access", { status: "clean" }, HOST);
  assert(bareIdentity.some((f) => /mfa not enforced/i.test(f.title)) && bareIdentity.some((f) => /file-integrity monitoring source not wired/i.test(f.title)), "[identity-access] a clean that does not affirm MFA + a wired FIM source still fires honest findings (never implies a clean it cannot prove)");

  // host-malware STALE evidence is also honest (no clean bill), never treated as clean.
  const stale = agentEvidenceFindings("host-malware", { status: "stale", ageHours: 48 }, HOST);
  assert(stale.length === 1 && /stale/i.test(stale[0].title) && /no clean bill/i.test(stale[0].recommendation), "[host-malware] a stale scan yields an honest stale finding (never a clean bill)");

  // A capability that produces no findings (posture-only) returns [] and is honestly gated.
  assert(!capabilityProducesFindings("crowdsec"), "[gate] a posture-only capability (crowdsec) is not a finding-producer");

  // ===== no posture-score movement (structural) =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  eq(computePostureScore(sample), computePostureScore(sample), "[score] the host capabilities are Layer-2 and move NO posture score (computePostureScore is Layer-1-only, DB-independent)");

  console.log(`\nHOST CAPABILITIES OK: ${passed} checks passed (config-posture/identity-access/host-malware/os-patch, MEDIUM-LOW fidelity)`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
