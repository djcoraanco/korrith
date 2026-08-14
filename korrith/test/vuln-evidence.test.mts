/*
 * Finding-detail S4 Stage 1 -- the vuln reader also-writes structured evidence. vuln-scan now
 * attaches a VulnEvidence payload (its already-computed ScaFinding facts) to each finding, for
 * vuln findings ONLY. Two invariants are forced to bite here:
 *   - the title/recommendation TEXT is byte-for-byte unchanged (so the S2/S3 text extractors,
 *     which are UNTOUCHED until S7, still parse vuln findings exactly as today); and
 *   - the evidence is a SUPERSET of what the extractors parse, with honest nulls (a finding
 *     with no fixed version carries fixedVersion: null, never a fabricated version).
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion.
 * Harness (pure): `npx tsx test/vuln-evidence.test.mts`.
 */
import { buildVulnFindingInputs, type ScaFinding } from "@/lib/agents/vuln-scan";
import type { VulnEvidence } from "@/lib/finding-evidence-schema";
import { findingRemediationSteps, findingWhyDetail } from "@/lib/finding-evidence";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const evOf = (inp: { evidence?: unknown }) => inp.evidence as unknown as VulnEvidence;

// A vuln WITH a fixed version, on KEV, reachable, with EPSS.
const WITH_FIX: ScaFinding = { id: "CVE-2021-23337", package: "lodash", version: "4.17.0", severity: "high", fixedVersion: "4.17.21", title: "command injection via template", url: null, cvss: 7.2, source: "npm-audit", reachability: "direct, imported", onKev: true, epss: { probability: 0.712, percentile: 0.85 } };
// A vuln with NO fixed version, not on KEV, reachability not assessed, no EPSS.
const NO_FIX: ScaFinding = { id: "CVE-2020-8203", package: "object-path", version: "0.11.4", severity: "medium", fixedVersion: null, title: "prototype pollution", url: null, cvss: 5.6, source: "trivy", onKev: false, epss: null };

// The EXACT text the reader produced before Stage 1 (byte-for-byte). If Stage 1 changed a
// single character of the text, these fail -- that is the safety invariant.
const EXPECT_TITLE_WITHFIX = "CVE-2021-23337: lodash 4.17.0 (command injection via template)";
const EXPECT_REC_WITHFIX = "lodash 4.17.0 is affected by CVE-2021-23337 (high). CVSS 7.2. Upgrade lodash to 4.17.21. Reachability context: direct, imported (is the package used, not whether the flaw is exploitable, which is a separate Layer 3 analysis). Exploitation context: on CISA KEV (exploited in the wild); EPSS 0.712 (85th percentile). Control mapping: NIST SP 800-53 SI-2 (flaw remediation), ISO 27001 A.8.8 (technical vulnerability management), CIS Control 7, SOC 2 CC7.1.";
const EXPECT_TITLE_NOFIX = "CVE-2020-8203: object-path 0.11.4 (prototype pollution)";
const EXPECT_REC_NOFIX = "object-path 0.11.4 is affected by CVE-2020-8203 (medium). CVSS 5.6. No fixed version is published yet; track CVE-2020-8203 and mitigate. Exploitation context: no EPSS data for this CVE. Control mapping: NIST SP 800-53 SI-2 (flaw remediation), ISO 27001 A.8.8 (technical vulnerability management), CIS Control 7, SOC 2 CC7.1.";

function main() {
  const [wf] = buildVulnFindingInputs([WITH_FIX], true);
  const [nf] = buildVulnFindingInputs([NO_FIX], true);

  // ===== 1. TEXT BYTE-FOR-BYTE UNCHANGED (the safety invariant) =====
  assert(wf.title === EXPECT_TITLE_WITHFIX, "1: title text is byte-for-byte unchanged (with-fix)");
  assert(wf.recommendation === EXPECT_REC_WITHFIX, "1b: recommendation text is byte-for-byte unchanged (with-fix)");
  assert(nf.title === EXPECT_TITLE_NOFIX, "1c: title text is byte-for-byte unchanged (no-fix)");
  assert(nf.recommendation === EXPECT_REC_NOFIX, "1d: recommendation text is byte-for-byte unchanged (no-fix)");

  // ===== 2. the UNTOUCHED S2/S3 text extractors still parse the produced text exactly as today =====
  const wfSteps = findingRemediationSteps({ sourceAgent: "vuln-scan", title: wf.title, recommendation: wf.recommendation })!;
  assert(wfSteps.some((s) => s === "Upgrade lodash from 4.17.0 to 4.17.21."), "2: the text extractor still recovers the upgrade step from the unchanged text");
  assert(wfSteps.some((s) => /CISA KEV/.test(s)) && /CISA KEV/.test(findingWhyDetail({ sourceAgent: "vuln-scan", title: wf.title, recommendation: wf.recommendation })), "2b: the text extractor still recovers KEV from the unchanged text");
  const nfSteps = findingRemediationSteps({ sourceAgent: "vuln-scan", title: nf.title, recommendation: nf.recommendation })!;
  assert(nfSteps.some((s) => /No fixed version is published/.test(s)) && nfSteps.every((s) => !/Upgrade \S+ from/.test(s)), "2c: the text extractor still recovers the honest no-fix step (no invented version)");

  // ===== 3. evidence carries the real ScaFinding facts =====
  const evWf = evOf(wf);
  assert(evWf.type === "vuln", "3: evidence is tagged type 'vuln' (the S7 discriminant)");
  assert(evWf.cve === "CVE-2021-23337" && evWf.package === "lodash" && evWf.version === "4.17.0" && evWf.fixedVersion === "4.17.21", "3b: evidence carries the real cve/package/version/fixedVersion");
  assert(evWf.cvss === 7.2 && evWf.onKev === true && evWf.reachability === "direct, imported" && evWf.source === "npm-audit", "3c: evidence carries the real cvss/onKev/reachability/source");
  assert(evWf.epss != null && evWf.epss.probability === 0.712 && evWf.epss.percentile === 0.85, "3d: evidence carries the full EPSS score (a superset of the probability the text badge shows)");

  // ===== 4. HONEST NULL -- no fixed version -> fixedVersion: null in evidence (never invented, never omitted) =====
  const evNf = evOf(nf);
  assert(evNf.fixedVersion === null, "4: no fixed version -> evidence.fixedVersion is null (honest, mirrors the text path; never a fake version)");
  assert("fixedVersion" in evNf, "4b: fixedVersion is present-as-null, not omitted (an explicit honest absence)");
  assert(evNf.reachability === null && evNf.epss === null && evNf.onKev === false, "4c: unassessed reachability/epss are null, onKev false (never invented)");

  // ===== 5. SUPERSET -- every fact the S2 vulnFacts() extractor parses is present in evidence =====
  for (const [label, ev] of [["with-fix", evWf], ["no-fix", evNf]] as const) {
    for (const k of ["cve", "package", "version", "fixedVersion", "onKev", "epss", "reachability"] as const) {
      assert(k in ev, `5: evidence (${label}) is a superset of the text parse: field '${k}' is present`);
    }
    assert("cvss" in ev && "source" in ev, `5b: evidence (${label}) also carries cvss + source the text does not surface (strict superset)`);
  }

  // ===== 6. no em/en dash in any evidence string value =====
  for (const ev of [evWf, evNf]) {
    for (const v of Object.values(ev)) if (typeof v === "string") assert(!/[—–]/.test(v), `6: no em/en dash in evidence value ${JSON.stringify(v)}`);
  }

  console.log(`\nVULN EVIDENCE (S4 S1) OK: ${passed} checks passed`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
