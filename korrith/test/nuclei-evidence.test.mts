/*
 * Finding-detail S4 Stage 4 -- the nuclei reader also-writes structured evidence. nuclei-scan
 * attaches a NucleiEvidence payload to each matched-template finding ONLY. Same invariants as
 * Stage 1/2/3:
 *   - each finding's title/recommendation TEXT is byte-for-byte unchanged (the S2/S3 extractors,
 *     untouched until S7, still parse it exactly as today); and
 *   - evidence is a SUPERSET of what the S2 nuclei extractor parses, with cve: null for a hit
 *     that has no version-matched CVE (honest, never invented).
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion.
 * Harness (pure): `npx tsx test/nuclei-evidence.test.mts`.
 */
import { buildNucleiFindingInputs, type NucleiHit } from "@/lib/agents/nuclei-scan";
import type { NucleiEvidence } from "@/lib/finding-evidence-schema";
import { findingRemediationSteps } from "@/lib/finding-evidence";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const evOf = (inp: { evidence?: unknown }) => inp.evidence as unknown as NucleiEvidence;
const steps = (inp: { title: string; recommendation: string }) => findingRemediationSteps({ sourceAgent: "nuclei-scan", title: inp.title, recommendation: inp.recommendation })!;

const HOST = "example.com";
// A hit with NO version-matched CVE (a plain exposure template).
const NO_CVE: NucleiHit = { id: "exposed-phpmyadmin", name: "exposed phpMyAdmin", severity: "high" };
// A hit WITH a version-matched CVE, plus its pre-computed KEV/EPSS badge.
const WITH_CVE: NucleiHit = { id: "exposed-wp-admin", name: "exposed WordPress admin panel", severity: "medium", cve: "CVE-2019-12922" };
const BADGES = { "CVE-2019-12922": "on CISA KEV (exploited in the wild)" };

// The EXACT pre-Stage-4 text (byte-for-byte), using the real PASSIVE_TEMPLATES remediation.
const T_NOCVE = "example.com passive scan: exposed phpMyAdmin [exposed-phpmyadmin]";
const R_NOCVE = "Remove public access to phpMyAdmin or place it behind a VPN; never expose database tooling to the internet. Then re-scan to confirm.";
const T_CVE = "example.com passive scan: exposed WordPress admin panel [exposed-wp-admin]";
const R_CVE = "Restrict /wp-admin to known IPs or behind a VPN, and enforce MFA on admin accounts. Tracked CVE CVE-2019-12922 (on CISA KEV (exploited in the wild)); prioritized through KEV + EPSS. Then re-scan to confirm.";

function main() {
  const [noCve] = buildNucleiFindingInputs(HOST, [NO_CVE], {});
  const [withCve] = buildNucleiFindingInputs(HOST, [WITH_CVE], BADGES);

  // ===== 1. TEXT BYTE-FOR-BYTE UNCHANGED =====
  assert(noCve.title === T_NOCVE, "1: no-CVE hit title byte-for-byte unchanged");
  assert(noCve.recommendation === R_NOCVE, "1b: no-CVE hit recommendation byte-for-byte unchanged");
  assert(withCve.title === T_CVE, "1c: CVE hit title byte-for-byte unchanged");
  assert(withCve.recommendation === R_CVE, "1d: CVE hit recommendation byte-for-byte unchanged (template remediation + tracked-CVE clause)");

  // ===== 2. the UNTOUCHED S2 nuclei extractor still parses templateId + name + cve identically =====
  const nc = steps(noCve);
  assert(nc.some((s) => s === "Remove or restrict the matched resource: exposed phpMyAdmin (exposed-phpmyadmin)."), "2: extractor recovers name + templateId from the unchanged no-CVE text");
  assert(nc.every((s) => !/Patch the affected software/.test(s)), "2b: no CVE in the text -> extractor renders no patch step");
  const wc = steps(withCve);
  assert(wc.some((s) => s === "Remove or restrict the matched resource: exposed WordPress admin panel (exposed-wp-admin).") && wc.some((s) => s === "Patch the affected software to close CVE-2019-12922."), "2c: extractor recovers name + templateId + the tracked CVE from the unchanged text");

  // ===== 3. evidence carries the real NucleiHit facts =====
  const evNc = evOf(noCve);
  assert(evNc.type === "nuclei" && evNc.templateId === "exposed-phpmyadmin" && evNc.name === "exposed phpMyAdmin" && evNc.severity === "high", "3: no-CVE evidence carries the real templateId/name/severity");
  const evWc = evOf(withCve);
  assert(evWc.templateId === "exposed-wp-admin" && evWc.name === "exposed WordPress admin panel" && evWc.cve === "CVE-2019-12922" && evWc.severity === "medium", "3b: CVE evidence carries the real templateId/name/cve/severity");

  // ===== 4. HONEST NULL -- a hit with no version-matched CVE carries cve: null (never invented) =====
  assert(evNc.cve === null, "4: a hit with no CVE -> evidence.cve is null (honest, never a fabricated CVE)");
  assert("cve" in evNc, "4b: cve is present-as-null, not omitted (an explicit honest absence)");

  // ===== 5. SUPERSET -- every fact the S2 nucleiFacts() extractor parses is present in evidence =====
  for (const [label, e] of [["no-cve", evNc], ["cve", evWc]] as const) {
    for (const k of ["templateId", "name", "cve"] as const) assert(k in e, `5: nuclei evidence (${label}) superset: field '${k}' present`);
    assert("severity" in e, `5b: nuclei evidence (${label}) also carries severity the text carries only via the finding row (strict superset)`);
  }

  // ===== 6. no findings from an empty hit set (no coverage finding to carry evidence); no dashes =====
  assert(buildNucleiFindingInputs(HOST, [], {}).length === 0, "6: an empty hit set produces no findings (no coverage finding exists in this reader)");
  for (const e of [evNc, evWc]) {
    for (const v of [e.templateId, e.name, e.cve ?? "", e.severity]) assert(!/[—–]/.test(v), `6b: no em/en dash in nuclei evidence value ${JSON.stringify(v)}`);
  }

  console.log(`\nNUCLEI EVIDENCE (S4 S4) OK: ${passed} checks passed`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
