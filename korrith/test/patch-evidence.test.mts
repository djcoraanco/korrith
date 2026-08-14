/*
 * Finding-detail S4 Stage 2 -- the patch reader also-writes structured evidence. os-patch now
 * attaches a PatchEvidence payload (its already-computed OsPatchResult facts) to the "found"
 * patch finding ONLY. Same invariants as Stage 1:
 *   - the title/recommendation TEXT is byte-for-byte unchanged (the S2/S3 extractors, untouched
 *     until S7, still parse it exactly as today); and
 *   - evidence is a SUPERSET of what the S2 patch extractor parses, with the REAL osFamily
 *     (null when undetected), never the text's "OS" display fallback.
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion.
 * Harness (pure): `npx tsx test/patch-evidence.test.mts`.
 */
import { buildOsPatchFindingInputs, type OsPatchResult } from "@/lib/agents/os-patch";
import type { PatchEvidence } from "@/lib/finding-evidence-schema";
import { findingRemediationSteps } from "@/lib/finding-evidence";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const evOf = (inp: { evidence?: unknown }) => inp.evidence as unknown as PatchEvidence;

const UPDATES = [
  { name: "openssl", installed: "3.0.11", fixed: "3.0.13" },
  { name: "curl", installed: "8.4.0", fixed: "8.5.0" },
  { name: "libc6", installed: "2.36", fixed: "2.36-9" },
  { name: "tar", installed: "1.34", fixed: "1.35" },
  { name: "zlib1g", installed: "1.2.13", fixed: "1.2.13-1" },
];
const FOUND: OsPatchResult = { status: "found", osFamily: "debian 12", totalOsPackages: 214, updates: UPDATES, readOsLayer: true, error: null };
// A "found" result where the OS family could NOT be detected -> the text uses the "OS" fallback,
// but the fact is honestly null.
const FOUND_NO_FAMILY: OsPatchResult = { status: "found", osFamily: null, totalOsPackages: 100, updates: UPDATES.slice(0, 2), readOsLayer: true, error: null };
const UNAVAILABLE: OsPatchResult = { status: "unavailable", osFamily: null, totalOsPackages: 0, updates: [], readOsLayer: false, error: "Trivy not installed" };

const EXPECT_TITLE = "5 OS packages have available security updates";
const EXPECT_REC = "5 of 214 OS packages in the deployed debian 12 image have a published security update available: openssl, curl, libc6, tar, zlib1g. Apply the OS security updates or rebuild from an updated base image, then re-scan. This is patch posture (the package update status); the specific CVEs are owned by vuln-scan and not duplicated here. Control mapping: CIS Control 7 (Continuous Vulnerability Management), NIST SP 800-53 SI-2 (Flaw Remediation), ISO 27001 A.8.8.";

function main() {
  const [found] = buildOsPatchFindingInputs(FOUND);
  const [noFam] = buildOsPatchFindingInputs(FOUND_NO_FAMILY);
  const [unavail] = buildOsPatchFindingInputs(UNAVAILABLE);

  // ===== 1. TEXT BYTE-FOR-BYTE UNCHANGED =====
  assert(found.title === EXPECT_TITLE, "1: title text is byte-for-byte unchanged");
  assert(found.recommendation === EXPECT_REC, "1b: recommendation text is byte-for-byte unchanged");
  assert(noFam.recommendation.includes("in the deployed OS image have a published"), "1c: the osFamily 'OS' fallback still renders in the text exactly as today");

  // ===== 2. the UNTOUCHED S2 patch extractor still parses updateCount + osFamily from the text =====
  const steps = findingRemediationSteps({ sourceAgent: "os-patch", title: found.title, recommendation: found.recommendation })!;
  assert(steps.some((s) => s === "Apply the 5 available debian 12 security updates, or rebuild from an updated base image."), "2: the text extractor still recovers updateCount + osFamily identically from the unchanged text");

  // ===== 3. evidence carries the real OsPatchResult facts =====
  const ev = evOf(found);
  assert(ev.type === "patch", "3: evidence is tagged type 'patch' (the S7 discriminant)");
  assert(ev.osFamily === "debian 12" && ev.updateCount === 5 && ev.totalOsPackages === 214, "3b: evidence carries the real osFamily / updateCount / totalOsPackages");
  assert(ev.updates.length === 5 && ev.updates[0].name === "openssl" && ev.updates[0].installed === "3.0.11" && ev.updates[0].fixed === "3.0.13", "3c: evidence carries the FULL per-package update list (name/installed/fixed), not just the 12 the text names");

  // ===== 4. HONEST osFamily fallback -- evidence carries the REAL null, not the text's "OS" placeholder =====
  const evNoFam = evOf(noFam);
  assert(evNoFam.osFamily === null, "4: undetected OS family -> evidence.osFamily is null (the real value), never the 'OS' text fallback");
  assert(evNoFam.updateCount === 2 && evNoFam.type === "patch", "4b: the no-family finding still carries its real update facts");

  // ===== 5. SUPERSET -- every fact the S2 patchFacts() extractor parses is present in evidence =====
  for (const [label, e] of [["found", ev], ["no-family", evNoFam]] as const) {
    assert("updateCount" in e && "osFamily" in e, `5: evidence (${label}) is a superset of the text parse (updateCount + osFamily present)`);
    assert("updates" in e && "totalOsPackages" in e, `5b: evidence (${label}) also carries the update list + total the text does not fully surface (strict superset)`);
  }

  // ===== 6. the "unavailable" finding carries NO evidence (text fallback; updateCount 0 would misread) =====
  assert(unavail.title === "OS patch posture unavailable", "6: the unavailable finding text is unchanged");
  assert(unavail.evidence === undefined, "6b: the unavailable finding carries NO structured evidence (it is an availability finding, not a patch-facts finding)");

  // ===== 7. no em/en dash in any evidence string value =====
  for (const e of [ev, evNoFam]) {
    const strings = [e.osFamily, ...e.updates.flatMap((u) => [u.name, u.installed, u.fixed])].filter((x): x is string => typeof x === "string");
    for (const s of strings) assert(!/[—–]/.test(s), `7: no em/en dash in evidence value ${JSON.stringify(s)}`);
  }

  console.log(`\nPATCH EVIDENCE (S4 S2) OK: ${passed} checks passed`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
