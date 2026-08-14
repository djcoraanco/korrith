/*
 * Finding-detail S4 Stage 3 -- the cms reader also-writes structured evidence. cms-scan attaches
 * a CmsEvidence payload to each cms-facts finding shape (core-outdated, component-with-CVEs,
 * component-outdated) ONLY. Same invariants as Stage 1/2:
 *   - each shape's title/recommendation TEXT is byte-for-byte unchanged (the S2/S3 extractors,
 *     untouched until S7, still parse it exactly as today); and
 *   - evidence is a SUPERSET of what the S2 cms extractor parses, with honest-empty cves: []
 *     for a finding with no CVEs (never invented).
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion.
 * Harness (pure): `npx tsx test/cms-evidence.test.mts`.
 */
import { buildCmsFindingInputs, type CmsSiteResult, type CmsComponent } from "@/lib/agents/cms-scan";
import type { CmsEvidence } from "@/lib/finding-evidence-schema";
import { findingRemediationSteps } from "@/lib/finding-evidence";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const evOf = (inp: { evidence?: unknown }) => inp.evidence as unknown as CmsEvidence;
const steps = (inp: { title: string; recommendation: string }) => findingRemediationSteps({ sourceAgent: "cms-scan", title: inp.title, recommendation: inp.recommendation })!;

const base: CmsSiteResult = { siteId: "s1", domain: "example.com", status: "detected", cms: "wordpress", coreVersion: null, coreLatest: null, coreOutdated: false, components: [], partial: false, vulnDbAvailable: true, vulnDbStatus: "fresh", vulnDbAsOf: null, error: null };
const mk = (over: Partial<CmsSiteResult>): CmsSiteResult => ({ ...base, ...over });
const comp = (over: Partial<CmsComponent>): CmsComponent => ({ kind: "plugin", slug: "x", version: null, latest: null, outdated: false, cves: [], ...over });

// The EXACT pre-Stage-3 text for each shape (byte-for-byte).
const T_CORE = "WordPress core outdated on example.com (6.4, latest 6.6)";
const R_CORE = "The WordPress core on example.com is version 6.4; the upstream latest is 6.6. Update the core to the latest release. This is an outside-in version comparison, a partial view; the full inventory arrives with the host agent. Control mapping: CIS Control 7 (Continuous Vulnerability Management), NIST SP 800-53 SI-2, ISO 27001 A.8.8.";
const T_OUT = "plugin contact-form-7 outdated on example.com (5.7.1, latest 5.9.8)";
const R_OUT = "The plugin contact-form-7 on example.com is version 5.7.1; the upstream latest is 5.9.8. Update it and re-scan. Outside-in and partial. Control mapping: CIS Control 7, NIST SP 800-53 SI-2.";
const T_CVE = "plugin wpforms 1.8.0 has known vulnerabilities on example.com";
const R_CVE = "The plugin wpforms 1.8.0 on example.com has known vulnerabilities: CVE-2024-1111, CVE-2024-2222. Update wpforms to 1.8.9, then re-scan. Outside-in and partial. Control mapping: CIS Control 7, NIST SP 800-53 SI-2.";

function main() {
  // ===== shape 1: core-outdated =====
  const [core] = buildCmsFindingInputs(mk({ coreOutdated: true, coreVersion: "6.4", coreLatest: "6.6" }));
  assert(core.title === T_CORE, "1: core-outdated title byte-for-byte unchanged");
  assert(core.recommendation === R_CORE, "1b: core-outdated recommendation byte-for-byte unchanged");
  assert(steps(core).some((s) => s === "Update WordPress core from 6.4 to 6.6."), "1c: the S2 extractor still parses the core finding identically from the unchanged text");
  const evCore = evOf(core);
  assert(evCore.type === "cms" && evCore.kind === "core", "1d: core finding writes kind 'core' (the correct shape)");
  assert(evCore.version === "6.4" && evCore.latest === "6.6" && evCore.outdated === true, "1e: core evidence carries the real version/latest/outdated");
  assert(Array.isArray(evCore.cves) && evCore.cves.length === 0, "1f: core-outdated evidence carries cves: [] (an outdated finding asserts no CVEs; honest-empty)");

  // ===== shape 2: component-outdated (no CVEs) =====
  const [out] = buildCmsFindingInputs(mk({ components: [comp({ kind: "plugin", slug: "contact-form-7", version: "5.7.1", latest: "5.9.8", outdated: true, cves: [] })] }));
  assert(out.title === T_OUT, "2: component-outdated title byte-for-byte unchanged");
  assert(out.recommendation === R_OUT, "2b: component-outdated recommendation byte-for-byte unchanged");
  assert(steps(out).some((s) => s === "Update plugin contact-form-7 from 5.7.1 to 5.9.8."), "2c: the S2 extractor still parses the component-outdated finding identically");
  const evOut = evOf(out);
  assert(evOut.kind === "plugin" && evOut.slug === "contact-form-7" && evOut.version === "5.7.1" && evOut.latest === "5.9.8", "2d: component-outdated evidence carries the real kind/slug/version/latest");
  assert(Array.isArray(evOut.cves) && evOut.cves.length === 0, "2e: a component with no CVEs carries cves: [] (honest-empty, never invented)");

  // ===== shape 3: component-with-CVEs =====
  const [cve] = buildCmsFindingInputs(mk({ components: [comp({ kind: "plugin", slug: "wpforms", version: "1.8.0", latest: "1.8.9", outdated: true, cves: ["CVE-2024-1111", "CVE-2024-2222"] })] }));
  assert(cve.title === T_CVE, "3: component-with-CVEs title byte-for-byte unchanged");
  assert(cve.recommendation === R_CVE, "3b: component-with-CVEs recommendation byte-for-byte unchanged");
  const cveSteps = steps(cve);
  assert(cveSteps.some((s) => s === "Update plugin wpforms to 1.8.9.") && cveSteps.some((s) => s === "This closes the known CVEs: CVE-2024-1111, CVE-2024-2222."), "3c: the S2 extractor still parses the CVE finding identically (update + closes-CVEs)");
  const evCve = evOf(cve);
  assert(evCve.kind === "plugin" && evCve.slug === "wpforms" && evCve.version === "1.8.0", "3d: CVE finding evidence carries the real component facts");
  assert(evCve.cves.length === 2 && evCve.cves[0] === "CVE-2024-1111" && evCve.cves[1] === "CVE-2024-2222", "3e: evidence carries the FULL CVE list (the text names only the first few) -- a superset");

  // ===== 4. SUPERSET -- every fact the S2 cmsFacts() extractor parses is present in each evidence =====
  for (const [label, e] of [["core", evCore], ["outdated", evOut], ["cve", evCve]] as const) {
    for (const k of ["kind", "slug", "version", "latest", "cves"] as const) assert(k in e, `4: cms evidence (${label}) superset: field '${k}' present`);
    assert("outdated" in e, `4b: cms evidence (${label}) also carries 'outdated' the text does not state as a field (strict superset)`);
  }

  // ===== 5. availability/coverage findings carry NO evidence (text fallback) =====
  const [unavail] = buildCmsFindingInputs(mk({ status: "unavailable", error: "site unreachable" }));
  assert(unavail.title === "CMS scan unavailable for example.com" && unavail.evidence === undefined, "5: the scan-unavailable finding carries NO structured evidence");
  const stale = buildCmsFindingInputs(mk({ vulnDbStatus: "stale", vulnDbAsOf: new Date("2026-06-01T00:00:00Z") })).find((i) => i.title.startsWith("Known-vulnerability data is stale"))!;
  assert(stale.evidence === undefined, "5b: the stale-vuln-DB coverage finding carries NO structured evidence (not a cms-facts finding)");

  // ===== 6. a fully-current detected site raises no finding; no em/en dash in evidence values =====
  assert(buildCmsFindingInputs(mk({ components: [comp({ outdated: false })] })).length === 0, "6: a fully-current detected site raises no cms finding (never a fake clean)");
  for (const e of [evCore, evOut, evCve]) {
    for (const v of [e.slug, e.version ?? "", e.latest ?? "", ...e.cves]) assert(!/[—–]/.test(v), `6b: no em/en dash in cms evidence value ${JSON.stringify(v)}`);
  }

  console.log(`\nCMS EVIDENCE (S4 S3) OK: ${passed} checks passed`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
