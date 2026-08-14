/*
 * Finding-detail S4 Stage 7 -- the extractor dual-path PARITY test (the keystone). For a finding of
 * each type, render it BOTH ways -- text-only (evidence absent, the old path) and with structured
 * evidence (the new path) -- and assert:
 *   1. PARITY: for the parity types the structured render EQUALS the text render (switching a finding
 *      to structured changes NOTHING visible).
 *   2. PERMITTED ASYMMETRY (enumerated, real recoveries only): supply-chain drift -> structured
 *      renders the FULL added list the text regex truncates; exposed -> structured adds the
 *      product/version/EOL/CVE steps the one-line text discards. These are the ONLY extras.
 *   3. FALLBACK: an absent or unrecognized evidence -> the text path, byte-identical.
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion.
 * Harness (pure): `npx tsx test/finding-evidence-parity.test.mts`.
 */
import { findingWhyDetail, findingRemediationSteps, type FindingLike } from "@/lib/finding-evidence";
import { buildVulnFindingInputs, type ScaFinding } from "@/lib/agents/vuln-scan";
import { buildOsPatchFindingInputs, type OsPatchResult } from "@/lib/agents/os-patch";
import { buildCmsFindingInputs, type CmsSiteResult, type CmsComponent } from "@/lib/agents/cms-scan";
import { buildNucleiFindingInputs, type NucleiHit } from "@/lib/agents/nuclei-scan";
import { buildSupplyChainFindingInputs } from "@/lib/agents/supply-chain";
import { buildExposedServiceInsight } from "@/lib/agents/site-posture";
import type { ExposedServiceAssessment } from "@/lib/agents/exposed-service";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };
const eqSteps = (a: string[] | null, b: string[] | null) => JSON.stringify(a) === JSON.stringify(b);

type Built = { title: string; severity: unknown; recommendation: string; evidence?: unknown };
const textOnly = (sa: string, b: Built): FindingLike => ({ sourceAgent: sa, title: b.title, recommendation: b.recommendation });
const structured = (sa: string, b: Built): FindingLike => ({ sourceAgent: sa, title: b.title, recommendation: b.recommendation, evidence: b.evidence });
const render = (f: FindingLike) => ({ why: findingWhyDetail(f), steps: findingRemediationSteps(f) });

// Assert full parity (why + steps byte-identical) between the text and structured renders.
function parity(sa: string, b: Built, label: string) {
  const t = render(textOnly(sa, b));
  const s = render(structured(sa, b));
  assert(t.why === s.why, `PARITY ${label}: WHY identical (text vs structured)`);
  assert(eqSteps(t.steps, s.steps), `PARITY ${label}: steps identical (text vs structured)`);
  assert(b.evidence != null, `PARITY ${label}: the finding actually carried evidence (the structured path was exercised)`);
}

function main() {
  // ================= PARITY TYPES =================
  // vuln (with fix + KEV + reachability + EPSS) and (no fix)
  const VF: ScaFinding = { id: "CVE-2021-23337", package: "lodash", version: "4.17.0", severity: "high", fixedVersion: "4.17.21", title: "command injection", url: null, cvss: 7.2, source: "npm-audit", reachability: "direct, imported", onKev: true, epss: { probability: 0.712, percentile: 0.85 } };
  const VN: ScaFinding = { id: "CVE-2020-8203", package: "object-path", version: "0.11.4", severity: "medium", fixedVersion: null, title: "prototype pollution", url: null, cvss: 5.6, source: "trivy", onKev: false, epss: null };
  parity("vuln-scan", buildVulnFindingInputs([VF], true)[0], "vuln(with-fix,KEV)");
  parity("vuln-scan", buildVulnFindingInputs([VN], true)[0], "vuln(no-fix)");

  // patch
  const PATCH: OsPatchResult = { status: "found", osFamily: "debian 12", totalOsPackages: 214, updates: [{ name: "openssl", installed: "3.0.11", fixed: "3.0.13" }, { name: "curl", installed: "8.4.0", fixed: "8.5.0" }], readOsLayer: true, error: null };
  parity("os-patch", buildOsPatchFindingInputs(PATCH)[0], "patch");
  // patch with no detected OS family (text "OS" fallback vs evidence null -> render identical)
  parity("os-patch", buildOsPatchFindingInputs({ ...PATCH, osFamily: null })[0], "patch(no-osFamily)");

  // cms: all three shapes (component-with-CVEs is parity too, via the version-drop mirror)
  const base: CmsSiteResult = { siteId: "s", domain: "example.com", status: "detected", cms: "wordpress", coreVersion: null, coreLatest: null, coreOutdated: false, components: [], partial: false, vulnDbAvailable: true, vulnDbStatus: "fresh", vulnDbAsOf: null, error: null };
  const comp = (o: Partial<CmsComponent>): CmsComponent => ({ kind: "plugin", slug: "x", version: null, latest: null, outdated: false, cves: [], ...o });
  parity("cms-scan", buildCmsFindingInputs({ ...base, coreOutdated: true, coreVersion: "6.4", coreLatest: "6.6" })[0], "cms(core-outdated)");
  parity("cms-scan", buildCmsFindingInputs({ ...base, components: [comp({ slug: "contact-form-7", version: "5.7.1", latest: "5.9.8", outdated: true })] })[0], "cms(component-outdated)");
  parity("cms-scan", buildCmsFindingInputs({ ...base, components: [comp({ slug: "wpforms", version: "1.8.0", latest: "1.8.9", outdated: true, cves: ["CVE-2024-1111", "CVE-2024-2222"] })] })[0], "cms(component-with-CVEs)");

  // nuclei (no cve + with cve)
  parity("nuclei-scan", buildNucleiFindingInputs("example.com", [{ id: "exposed-phpmyadmin", name: "exposed phpMyAdmin", severity: "high" }], {})[0], "nuclei(no-cve)");
  parity("nuclei-scan", buildNucleiFindingInputs("example.com", [{ id: "exposed-wp-admin", name: "exposed WordPress admin panel", severity: "medium", cve: "CVE-2019-12922" }], { "CVE-2019-12922": "on CISA KEV" })[0], "nuclei(with-cve)");

  // supply-chain known-bad + missing-sri (parity); drift is the ASYMMETRY case below
  parity("supply-chain", buildSupplyChainFindingInputs("shop.example.com", { status: "detected", knownBad: [{ src: "s1", origin: "evil.tld" }, { src: "s2", origin: "bad.tld" }] })[0], "supplychain(known-bad)");
  parity("supply-chain", buildSupplyChainFindingInputs("shop.example.com", { status: "detected", missingSri: [{ src: "a", origin: "cdn.a.tld" }, { src: "b", origin: "cdn.b.tld" }] })[0], "supplychain(missing-sri)");

  // ================= PERMITTED ASYMMETRY (enumerated) =================
  // (A) supply-chain drift: structured renders the FULL added list; the text regex truncates dotted URLs.
  const dr = buildSupplyChainFindingInputs("shop.example.com", { status: "detected", drift: { added: ["https://a.tld/x.js", "https://b.tld/y.js"], removed: [] } })[0];
  const drT = render(textOnly("supply-chain", dr));
  const drS = render(structured("supply-chain", dr));
  assert(drT.why === drS.why, "ASYMMETRY drift: WHY is parity (count only, not the URL list)");
  assert(drT.steps!.length === drS.steps!.length, "ASYMMETRY drift: same number of steps");
  const drReviewT = drT.steps!.find((s) => s.startsWith("Review the newly added"))!;
  const drReviewS = drS.steps!.find((s) => s.startsWith("Review the newly added"))!;
  assert(drReviewS.includes("https://a.tld/x.js") && drReviewS.includes("https://b.tld/y.js"), "ASYMMETRY drift: structured recovers the FULL added URL list");
  assert(!drReviewT.includes("https://b.tld/y.js"), "ASYMMETRY drift: the text path truncates the dotted URL (the known extractor quirk the recovery fixes)");
  assert(drS.steps!.filter((s) => !drT.steps!.includes(s)).every((s) => s.startsWith("Review the newly added")), "ASYMMETRY drift: the ONLY divergent step is the recovered Review step (nothing else differs)");

  // (B) exposed: structured adds the product/version/EOL/CVE steps the one-liner discards.
  const MYSQL: ExposedServiceAssessment = { port: 3306, service: "mysql", risk: "high", product: "mysql", version: "5.7.20", versionDisclosed: true, fingerprintSource: "handshake", eol: { kind: "eol", reason: null, eolDate: "2020-10-21", latestCycle: "8.0" }, cves: [{ id: "CVE-2021-1111", severity: "high", onKev: true, epss: { probability: 0.5, percentile: 0.9 }, badge: "on CISA KEV" }], cveState: "found", cveReason: null, credentialPosture: "not-assessed-authorization-required" };
  const SSH: ExposedServiceAssessment = { port: 22, service: "ssh", risk: "low", product: null, version: null, versionDisclosed: false, fingerprintSource: "no banner", eol: { kind: "not-assessed", reason: "version not disclosed", eolDate: null, latestCycle: null }, cves: [], cveState: "not-applicable", cveReason: "no version", credentialPosture: "not-assessed-authorization-required" };
  const ex = buildExposedServiceInsight("example.com", [{ service: "mysql", port: 3306, risk: "high" }, { service: "ssh", port: 22, risk: "low" }], [MYSQL, SSH])!;
  const exT = render(textOnly("site-posture", ex));
  const exS = render(structured("site-posture", ex));
  // S8: the exposed WHY is now ENRICHED on the structured path (the text WHY is the parity base).
  assert(exT.why === "mysql (port 3306), ssh (port 22) are reachable from the public internet. ", "S8 exposed: the TEXT-path WHY is the unchanged parity base (services + ports only)");
  assert(exS.why.startsWith(exT.why) && exS.why.length > exT.why.length, "S8 exposed: the structured WHY = the parity base + appended enrichment (superset, base preserved)");
  assert(exS.why.includes("mysql 5.7.20 is exposed. "), "S8 exposed: enriched WHY states the real product + version");
  assert(exS.why.includes("It is end-of-life (since 2020-10-21), so it no longer receives security patches. "), "S8 exposed: enriched WHY states the real EOL date (factual, not alarmist)");
  assert(exS.why.includes("Known CVEs affect it: CVE-2021-1111. ") && exS.why.includes("One or more are actively exploited (CISA KEV). "), "S8 exposed: enriched WHY states the real CVE + the KEV fact");
  const enrichment = exS.why.slice(exT.why.length);
  assert(!enrichment.includes("ssh"), "S8 exposed: the appended enrichment mentions only the assessed service; the sparse ssh service (all nulls) adds NO clause (honest gating)");
  assert(exT.steps!.every((s) => exS.steps!.includes(s)), "ASYMMETRY exposed: every text step is present in the structured render (superset)");
  const extras = exS.steps!.filter((s) => !exT.steps!.includes(s));
  assert(extras.length === 2, "ASYMMETRY exposed: exactly two recovered extra steps (the EOL step and the CVE step)");
  assert(extras.some((s) => s === "Upgrade mysql 5.7.20 (end of life since 2020-10-21) to a supported release."), "ASYMMETRY exposed: the recovered EOL step uses the real product/version/eolDate from evidence");
  assert(extras.some((s) => s === "Patch mysql to close the known CVE: CVE-2021-1111."), "ASYMMETRY exposed: the recovered CVE step uses the real CVE id from evidence");
  // The recovered facts are REAL and ABSENT from the text (never invented).
  for (const f of ["5.7.20", "2020-10-21", "CVE-2021-1111"]) assert(!ex.title.includes(f) && !ex.recommendation.includes(f), `ASYMMETRY exposed: recovered fact '${f}' is absent from the text (a real recovery, not invented)`);
  // The sparse ssh service (no product/version/eol/cves) recovers NOTHING (honest-null gating).
  assert(!extras.some((s) => /ssh/.test(s)), "ASYMMETRY exposed: the sparse ssh service (all nulls) adds no recovered step (honest gating)");

  // S8 steps-unchanged guarantee: S8 only touches the WHY; the exposed STEPS are exactly the S7 output.
  assert(eqSteps(exS.steps, [
    "Restrict mysql on port 3306 to a private network or VPN.",
    "Restrict ssh on port 22 to a private network or VPN.",
    "Upgrade mysql 5.7.20 (end of life since 2020-10-21) to a supported release.",
    "Patch mysql to close the known CVE: CVE-2021-1111.",
    "Confirm a firewall rule limits access.",
    "Re-scan to verify the port is closed.",
  ]), "S8 exposed: the remediation STEPS are unchanged from S7 (S8 only enriches the WHY)");

  // S8 clause-gating: product but NO eol/cves -> only the product clause.
  const PG: ExposedServiceAssessment = { port: 5432, service: "postgres", risk: "high", product: "postgresql", version: "12.1", versionDisclosed: true, fingerprintSource: "banner", eol: { kind: "not-assessed", reason: "not looked up", eolDate: null, latestCycle: null }, cves: [], cveState: "clean", cveReason: null, credentialPosture: "not-assessed-authorization-required" };
  const pgWhy = findingWhyDetail(structured("site-posture", buildExposedServiceInsight("example.com", [{ service: "postgres", port: 5432, risk: "high" }], [PG])!));
  assert(pgWhy.includes("postgresql 12.1 is exposed. "), "S8 gating: product+version present -> the product clause renders");
  assert(!pgWhy.includes("end-of-life") && !pgWhy.includes("Known CVEs affect it"), "S8 gating: no EOL date and no CVEs -> those clauses are omitted (never invented)");

  // S8 clause-gating: a CVE that is NOT on KEV -> the CVE clause but NO KEV clause.
  const NK: ExposedServiceAssessment = { port: 3306, service: "mysql", risk: "high", product: "mysql", version: "8.0", versionDisclosed: true, fingerprintSource: "handshake", eol: { kind: "current", reason: null, eolDate: null, latestCycle: "8.0" }, cves: [{ id: "CVE-2022-2222", severity: "medium", onKev: false, epss: null, badge: "" }], cveState: "found", cveReason: null, credentialPosture: "not-assessed-authorization-required" };
  const nkWhy = findingWhyDetail(structured("site-posture", buildExposedServiceInsight("example.com", [{ service: "mysql", port: 3306, risk: "high" }], [NK])!));
  assert(nkWhy.includes("Known CVEs affect it: CVE-2022-2222. "), "S8 gating: onKev false -> the CVE clause still renders");
  assert(!nkWhy.includes("CISA KEV"), "S8 gating: onKev false -> NO KEV clause (the fact is not asserted)");

  // ================= FALLBACK =================
  // 3. null evidence renders byte-identically to the text path (the safety guarantee for old findings).
  const vf = buildVulnFindingInputs([VF], true)[0];
  const nullEv = render({ sourceAgent: "vuln-scan", title: vf.title, recommendation: vf.recommendation, evidence: null });
  const noEvField = render({ sourceAgent: "vuln-scan", title: vf.title, recommendation: vf.recommendation });
  assert(nullEv.why === noEvField.why && eqSteps(nullEv.steps, noEvField.steps), "3: null evidence renders exactly like a finding with no evidence field (text path)");
  assert(nullEv.why === render(textOnly("vuln-scan", vf)).why, "3b: and that text render is unchanged from today");

  // 4. an unrecognized / malformed evidence -> falls back to text (never throws, never garbage).
  const bogus1 = render({ sourceAgent: "vuln-scan", title: vf.title, recommendation: vf.recommendation, evidence: { type: "not-a-real-type", foo: 1 } });
  const bogus2 = render({ sourceAgent: "vuln-scan", title: vf.title, recommendation: vf.recommendation, evidence: "a string, not an object" });
  const bogus3 = render({ sourceAgent: "vuln-scan", title: vf.title, recommendation: vf.recommendation, evidence: 42 });
  for (const [i, b] of [bogus1, bogus2, bogus3].entries()) {
    assert(b.why === noEvField.why && eqSteps(b.steps, noEvField.steps), `4.${i + 1}: unrecognized/malformed evidence falls back to the text path unchanged`);
  }

  // 5. no undefined/null/NaN token and no em/en dash in any structured render.
  const allStructured = [render(structured("vuln-scan", buildVulnFindingInputs([VF], true)[0])), exS, drS];
  for (const r of allStructured) {
    const strings = [r.why, ...(r.steps ?? [])];
    for (const s of strings) {
      assert(!/\b(undefined|null|NaN)\b/.test(s), `5: no undefined/null/NaN in structured render: ${JSON.stringify(s.slice(0, 60))}`);
      assert(!/[—–]/.test(s), `5b: no em/en dash in structured render: ${JSON.stringify(s.slice(0, 60))}`);
    }
  }

  console.log(`\nFINDING-EVIDENCE PARITY (S4 S7+S8) OK: ${passed} checks passed`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
