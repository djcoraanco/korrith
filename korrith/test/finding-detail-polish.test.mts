/*
 * Finding-detail polish -- two type-aware render fixes (render-layer only; no reader/schema/migration).
 *   #1 Evidence section: a structured-evidence finding renders a compact fact view instead of the stale
 *      "No structured evidence block" line; a text-path / null-evidence finding STILL shows that line.
 *   #2 Severity-reason: a vuln finding with an advisory but no CVE id no longer reads "no CVE to check";
 *      a genuinely-no-advisory finding keeps that line byte-identical.
 * Both fixes are type-aware: the structured/vuln cases change, the text-path cases do not.
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion.
 * Harness (pure): `npx tsx test/finding-detail-polish.test.mts`.
 */
import { structuredEvidenceRows } from "@/lib/finding-evidence";
import type { VulnEvidence } from "@/lib/finding-evidence-schema";
import { severityProvenance } from "@/lib/argus/severity-provenance";
import { effectiveSeverityRead } from "@/lib/argus/evidence-invariant";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

function main() {
  // ===== #1 structured view SHOWS for a structured finding =====
  const vulnEv: VulnEvidence = { type: "vuln", cve: "GHSA-abcd-1234-wxyz", package: "left-pad", version: "1.0.0", fixedVersion: "1.3.0", cvss: 7.5, onKev: false, epss: { probability: 0.123, percentile: 0.6 }, reachability: "direct, imported", source: "npm-audit" };
  const rows = structuredEvidenceRows(vulnEv);
  assert(rows != null && rows.length > 0, "1: a vuln structured payload renders rows (no longer 'no structured evidence block')");
  const kv = Object.fromEntries(rows!.map((r) => [r.k, r.v]));
  assert(kv["advisory"] === "GHSA-abcd-1234-wxyz" && kv["package"] === "left-pad" && kv["affected"] === "1.0.0", "1b: the rows carry the real advisory / package / affected version");
  assert(kv["fixed version"] === "1.3.0" && kv["cvss"] === "7.5", "1c: fixed version + CVSS render from the real facts");
  // honest 'none published' when no fix (never invented)
  const noFixRows = structuredEvidenceRows({ ...vulnEv, fixedVersion: null } as VulnEvidence)!;
  assert(Object.fromEntries(noFixRows.map((r) => [r.k, r.v]))["fixed version"] === "none published", "1d: no fixed version -> 'none published' (honest, not invented)");
  // each structured type produces rows
  assert(structuredEvidenceRows({ type: "patch", osFamily: "debian 12", updateCount: 5, updates: [{ name: "openssl", installed: "1", fixed: "2" }], totalOsPackages: 200 }) != null, "1e: patch structured payload renders rows");
  assert(structuredEvidenceRows({ type: "exposed", services: [{ service: "mysql", port: 3306, product: "mysql", version: "5.7.20", eol: { eolDate: "2020-10-21", latestCycle: "8.0" }, cves: [{ id: "CVE-2021-1111", severity: "high", onKev: true, epss: null }], credentialPosture: "x" }] }) != null, "1f: exposed structured payload renders rows (recovered facts)");

  // ===== #1 text-path / null / unrecognized -> null (the current line still shows) =====
  assert(structuredEvidenceRows(null) === null, "2: null evidence -> null (a text-path finding shows the unchanged 'no structured evidence block' line)");
  assert(structuredEvidenceRows(undefined) === null, "2b: undefined evidence -> null");
  assert(structuredEvidenceRows({ type: "ransomware", foo: 1 }) === null, "2c: an unrecognized/text-path type -> null (ransomware etc. unchanged)");
  assert(structuredEvidenceRows("not an object") === null && structuredEvidenceRows(42) === null, "2d: a malformed evidence value -> null (never throws)");

  // ===== #2 vuln (hasAdvisory) fixes the 'no CVE' misstatement =====
  const undetEff = effectiveSeverityRead({ severity: "high" }, { tier: "unknown", reason: "exploitation-undeterminable" });
  const withAdvisory = severityProvenance("high", undetEff, { full: true, hasAdvisory: true });
  assert(withAdvisory != null && !withAdvisory.includes("no CVE to check"), "3: hasAdvisory -> the line does NOT say 'no CVE to check' (stops implying there is no advisory)");
  assert(withAdvisory!.includes("the advisory has no CVE id to check active exploitation (KEV / EPSS) against"), "3b: hasAdvisory -> the advisory-aware phrasing renders");
  assert(withAdvisory!.includes("corroboration unknown") && withAdvisory!.includes("uncapped") && !/->\s*shown/.test(withAdvisory!), "3c: honest-unavailable intent preserved (corroboration unknown, uncapped, never a determination)");

  // ===== #2 text-path (no flag) is BYTE-IDENTICAL to today =====
  const withoutFlag = severityProvenance("high", undetEff, { full: true });
  assert(withoutFlag != null && withoutFlag.includes("no CVE to check active exploitation against"), "4: hasAdvisory omitted -> STILL 'no CVE to check active exploitation against' (text-path types unchanged)");
  assert(severityProvenance("high", undetEff, { full: true, hasAdvisory: false }) === withoutFlag, "4b: hasAdvisory:false is identical to omitting it (default = current text)");
  // The exact string the existing corroboration-threading.test.mts:7g asserts (no-flag call) is preserved.
  const compact7g = severityProvenance("critical", effectiveSeverityRead({ severity: "critical" }, { tier: "unknown", reason: "exploitation-undeterminable" }));
  assert(compact7g != null && compact7g.includes("no CVE") && compact7g.includes("uncapped") && !/->\s*shown/.test(compact7g), "4c: the 7g invariant (no-flag exploitation-undeterminable) stays byte-compatible");

  // The other two unknown reasons are untouched by hasAdvisory (only exploitation-undeterminable branches).
  const kevUnavail = severityProvenance("high", effectiveSeverityRead({ severity: "high" }, { tier: "unknown", reason: "kev-unavailable" }), { hasAdvisory: true });
  assert(kevUnavail != null && kevUnavail.includes("the KEV catalog is unavailable"), "4d: hasAdvisory does not alter the kev-unavailable reason (only exploitation-undeterminable branches)");

  // ===== #5 no em/en dash in any new string =====
  const newStrings = [...rows!.map((r) => `${r.k} ${r.v}`), ...noFixRows.map((r) => `${r.k} ${r.v}`), withAdvisory!];
  for (const s of newStrings) assert(!/[—–]/.test(s), `5: no em/en dash in new string: ${JSON.stringify(s.slice(0, 60))}`);

  console.log(`\nFINDING-DETAIL POLISH OK: ${passed} checks passed`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
