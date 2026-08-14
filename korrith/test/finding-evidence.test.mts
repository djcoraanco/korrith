/*
 * Finding-detail intelligence S2 -- read the finding's real recorded evidence (the reader-authored
 * title + recommendation, the only place these types carry their structured facts) and render
 * finding-SPECIFIC "why it matters" + ordered, grounded remediation steps. Deterministic; no LLM.
 *
 * The honesty hard line, forced to bite here: every interpolated value is a real extracted fact;
 * an absent fact is stated honestly or omitted, NEVER invented; no rendered string ever contains
 * "undefined"/"null"/"NaN" or an em/en dash.
 *
 * Red-test rule absolute: a red means fix the CODE, never weaken the assertion.
 * Harness: `npx tsx test/finding-evidence.test.mts`.
 */
import { findingWhyDetail, findingRemediationSteps, pathCitationsForFinding, EPISTEMIC_LABEL, SECTION_EPISTEMIC, type FindingLike } from "@/lib/finding-evidence";
import { findingWhy } from "@/lib/cyber-detail";
import { WHY } from "@/lib/cyber-detail";
import { findingType } from "@/lib/cyber";
import type { AttackPath, GraphNode } from "@/lib/exposure-graph";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

// Real reader formats (verbatim shapes from vuln-scan/os-patch/cms-scan/nuclei-scan/site-posture/supply-chain).
const VULN_KEV_FIX: FindingLike = {
  sourceAgent: "vuln-scan",
  title: "CVE-2021-23337: lodash 4.17.0 (command injection via template)",
  recommendation: "lodash 4.17.0 is affected by CVE-2021-23337 (high). CVSS 7.2. Upgrade lodash to 4.17.21. Reachability context: directly imported (is the package used, not whether the flaw is exploitable, which is a separate Layer 3 analysis). Exploitation context: on CISA KEV (exploited in the wild); EPSS 0.712 (85th percentile). Control mapping: NIST SP 800-53 SI-2, ISO 27001 A.8.8, CIS Control 7, SOC 2 CC7.1.",
};
const VULN_NOFIX_NOKEV: FindingLike = {
  sourceAgent: "vuln-scan",
  title: "CVE-2020-8203: object-path 0.11.4 (prototype pollution)",
  recommendation: "object-path 0.11.4 is affected by CVE-2020-8203 (medium). CVSS 5.6. No fixed version is published yet; track CVE-2020-8203 and mitigate. Exploitation context: no EPSS data for this CVE. Control mapping: NIST SP 800-53 SI-2.",
};
const PATCH: FindingLike = {
  sourceAgent: "os-patch",
  title: "5 OS packages have available security updates",
  recommendation: "5 of 214 OS packages in the deployed debian 12 image have a published security update available: openssl, curl, libc6, tar, zlib1g. Apply the OS security updates or rebuild from an updated base image, then re-scan. Control mapping: CIS Control 7, NIST SP 800-53 SI-2, ISO 27001 A.8.8.",
};
const CMS: FindingLike = {
  sourceAgent: "cms-scan",
  title: "plugin contact-form-7 outdated on example.com (5.7.1, latest 5.9.8)",
  recommendation: "The plugin contact-form-7 on example.com is version 5.7.1; the upstream latest is 5.9.8. Update it and re-scan. Outside-in and partial. Control mapping: CIS Control 7, NIST SP 800-53 SI-2.",
};
const NUCLEI: FindingLike = {
  sourceAgent: "nuclei-scan",
  title: "example.com passive scan: exposed phpMyAdmin [exposed-phpmyadmin]",
  recommendation: "Remove public access to phpMyAdmin or place it behind a VPN; never expose database tooling to the internet. Tracked CVE CVE-2019-12922 (on CISA KEV (exploited in the wild)); prioritized through KEV + EPSS. Then re-scan to confirm.",
};
const EXPOSED: FindingLike = {
  sourceAgent: "site-posture",
  title: "example.com exposed services: mysql (:3306), phpMyAdmin (:80)",
  recommendation: "Restrict these services to a private network or VPN and never expose database or ftp ports publicly, confirm a firewall rule limits access, and re-scan to verify the port is closed. CIS Control 4 and 12.",
};
const SUPPLY_BAD: FindingLike = {
  sourceAgent: "supply-chain",
  title: "example.com loads a known-bad third-party script: evil-cdn.tld",
  recommendation: "Remove the script from evil-cdn.tld immediately and audit the page for injected skimmer code, then rotate any payment-page credentials. This origin matches a known-compromised list.",
};
const SUPPLY_SRI: FindingLike = {
  sourceAgent: "supply-chain",
  title: "example.com has 3 third-party script(s) without Subresource Integrity",
  recommendation: "Add a Subresource Integrity (integrity=) attribute to the third-party script(s) from cdn.other.tld, widget.vendor.tld so a tampered or swapped script is blocked by the browser. This is the cheapest Magecart mitigation.",
};
const IMPERSONATION: FindingLike = {
  sourceAgent: "brand-impersonation-scan",
  title: "Brand impersonation: homoglyph lookalike examp1e.com targeting example.com",
  recommendation: "Monitor and, where warranted, file a takedown for examp1e.com. Korrith never attacks the lookalike.",
};
const RANSOMWARE: FindingLike = {
  sourceAgent: "ransomware-posture",
  title: "Ransomware exfil-path exposure: 3 reachable data stores exposed",
  recommendation: "Segment the data stores, restrict outbound egress, and alert on large internal reads.",
};

const NULLISH = /\b(undefined|null|NaN)\b/;
const DASH = /[—–]/;

function main() {
  // ===== 1. vuln WITH fixedVersion -> real "upgrade {pkg} {from}->{to}"; WITHOUT -> honest, no invented version =====
  const fixSteps = findingRemediationSteps(VULN_KEV_FIX)!;
  assert(fixSteps.some((s) => s === "Upgrade lodash from 4.17.0 to 4.17.21."), "1: vuln with fixedVersion renders the real upgrade step with real from/to versions");
  const noFixSteps = findingRemediationSteps(VULN_NOFIX_NOKEV)!;
  const noFixStep1 = noFixSteps.find((s) => /No fixed version is published/.test(s))!;
  assert(!!noFixStep1, "1b: vuln without fixedVersion renders the honest 'No fixed version is published' step");
  assert(!/\d+\.\d+/.test(noFixStep1), `1c: the absent-fixedVersion step invents NO version string: ${JSON.stringify(noFixStep1)}`);
  assert(noFixSteps.every((s) => !/Upgrade \S+ from/.test(s)), "1d: no invented 'Upgrade X from A to B' when there is no fixed version");

  // ===== 2. onKev true -> KEV urgency renders; onKev false -> it does NOT (in both WHY detail and steps) =====
  assert(/CISA KEV/.test(findingWhyDetail(VULN_KEV_FIX)), "2: onKev true -> KEV urgency clause renders in WHY detail");
  assert(fixSteps.some((s) => /CISA KEV/.test(s)), "2b: onKev true -> KEV prioritise step renders");
  assert(!/CISA KEV/.test(findingWhyDetail(VULN_NOFIX_NOKEV)), "2c: onKev false -> NO KEV clause in WHY detail");
  assert(noFixSteps.every((s) => !/CISA KEV/.test(s)), "2d: onKev false -> NO KEV step");

  // ===== 3. an absent field -> its clause/step is omitted (not blank, not "undefined") =====
  // VULN_NOFIX_NOKEV has no reachability and no EPSS data -> neither may appear.
  assert(!/Reachability/.test(findingWhyDetail(VULN_NOFIX_NOKEV)) && noFixSteps.every((s) => !/reachability/.test(s)), "3: absent reachability -> no reachability clause anywhere");
  assert(!/EPSS/.test(findingWhyDetail(VULN_NOFIX_NOKEV)), "3b: absent EPSS data -> no EPSS clause");
  assert(/directly imported/.test(findingWhyDetail(VULN_KEV_FIX)), "3c: present reachability IS rendered when the fact exists");

  // ===== 4. no "undefined"/"null"/"NaN" token in ANY rendered step or WHY detail across every case =====
  const ALL: FindingLike[] = [VULN_KEV_FIX, VULN_NOFIX_NOKEV, PATCH, CMS, NUCLEI, EXPOSED, SUPPLY_BAD, SUPPLY_SRI, IMPERSONATION, RANSOMWARE];
  for (const f of ALL) {
    const detail = findingWhyDetail(f);
    const steps = findingRemediationSteps(f) ?? [];
    const strings = [detail, findingWhy(f), ...steps];
    for (const s of strings) {
      assert(!NULLISH.test(s), `4: no undefined/null/NaN in rendered output for ${f.sourceAgent}: ${JSON.stringify(s.slice(0, 70))}`);
    }
  }

  // ===== 5. non-deterministic types (impersonation, ransomware) -> S1 prose + a single verify step, NO fabricated facts =====
  for (const f of [IMPERSONATION, RANSOMWARE]) {
    const steps = findingRemediationSteps(f)!;
    assert(steps.length === 1 && /re-scan/i.test(steps[0]), `5: ${f.sourceAgent} renders a single verify step`);
    assert(steps.every((s) => !/Upgrade \S+ from|port \d+|Subresource Integrity|latest \S/.test(s)), `5b: ${f.sourceAgent} step invents NO ordered facts (no upgrade/port/SRI/version)`);
    // The S1 prose is the substance: findingWhy falls back to the per-type WHY (no evidence facts prepended).
    assert(findingWhy(f) === WHY[findingType(f)], `5c: ${f.sourceAgent} WHY is the S1 per-type prose (no fabricated evidence facts prepended)`);
  }

  // ===== 6. no em/en dash in ANY rendered step or WHY detail =====
  for (const f of ALL) {
    const strings = [findingWhyDetail(f), findingWhy(f), ...(findingRemediationSteps(f) ?? [])];
    for (const s of strings) assert(!DASH.test(s), `6: no em/en dash for ${f.sourceAgent}: ${JSON.stringify(s.slice(0, 60))}`);
  }

  // ===== 7. each high-value type renders its OWN specific facts (the point of S2) =====
  assert(findingRemediationSteps(PATCH)!.some((s) => s === "Apply the 5 available debian 12 security updates, or rebuild from an updated base image."), "7: patch step interpolates the real update count + osFamily (debian 12)");
  assert(findingRemediationSteps(CMS)!.some((s) => s === "Update plugin contact-form-7 from 5.7.1 to 5.9.8."), "7b: cms step interpolates real component + from/to versions");
  assert(findingRemediationSteps(NUCLEI)!.some((s) => /exposed-phpmyadmin/.test(s)) && findingRemediationSteps(NUCLEI)!.some((s) => /CVE-2019-12922/.test(s)), "7c: nuclei step interpolates the real template id + tracked CVE");
  assert(findingRemediationSteps(EXPOSED)!.some((s) => s === "Restrict mysql on port 3306 to a private network or VPN.") && findingRemediationSteps(EXPOSED)!.some((s) => /port 80/.test(s)), "7d: exposed steps interpolate each real service + port");
  assert(findingRemediationSteps(SUPPLY_BAD)!.some((s) => /Remove the known-bad script from evil-cdn.tld/.test(s)), "7e: supplychain known-bad step interpolates the real origin");
  assert(findingRemediationSteps(SUPPLY_SRI)!.some((s) => /Add Subresource Integrity to the 3 unprotected/.test(s)), "7f: supplychain missing-SRI step interpolates the real count");

  // ===== 8. WHY detail composes BEFORE the S1 base (specific facts prepended, base retained) =====
  const w = findingWhy(VULN_KEV_FIX);
  assert(w.startsWith(findingWhyDetail(VULN_KEV_FIX)) && w.endsWith(WHY.vuln), "8: findingWhy = finding-specific facts prepended to the S1 per-type framing");

  // ===== S3: exposure-graph coordinated-remediation citation (matched by real member id, cited verbatim) =====
  const node = (findingId: string, label: string, severity: GraphNode["severity"]): GraphNode => ({ id: `n:${findingId}`, kind: "service", label, findingId, severity });
  // The path's own pre-computed coordinated-remediation text (verbatim from exposure-graph.ts).
  const PATH_REMEDIATION = "Break the cheapest link first: restrict the exposed service to a private network or VPN, then enforce MFA on the privileged account. Closing either link breaks this path.";
  const PATH: AttackPath = { id: "path:takeover:f-exposed", title: "Takeover path: exposed service fronts a privileged account", severity: "high", score: 110, steps: ["internet-facing entry", "privilege"], findingIds: ["f-exposed", "f-mfa", "f-ghost"], remediation: PATH_REMEDIATION };
  const GRAPH = {
    nodes: [node("f-exposed", "example.com exposed services: mysql (:3306)", "high"), node("f-mfa", "3 privileged accounts without MFA", "high"), node("f-alone", "Certificate expires in 5 days", "medium")],
    paths: [PATH],
  };

  // 9. a finding ON a path -> cited with the path's real remediation + the OTHER members named.
  const onPath = pathCitationsForFinding(GRAPH, "f-exposed");
  assert(onPath.length === 1, "9: a finding on an exposure-graph path is cited (one path)");
  assert(onPath[0].remediation === PATH_REMEDIATION && onPath[0].remediation === PATH.remediation, "9b: the cited remediation is the graph's pre-computed text VERBATIM (not regenerated)");
  assert(onPath[0].otherMembers.some((m) => m.findingId === "f-mfa" && m.label === "3 privileged accounts without MFA"), "9c: the OTHER members are named from the graph nodes");
  assert(onPath[0].otherMembers.every((m) => m.findingId !== "f-exposed"), "9d: the finding itself is not listed as an 'other' member");

  // 10. a finding on NO path -> no citation (honest absence, not a gap).
  assert(pathCitationsForFinding(GRAPH, "f-alone").length === 0, "10: a finding on no path renders NO citation");
  assert(pathCitationsForFinding(GRAPH, "f-not-in-graph").length === 0, "10b: match is by real member id; a non-member is never cited");

  // 11. a path member with no node falls back to its real id string, never 'undefined'/'null'.
  const ghost = onPath[0].otherMembers.find((m) => m.findingId === "f-ghost")!;
  assert(ghost.label === "f-ghost" && ghost.severity === null, "11: an unresolved member label falls back to the real id (no undefined/null token)");

  // 12. reasoning-vs-fact labels: the S2 facts are labeled fact; the coordinated-remediation/path logic is reasoning.
  assert(SECTION_EPISTEMIC.remediationSteps === "fact" && SECTION_EPISTEMIC.controlMapping === "fact" && SECTION_EPISTEMIC.methodology === "fact" && SECTION_EPISTEMIC.provenance === "fact", "12: the S2 extracted facts / control mappings / provenance are labeled FACT");
  assert(SECTION_EPISTEMIC.attackPath === "reasoning" && SECTION_EPISTEMIC.severityProvenance === "reasoning", "12b: the coordinated-remediation framing and corroboration severity provenance are labeled REASONING");
  assert(EPISTEMIC_LABEL.fact === "grounded fact" && EPISTEMIC_LABEL.reasoning === "Argus reasoning", "12c: the epistemic labels read clearly (grounded fact / Argus reasoning)");

  // 13. no em/en dash + no undefined/null token anywhere in a rendered citation.
  for (const c of onPath) {
    const strings = [c.title, c.remediation, `path severity ${c.severity}`, ...c.otherMembers.map((m) => `${m.label} (${m.severity ?? "unknown"})`)];
    for (const s of strings) {
      assert(!DASH.test(s), `13: no em/en dash in citation: ${JSON.stringify(s.slice(0, 50))}`);
      assert(!NULLISH.test(s), `13b: no undefined/null/NaN in citation: ${JSON.stringify(s.slice(0, 50))}`);
    }
  }
  for (const v of Object.values(EPISTEMIC_LABEL)) assert(!DASH.test(v), `13c: no em/en dash in epistemic label: ${JSON.stringify(v)}`);

  console.log(`\nFINDING-DETAIL EVIDENCE (S2+S3) OK: ${passed} checks passed`);
  process.exit(0);
}

try { main(); } catch (e) { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); }
