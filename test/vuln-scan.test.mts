/*
 * PROMPT B test (runs under tsx; no browser, no live network).
 *
 * vuln-scan (SCA) maps real scanner output to well-formed findings (CVE/GHSA id,
 * package, version, severity, fixed-version), records them as ESTATE-ONLY findings
 * (a client never sees them), drives the agent card's honest "live" state for the
 * estate only (a client never surfaces vuln-scan as live), and does not move the
 * posture score. Cleans up the throwaway org it creates.
 */
import { PrismaClient } from "@prisma/client";

import { parseNpmAudit, parseTrivy, fixedVersionFromRange, runVulnScan, vulnScanHasRun, vulnScanState, VULN_SCAN_AGENT } from "@/lib/agents/vuln-scan";
import { externalAgentsForScope } from "@/lib/agents/control";
import { insightsForClient } from "@/lib/insights";
import { isSecurityFinding } from "@/lib/cyber";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

// A representative `npm audit --json` (v2) payload, the real scanner's shape.
const AUDIT_FIXTURE = JSON.stringify({
  vulnerabilities: {
    lodash: {
      name: "lodash",
      severity: "critical",
      range: "<4.17.21",
      fixAvailable: { name: "lodash", version: "4.17.21", isSemVerMajor: false },
      via: [
        { source: 1065, name: "lodash", title: "Prototype Pollution in lodash", url: "https://github.com/advisories/GHSA-jf85-cpcp-j695", severity: "critical", cwe: ["CWE-1321"], cvss: { score: 9.1, vectorString: "CVSS:3.1/AV:N" }, range: "<4.17.21" },
      ],
    },
    minimist: {
      name: "minimist",
      severity: "moderate",
      range: "<1.2.6",
      fixAvailable: true,
      via: [
        { source: 1067, name: "minimist", title: "Prototype Pollution in minimist", url: "https://github.com/advisories/GHSA-xvch-5gv4-984h", severity: "moderate", cwe: ["CWE-1321"], cvss: { score: 5.6 }, range: "<1.2.6" },
      ],
    },
    "transitive-pkg": {
      name: "transitive-pkg",
      severity: "high",
      range: "*",
      fixAvailable: false,
      via: ["lodash"], // a string entry is a transitive link, not its own advisory
    },
  },
});

async function main() {
  // 1) The parser maps real scanner output to well-formed findings.
  const parsed = parseNpmAudit(AUDIT_FIXTURE);
  check(parsed.length === 2, `expected 2 advisory findings (string vias ignored), got ${parsed.length}`);
  const lodash = parsed.find((f) => f.package === "lodash");
  check(!!lodash, "lodash finding missing");
  check(lodash?.id === "GHSA-jf85-cpcp-j695", `wrong CVE/GHSA id: ${lodash?.id}`);
  check(lodash?.severity === "critical", `wrong severity: ${lodash?.severity}`);
  check(lodash?.version === "<4.17.21", `wrong affected version: ${lodash?.version}`);
  check(lodash?.fixedVersion === "4.17.21", `wrong fixed version: ${lodash?.fixedVersion}`);
  check(lodash?.cvss === 9.1, `wrong cvss: ${lodash?.cvss}`);
  const minimist = parsed.find((f) => f.package === "minimist");
  check(minimist?.severity === "medium", `npm "moderate" should map to medium, got ${minimist?.severity}`);
  // The fixed version is derived from the advisory's own range ("<1.2.6" -> 1.2.6),
  // not from the boolean fixAvailable.
  check(minimist?.fixedVersion === "1.2.6", `minimist fix should be 1.2.6 from its range, got ${minimist?.fixedVersion}`);

  // 1a) TASK 1 regression: fixedVersionFromRange reads the "<X" upper bound only.
  check(fixedVersionFromRange("<8.5.10") === "8.5.10", "fixedVersionFromRange(<8.5.10) should be 8.5.10");
  check(fixedVersionFromRange(">=5.0.0-beta.0 <5.0.0-beta.30") === "5.0.0-beta.30", "fixedVersionFromRange should read the upper bound");
  check(fixedVersionFromRange("<=1.2.3") === null, "a <= bound is not a clean fixed version");
  check(fixedVersionFromRange(">=4.11.0") === null, "an open-ended range has no derivable fix");

  // 1b) TASK 1 pinned regression: a real-shaped postcss advisory whose npm
  // fixAvailable points at a DIFFERENT parent package (next 9.3.3). The fix must
  // come from the advisory's own range (<8.5.10 -> 8.5.10, the 8.x line), never
  // the cross-package 9.3.3 that caused the wrong "postcss fix 9.3.3".
  const POSTCSS_FIXTURE = JSON.stringify({
    vulnerabilities: {
      postcss: {
        name: "postcss",
        severity: "moderate",
        range: "<8.5.10",
        fixAvailable: { name: "next", version: "9.3.3", isSemVerMajor: true },
        via: [
          { source: 1117015, name: "postcss", title: "PostCSS line return parsing error", url: "https://github.com/advisories/GHSA-qx2v-qp2m-jg93", severity: "moderate", cwe: ["CWE-79"], cvss: { score: 6.1 }, range: "<8.5.10" },
        ],
      },
    },
  });
  const pc = parseNpmAudit(POSTCSS_FIXTURE).find((f) => f.package === "postcss");
  check(pc?.id === "GHSA-qx2v-qp2m-jg93", `postcss advisory id should be the GHSA, got ${pc?.id}`);
  check(pc?.fixedVersion === "8.5.10", `postcss fix must be 8.5.10 (8.x line), not a cross-package version; got ${pc?.fixedVersion}`);
  check(pc?.fixedVersion !== "9.3.3", "postcss must never report the parent package's 9.3.3 as its fix");

  // 1b) The Trivy parser (the production scanner) maps its JSON to the same shape.
  const TRIVY_FIXTURE = JSON.stringify({
    Results: [
      { Target: "package-lock.json", Type: "npm", Vulnerabilities: [
        { VulnerabilityID: "CVE-2024-37890", PkgName: "ws", InstalledVersion: "7.0.0", FixedVersion: "7.5.10", Severity: "HIGH", Title: "ws DoS via many headers", PrimaryURL: "https://avd.aquasec.com/nvd/cve-2024-37890", CVSS: { nvd: { V3Score: 7.5 } } },
      ] },
    ],
  });
  const tparsed = parseTrivy(TRIVY_FIXTURE);
  check(tparsed.length === 1, `trivy parser should map 1 finding, got ${tparsed.length}`);
  const ws = tparsed[0];
  check(ws?.id === "CVE-2024-37890" && ws?.package === "ws" && ws?.version === "7.0.0" && ws?.fixedVersion === "7.5.10" && ws?.severity === "high" && ws?.cvss === 7.5 && ws?.source === "trivy", `trivy finding malformed: ${JSON.stringify(ws)}`);

  // 2) runVulnScan records findings as estate-only insights + a coverage event.
  const org = await prisma.org.create({ data: { name: `SCA Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "SCA Client", status: "active" } });

  const r = await runVulnScan(orgId, { runNpmAudit: async () => AUDIT_FIXTURE, skipTrivy: true });
  check(r.findings.length === 2, `runVulnScan should surface 2 findings, got ${r.findings.length}`);
  check(r.status === "found", `a scan with vulnerabilities should read status "found", got ${r.status}`);
  check(r.coverage.scanners.includes("npm-audit"), "coverage should record the npm-audit scanner");
  check(r.coverage.notScanned.some((s) => /container image/i.test(s)), "coverage must be honest that the container image was not scanned here");

  const scaInsights = await prisma.insight.findMany({ where: { orgId, sourceAgent: VULN_SCAN_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(scaInsights.length === 2, `expected 2 estate SCA insights, got ${scaInsights.length}`);
  check(scaInsights.every((i) => i.entityType === "platform" && i.entityId === orgId), "SCA insights must be estate-scoped (platform/orgId)");
  check(scaInsights.every((i) => isSecurityFinding(i)), "SCA findings must be security findings (so they reach the estate index/report), not operational");
  check(scaInsights.some((i) => /GHSA-jf85-cpcp-j695/.test(i.title) && /4\.17\.21/.test(i.recommendation ?? "")), "an SCA insight should carry its CVE id and fixed version");

  // 2a) Reachability context (is the package even used), NOT exploitability. Every
  //     finding is labelled and the recommendation frames it as usage, never an
  //     exploitability verdict. The packages here are not direct deps of this app, so
  //     they classify as transitive (honest), and the recommendation says so.
  check(r.findings.every((f) => f.reachability != null), "every SCA finding must carry a reachability label");
  check(scaInsights.every((i) => /Reachability context:/.test(i.recommendation ?? "")), "an SCA recommendation must carry the reachability context");
  check(scaInsights.every((i) => /not whether the flaw is exploitable/i.test(i.recommendation ?? "")), "the reachability context must NOT claim exploitability (that is Layer 3)");
  const vstate = await vulnScanState(orgId);
  check(vstate != null && vstate.reachabilityAvailable === true, "the recorded state must mark reachability as available (the app dependency tree was read)");
  check(vstate != null && vstate.directDeps > 0 && vstate.importedDeps > 0, `the state must carry the real direct/imported dependency counts, got direct=${vstate?.directDeps} imported=${vstate?.importedDeps}`);

  // 3) A client NEVER sees the SCA findings.
  const clientFindings = await insightsForClient(orgId, client.id, []);
  check(!clientFindings.some((f) => f.sourceAgent === VULN_SCAN_AGENT), "a client view leaked an estate SCA finding");

  // 4) The agent card is live for the estate only; a client never surfaces it live.
  check(await vulnScanHasRun(orgId), "vulnScanHasRun should be true after a real run");
  const estateCards = await externalAgentsForScope(orgId, { kind: "estate" });
  const clientCards = await externalAgentsForScope(orgId, { kind: "client", clientId: client.id, clientName: "Client" });
  const estVuln = estateCards.find((a) => a.id === "vuln-scan");
  const cliVuln = clientCards.find((a) => a.id === "vuln-scan");
  check(estVuln?.state === "live", `estate vuln-scan card should be live, got ${estVuln?.state}`);
  check(cliVuln?.state !== "live", `a client must NOT surface vuln-scan as live, got ${cliVuln?.state}`);
  check(cliVuln?.state === "coming-soon", `client vuln-scan card should read coming-soon (roadmap), got ${cliVuln?.state}`);

  // 5) A re-scan supersedes the prior set rather than piling up.
  await runVulnScan(orgId, { runNpmAudit: async () => AUDIT_FIXTURE, skipTrivy: true });
  const after = await prisma.insight.count({ where: { orgId, sourceAgent: VULN_SCAN_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(after === 2, `a re-scan should keep the current set at 2, got ${after}`);

  // 6) With both scanners, findings merge and coverage reports both honestly.
  const both = await runVulnScan(orgId, {
    runNpmAudit: async () => AUDIT_FIXTURE,
    runTrivy: async () => TRIVY_FIXTURE,
  });
  check(both.findings.length === 3, `npm (2) + trivy (1) should merge to 3 findings, got ${both.findings.length}`);
  check(both.coverage.scanners.includes("npm-audit") && both.coverage.scanners.includes("trivy"), "coverage should record both scanners when both ran");

  // 7) TASK 2: a scan that ran and found nothing is genuinely CLEAN (live, all
  //    clear), distinct from a scan that could not run.
  const cleanRun = await runVulnScan(orgId, { runNpmAudit: async () => JSON.stringify({ vulnerabilities: {} }), skipTrivy: true });
  check(cleanRun.status === "clean", `a successful scan with no vulns should read "clean", got ${cleanRun.status}`);
  check(cleanRun.findings.length === 0, "a clean scan has no findings");
  check(await vulnScanHasRun(orgId), "a clean scan is a successful run");
  const cleanState = await vulnScanState(orgId);
  check(cleanState?.status === "clean", `vulnScanState should read clean, got ${cleanState?.status}`);
  const cleanCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "vuln-scan");
  check(cleanCard?.state === "live", `a clean estate scan should read live (all clear), got ${cleanCard?.state}`);

  // 8) TASK 2: a scanner that could not run reads "unavailable" - never clean,
  //    never live. Injected failing scanner (throws), no Trivy.
  const failRun = await runVulnScan(orgId, { runNpmAudit: async () => { throw new Error("npm not present"); }, skipTrivy: true });
  check(failRun.status === "unavailable", `a failed scan must read "unavailable", got ${failRun.status}`);
  check(failRun.findings.length === 0, "a failed scan reports no findings");
  check(failRun.coverage.scanners.length === 0, "a failed scan recorded no successful scanner");
  check(!(await vulnScanHasRun(orgId)), "a scan that could not run is NOT a successful run");
  const failState = await vulnScanState(orgId);
  check(failState?.status === "unavailable", `vulnScanState should read unavailable, got ${failState?.status}`);
  const failCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "vuln-scan");
  check(failCard?.state === "unavailable", `a failed estate scan should read unavailable, got ${failCard?.state}`);
  check(failCard?.state !== "live", "a failed scan must never read live");
  check(!/no vulnerabilit|all clear|nothing found/i.test(failCard?.note ?? ""), "a failed scan must never read as a clean bill of health");
  // Even a failing scan never surfaces vuln-scan as live to a client.
  const failClient = (await externalAgentsForScope(orgId, { kind: "client", clientId: client.id, clientName: "Client" })).find((a) => a.id === "vuln-scan");
  check(failClient?.state === "coming-soon", "a client always reads vuln-scan as roadmap");

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`VULN-SCAN FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Vuln-scan OK: the parser maps real scanner output to well-formed findings (id, package, version, severity, fix), runs record estate-only findings a client never sees, the agent card is live for the estate only and roadmap for a client, and a re-scan supersedes rather than piles up.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
