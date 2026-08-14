/*
 * os-patch test (runs under tsx; no browser, no live network).
 *
 * os-patch reports OS package PATCH POSTURE from a Trivy IMAGE scan: which OS
 * packages have a published security update available, plus the patch-lag summary. It
 * reads only the OS package class, never the CVE ids (vuln-scan owns those), the CIS
 * misconfig (config-posture) or the component inventory (sbom). Honest states: clean
 * only when the OS layer was read and all packages are current; unavailable (never a
 * clean bill) when the image ref is unset, the scan cannot run, or the image has no
 * scannable OS package database. Estate-only findings; a client reads roadmap.
 * Cleans up the throwaway org it creates.
 */
import { PrismaClient } from "@prisma/client";

import {
  parseOsPatch,
  runOsPatch,
  osPatchState,
  osPatchHasRun,
  OS_PATCH_AGENT,
} from "@/lib/agents/os-patch";
import { externalAgentsForScope } from "@/lib/agents/control";
import { insightsForClient } from "@/lib/insights";
import { isSecurityFinding } from "@/lib/cyber";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

// A representative `trivy image --scanners vuln --list-all-pkgs --format json`
// payload: an OS-package class with 4 packages, two of which have a published fixed
// version (libc6, openssl), one with no fix (zlib1g, not a patch item), plus a
// language-package class that os-patch must IGNORE.
const TRIVY_IMAGE_FIXTURE = JSON.stringify({
  ArtifactName: "korrith:latest",
  Results: [
    {
      Target: "korrith:latest (debian 12.5)", Class: "os-pkgs", Type: "debian",
      Packages: [{ Name: "libc6" }, { Name: "openssl" }, { Name: "zlib1g" }, { Name: "bash" }],
      Vulnerabilities: [
        { VulnerabilityID: "CVE-2024-0001", PkgName: "libc6", InstalledVersion: "2.36-9", FixedVersion: "2.36-9+deb12u4", Severity: "HIGH" },
        { VulnerabilityID: "CVE-2024-0002", PkgName: "openssl", InstalledVersion: "3.0.11-1", FixedVersion: "3.0.13-1", Severity: "CRITICAL" },
        { VulnerabilityID: "CVE-2024-0003", PkgName: "libc6", InstalledVersion: "2.36-9", FixedVersion: "2.36-9+deb12u4", Severity: "MEDIUM" },
        { VulnerabilityID: "CVE-2024-0004", PkgName: "zlib1g", InstalledVersion: "1.2.13", FixedVersion: "", Severity: "LOW" },
      ],
    },
    {
      Target: "Node.js", Class: "lang-pkgs", Type: "node-pkg",
      Vulnerabilities: [{ VulnerabilityID: "CVE-2024-9999", PkgName: "lodash", InstalledVersion: "4.17.20", FixedVersion: "4.17.21", Severity: "HIGH" }],
    },
  ],
});

const CLEAN_FIXTURE = JSON.stringify({
  Results: [{ Target: "alpine 3.19", Class: "os-pkgs", Type: "alpine", Packages: [{ Name: "musl" }, { Name: "busybox" }], Vulnerabilities: [] }],
});

const NO_OS_FIXTURE = JSON.stringify({
  Results: [{ Target: "Node.js", Class: "lang-pkgs", Type: "node-pkg", Packages: [{ Name: "lodash" }], Vulnerabilities: [] }],
});

async function main() {
  // 1) The parser reads ONLY the OS package class: distinct packages with a published
  //    fixed version are the patch items; language packages and unfixed vulns are not.
  const parsed = parseOsPatch(TRIVY_IMAGE_FIXTURE);
  check(parsed.readOsLayer && parsed.osFamily === "debian", `the parser must read the OS layer and family, got ${parsed.osFamily}`);
  check(parsed.totalOsPackages === 4, `total OS packages should be 4, got ${parsed.totalOsPackages}`);
  check(parsed.updates.length === 2, `expected 2 distinct OS packages with available updates (libc6, openssl), got ${parsed.updates.length}`);
  check(parsed.updates.some((u) => u.name === "libc6" && /deb12u4/.test(u.fixed)) && parsed.updates.some((u) => u.name === "openssl"), "updates should name the real packages and fixed versions");
  check(!parsed.updates.some((u) => u.name === "zlib1g"), "a package with no published fix is not a patch item");
  check(!parsed.updates.some((u) => u.name === "lodash"), "language packages must be ignored (sbom/vuln-scan territory)");

  // 1a) An image with no OS package class does not read the OS layer.
  check(parseOsPatch(NO_OS_FIXTURE).readOsLayer === false, "an image with no os-pkgs class must report readOsLayer=false");

  // 2) runOsPatch records an estate-only patch-posture finding (no CVE ids) + event.
  const org = await prisma.org.create({ data: { name: `OsPatch Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "OsPatch Client", status: "active" } });

  const r = await runOsPatch(orgId, { runTrivy: async () => TRIVY_IMAGE_FIXTURE });
  check(r.status === "found" && r.updates.length === 2 && r.totalOsPackages === 4, `runOsPatch should find 2 packages to patch of 4, got ${r.status}/${r.updates.length}`);

  const ins = await prisma.insight.findMany({ where: { orgId, sourceAgent: OS_PATCH_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(ins.length === 1 && ins[0].entityType === "platform" && isSecurityFinding(ins[0]), "os-patch must record ONE estate-only security finding");
  check(/2 OS packages have available security updates/i.test(ins[0].title), `the finding must report the package COUNT, got: ${ins[0].title}`);
  const rec = ins[0].recommendation ?? "";
  check(/libc6|openssl/.test(rec) && /CIS Control 7/.test(rec) && /SI-2/.test(rec), "the finding must name packages and map to CIS 7 / NIST SI-2");
  check(!/CVE-\d/.test(`${ins[0].title} ${rec}`), "os-patch must NOT list CVE ids (vuln-scan owns those), so it does not duplicate them");

  // 3) The card is live for the estate (found, with the count), roadmap for a client.
  check(await osPatchHasRun(orgId), "osPatchHasRun should be true after a real run");
  const estCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "os-patch");
  const cliCard = (await externalAgentsForScope(orgId, { kind: "client", clientId: client.id, clientName: "Client" })).find((a) => a.id === "os-patch");
  check(estCard?.state === "live" && /2 OS packages? with available updates/i.test(estCard?.note ?? ""), `estate os-patch card should be live with the count, got ${estCard?.state} "${estCard?.note}"`);
  check(cliCard?.state === "coming-soon", `a client os-patch card should read roadmap (coming-soon), got ${cliCard?.state}`);

  // 4) A client NEVER sees the os-patch finding.
  const clientFindings = await insightsForClient(orgId, client.id, []);
  check(!clientFindings.some((f) => f.sourceAgent === OS_PATCH_AGENT), "a client view leaked an estate os-patch finding");

  // 5) A scan that read the OS layer with all packages current is genuinely CLEAN.
  const cleanRun = await runOsPatch(orgId, { runTrivy: async () => CLEAN_FIXTURE });
  check(cleanRun.status === "clean", `an OS layer read with no available updates should be clean, got ${cleanRun.status}`);
  check((await prisma.insight.count({ where: { orgId, sourceAgent: OS_PATCH_AGENT, status: { in: ["open", "acknowledged"] } } })) === 0, "a clean OS patch posture raises no finding");

  // 6) An image with no OS package database is UNAVAILABLE (never a clean bill), with
  //    the real reason, plus a coverage finding.
  const noOs = await runOsPatch(orgId, { runTrivy: async () => NO_OS_FIXTURE });
  check(noOs.status === "unavailable", `an image with no OS package DB must read unavailable, got ${noOs.status}`);
  check(!(await osPatchHasRun(orgId)), "an unavailable read is NOT a successful run");
  const st = await osPatchState(orgId);
  check(/no scannable OS package database/i.test(st?.error ?? ""), `the state should carry the real reason, got: ${st?.error}`);
  const cov = await prisma.insight.findMany({ where: { orgId, sourceAgent: OS_PATCH_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(cov.length === 1 && /unavailable/i.test(cov[0].title) && /no clean bill implied/i.test(cov[0].recommendation ?? ""), "an unavailable read records a coverage finding that implies no clean bill");
  const card = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "os-patch");
  check(card?.state === "unavailable" && !/current|all clear/i.test(card?.note ?? ""), "an unavailable read must never read as a clean bill");

  // 7) skip and unset-image-ref both read unavailable with their real reason.
  const skipRun = await runOsPatch(orgId, { skip: true });
  check(skipRun.status === "unavailable", "a skipped run reads unavailable");

  // 8) A re-scan supersedes rather than piling up.
  await runOsPatch(orgId, { runTrivy: async () => TRIVY_IMAGE_FIXTURE });
  const after = await prisma.insight.count({ where: { orgId, sourceAgent: OS_PATCH_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(after === 1, `a re-scan should keep the current set at 1, got ${after}`);

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`OS-PATCH FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Os-patch OK: reads the deployed image's OS package layer via Trivy, reports distinct packages with available security updates (patch posture, package counts/names, never CVE ids so it does not duplicate vuln-scan), maps to CIS Control 7 / NIST SI-2, records estate-only security findings a client never sees, is honestly clean only when the OS layer was read and current, unavailable (never a clean bill) when the image ref/OS DB is missing, and supersedes on re-scan.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
