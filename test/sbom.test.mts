/*
 * SBOM + VEX test (runs under tsx; no browser, no live network).
 *
 * The SBOM capability parses a real Trivy CycloneDX document into a component
 * inventory (name, version, OS-package vs language-dependency, license), cross
 * references the known CVEs the same scan reports and attaches a standard VEX status
 * per affected component (affected when a fix is published, under_investigation when
 * not, never not_affected automatically), surfaces honest counts, and persists the
 * run. It is an ESTATE-ONLY capability (a client never sees the inventory; the card
 * reads roadmap for a client), it does not duplicate the CVEs as new findings (those
 * stay owned by vuln-scan), and it raises a finding only for a real, defensible
 * condition (a copyleft license present, or coverage unavailable). Cleans up the
 * throwaway org it creates.
 */
import { PrismaClient } from "@prisma/client";

import {
  parseCycloneDxComponents,
  parseCycloneDxVulns,
  classifyComponentKind,
  vexStatusFor,
  isCopyleftLicense,
  summarizeSbom,
  runSbom,
  sbomState,
  sbomHasRun,
  latestSbomDocument,
  SBOM_AGENT,
} from "@/lib/agents/sbom";
import { externalAgentsForScope } from "@/lib/agents/control";
import { insightsForClient } from "@/lib/insights";
import { buildReachabilityIndex } from "@/lib/agents/reachability";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

// A representative Trivy CycloneDX document, the real scanner's shape: a metadata
// root (excluded), a language dependency (npm, MIT) with a CVE that HAS a published
// fix, an OS package (apk, OpenSSL) with a CVE that has NO published fix, a copyleft
// (GPL) component with no CVE, and a clean MIT component.
const CDX_FIXTURE = JSON.stringify({
  bomFormat: "CycloneDX",
  specVersion: "1.5",
  metadata: { component: { "bom-ref": "root-app", type: "application", name: "korrith" } },
  components: [
    { "bom-ref": "pkg:npm/lodash@4.17.20", type: "library", name: "lodash", version: "4.17.20", purl: "pkg:npm/lodash@4.17.20", licenses: [{ license: { id: "MIT" } }] },
    { "bom-ref": "pkg:apk/openssl@3.1.0", type: "library", name: "openssl", version: "3.1.0", purl: "pkg:apk/openssl@3.1.0", licenses: [{ license: { name: "OpenSSL" } }], properties: [{ name: "aquasecurity:trivy:PkgType", value: "alpine" }] },
    { "bom-ref": "pkg:npm/oldlib@1.0.0", type: "library", name: "oldlib", version: "1.0.0", purl: "pkg:npm/oldlib@1.0.0", licenses: [{ license: { id: "GPL-3.0-only" } }] },
    { "bom-ref": "pkg:npm/cleanlib@2.0.0", type: "library", name: "cleanlib", version: "2.0.0", purl: "pkg:npm/cleanlib@2.0.0", licenses: [{ license: { id: "MIT" } }] },
    { "bom-ref": "root-app", type: "application", name: "korrith" },
  ],
  vulnerabilities: [
    {
      id: "CVE-2021-23337",
      ratings: [{ severity: "high", score: 7.2, method: "CVSSv31" }],
      affects: [{ ref: "pkg:npm/lodash@4.17.20", versions: [{ version: "4.17.20", status: "affected" }, { version: "4.17.21", status: "unaffected" }] }],
    },
    {
      id: "CVE-2023-0464",
      ratings: [{ severity: "medium", score: 5.3, method: "CVSSv31" }],
      affects: [{ ref: "pkg:apk/openssl@3.1.0" }],
    },
  ],
});

async function main() {
  // 1) The component parser maps the CycloneDX inventory, excluding the scan root.
  const bom = JSON.parse(CDX_FIXTURE);
  const comps = parseCycloneDxComponents(bom);
  check(comps.length === 4, `expected 4 components (metadata root excluded), got ${comps.length}`);
  check(!comps.some((c) => c.ref === "root-app"), "the metadata root component must be excluded from the inventory");
  const lodash = comps.find((c) => c.name === "lodash");
  check(lodash?.version === "4.17.20" && lodash?.license === "MIT" && lodash?.kind === "library", `lodash component malformed: ${JSON.stringify(lodash)}`);
  const openssl = comps.find((c) => c.name === "openssl");
  check(openssl?.kind === "os" && openssl?.license === "OpenSSL", `openssl should be an OS package: ${JSON.stringify(openssl)}`);

  // 1a) OS vs language classification by purl ecosystem.
  check(classifyComponentKind("apk") === "os" && classifyComponentKind("deb") === "os" && classifyComponentKind("rpm") === "os", "apk/deb/rpm are OS packages");
  check(classifyComponentKind("npm") === "library" && classifyComponentKind("gobinary") === "library" && classifyComponentKind("pypi") === "library", "npm/go/pypi are language dependencies");

  // 1b) The vulnerability parser maps CVEs to their affected component bom-ref.
  const vulns = parseCycloneDxVulns(bom);
  check(vulns.length === 2, `expected 2 vulnerabilities, got ${vulns.length}`);
  const vLodash = vulns.find((v) => v.id === "CVE-2021-23337");
  check(vLodash?.ref === "pkg:npm/lodash@4.17.20" && vLodash?.severity === "high" && vLodash?.fixedVersion === "4.17.21", `lodash vuln malformed: ${JSON.stringify(vLodash)}`);
  const vSsl = vulns.find((v) => v.id === "CVE-2023-0464");
  check(vSsl?.fixedVersion === null, `openssl vuln has no published fix, got fixedVersion=${vSsl?.fixedVersion}`);

  // 1c) VEX defaults: a published fix is "affected" (clearly affected, remediation
  //     available); no published fix is "under_investigation"; never not_affected.
  check(vexStatusFor({ id: "x", ref: "r", severity: "high", fixedVersion: "1.2.3" }) === "affected", "a vuln with a fix should be affected");
  check(vexStatusFor({ id: "x", ref: "r", severity: "high", fixedVersion: null }) === "under_investigation", "a vuln with no fix should default to under_investigation");

  // 1d) Copyleft detection flags GPL/AGPL/LGPL families, not permissive licenses.
  check(isCopyleftLicense("GPL-3.0-only") && isCopyleftLicense("AGPL-3.0") && isCopyleftLicense("LGPL-2.1"), "GPL/AGPL/LGPL are copyleft");
  check(!isCopyleftLicense("MIT") && !isCopyleftLicense("Apache-2.0") && !isCopyleftLicense(null), "permissive/empty licenses are not copyleft");

  // 1e) The summary cross-references the inventory + CVEs into honest counts.
  const { summary, vex } = summarizeSbom(comps, vulns, { scanned: ["x"], notScanned: [], scanners: ["trivy"] }, "generated");
  check(summary.componentCount === 4, `summary componentCount should be 4, got ${summary.componentCount}`);
  check(summary.byType.library === 3 && summary.byType.os === 1, `byType wrong: ${JSON.stringify(summary.byType)}`);
  check(summary.withCves === 2, `2 components carry a known CVE, got ${summary.withCves}`);
  check(summary.vex.affected === 1 && summary.vex.under_investigation === 1, `VEX breakdown wrong: ${JSON.stringify(summary.vex)}`);
  check(summary.vex.not_affected === 0 && summary.vex.fixed === 0, "no component is auto not_affected or auto fixed");
  check(summary.copyleft.length === 1 && summary.copyleft[0] === "GPL-3.0-only", `copyleft should be [GPL-3.0-only], got ${JSON.stringify(summary.copyleft)}`);
  check(summary.licenses.find((l) => l.name === "MIT")?.count === 2, "MIT should be counted twice across the inventory");
  check(vex.length === 2 && vex[0].cves.length >= 1, "the VEX component list should carry the affected components and their CVEs");

  // 5c) Dependency reachability context (is the package even used), NOT exploitability.
  //     With no index the split is unavailable and every label is reachability unknown
  //     (no fabricated direct/transitive). With injected signals the npm components are
  //     classified honestly and the OS package is reachability unknown.
  check(summary.reachability.available === false, "with no reachability index the split must be unavailable (all unknown), never fabricated");
  const ix = buildReachabilityIndex("/tmp/x", { direct: new Set(["lodash"]), imported: new Set(["lodash"]) });
  const { summary: rsum, vex: rvex } = summarizeSbom(comps, vulns, { scanned: ["x"], notScanned: [], scanners: ["trivy"] }, "generated", ix);
  check(rsum.reachability.available === true, "an injected reachability index must mark the split available");
  check(rsum.reachability.directImported === 1, `lodash (direct + imported) should be the 1 direct-imported npm component, got ${rsum.reachability.directImported}`);
  check(rsum.reachability.unknown >= 1, "the OS package (non-npm) must classify as reachability unknown, never transitive");
  const lodashVex = rvex.find((v) => v.name === "lodash");
  check(lodashVex?.reachability === "direct, imported", `the lodash VEX component must carry its reachability label, got ${lodashVex?.reachability}`);
  // The VEX status stays under_investigation regardless of reachability: reachability is
  // usage context, never an exploitability verdict.
  check(rvex.every((v) => v.cves.every((c) => c.vex !== "not_affected")), "reachability context must never flip a VEX status to not_affected");

  // 1f) License posture HONESTY: licensedCount (N) counts only the components whose
  //     license the scanner resolved, never the full inventory (M), and the copyleft
  //     assessment is over that resolved subset.
  const { summary: subset } = summarizeSbom(
    [
      { ref: "a", name: "a", version: "1", kind: "library", license: "MIT", purlType: "npm" },
      { ref: "b", name: "b", version: "1", kind: "library", license: "GPL-3.0-only", purlType: "npm" },
      { ref: "c", name: "c", version: "1", kind: "library", license: null, purlType: "npm" },
    ],
    [],
    { scanned: ["x"], notScanned: [], scanners: ["trivy"] },
    "generated"
  );
  check(subset.componentCount === 3 && subset.licensedCount === 2, `license posture must report N of M: got N=${subset.licensedCount} of M=${subset.componentCount}, expected 2 of 3`);
  check(subset.copyleft.length === 1 && subset.copyleft[0] === "GPL-3.0-only", "copyleft must be assessed over the resolved subset only");

  // 2) runSbom records the run as an estate-only inventory + a coverage event.
  const org = await prisma.org.create({ data: { name: `SBOM Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "SBOM Client", status: "active" } });

  const r = await runSbom(orgId, { runTrivy: async () => CDX_FIXTURE });
  check(r.summary.status === "generated", `a real inventory should read status "generated", got ${r.summary.status}`);
  check(r.summary.componentCount === 4, `runSbom should inventory 4 components, got ${r.summary.componentCount}`);
  check(r.summary.withCves === 2, `runSbom should report 2 components with CVEs, got ${r.summary.withCves}`);
  check(r.bom != null, "runSbom should carry the CycloneDX document for export");

  // 2a) The state reads back honestly and the export document is available.
  check(await sbomHasRun(orgId), "sbomHasRun should be true after a real inventory run");
  const st = await sbomState(orgId);
  check(st?.status === "generated" && st?.componentCount === 4, `sbomState should read the generated inventory, got ${JSON.stringify(st)}`);
  check(st?.vexList.length === 2, `sbomState should carry the affected-component list, got ${st?.vexList.length}`);
  const doc = await latestSbomDocument(orgId);
  check(doc != null && (doc as Record<string, unknown>).bomFormat === "CycloneDX", "the export document should be the real CycloneDX BOM");

  // 3) Findings discipline: the SBOM raises a finding ONLY for the copyleft license,
  //    and NEVER duplicates the CVEs as new findings (those stay owned by vuln-scan).
  const sbomInsights = await prisma.insight.findMany({ where: { orgId, sourceAgent: SBOM_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(sbomInsights.length === 1, `the SBOM should raise exactly one finding (the copyleft license), got ${sbomInsights.length}`);
  check(/copyleft/i.test(sbomInsights[0]?.title ?? ""), `the one SBOM finding should be the copyleft license note, got "${sbomInsights[0]?.title}"`);
  check(!sbomInsights.some((i) => /CVE-\d{4}-\d+/.test(i.title)), "the SBOM must never raise a CVE as its own finding (vuln-scan owns the CVEs)");
  check(sbomInsights.every((i) => i.entityType === "platform" && i.entityId === orgId), "SBOM findings must be estate-scoped (platform/orgId)");

  // 4) A client NEVER sees the SBOM findings or inventory.
  const clientFindings = await insightsForClient(orgId, client.id, []);
  check(!clientFindings.some((f) => f.sourceAgent === SBOM_AGENT), "a client view leaked an estate SBOM finding");

  // 5) The agent card is live for the estate only; a client reads roadmap.
  const estCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "sbom");
  const cliCard = (await externalAgentsForScope(orgId, { kind: "client", clientId: client.id, clientName: "Client" })).find((a) => a.id === "sbom");
  check(estCard?.state === "live", `estate sbom card should be live, got ${estCard?.state}`);
  check(/4 components inventoried/.test(estCard?.note ?? ""), `estate card note should report the real component count, got "${estCard?.note}"`);
  check(cliCard?.state === "coming-soon", `a client sbom card should read roadmap (coming-soon), got ${cliCard?.state}`);

  // 6) A re-run supersedes the prior finding set rather than piling up.
  await runSbom(orgId, { runTrivy: async () => CDX_FIXTURE });
  const after = await prisma.insight.count({ where: { orgId, sourceAgent: SBOM_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(after === 1, `a re-run should keep the current set at 1 (the copyleft note), got ${after}`);

  // 7) A scanner that could not run reads "unavailable" - never a clean empty
  //    inventory - and raises the honest coverage-unavailable finding. Per the Layer 2
  //    verification loop, an unavailable scan NEVER resolves a prior real finding (no
  //    fake closure off a scan that did not run), so the earlier copyleft finding stays
  //    open alongside the new coverage-unavailable gap.
  const failRun = await runSbom(orgId, { skip: true });
  check(failRun.summary.status === "unavailable", `a scan that could not run must read "unavailable", got ${failRun.summary.status}`);
  check(failRun.bom === null, "an unavailable run carries no exportable document");
  check(!(await sbomHasRun(orgId)), "an unavailable run is NOT a successful inventory");
  const failCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "sbom");
  check(failCard?.state === "unavailable", `an unavailable estate sbom card should read unavailable, got ${failCard?.state}`);
  check(failCard?.state !== "live", "an unavailable run must never read live");
  const failInsights = await prisma.insight.findMany({ where: { orgId, sourceAgent: SBOM_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(failInsights.some((i) => /coverage unavailable/i.test(i.title)), `an unavailable run should raise the coverage-unavailable finding, got ${JSON.stringify(failInsights.map((i) => i.title))}`);
  check(failInsights.some((i) => /copyleft/i.test(i.title)), "an unavailable run must NOT resolve the prior copyleft finding (no fake closure off a scan that did not run)");
  // The export degrades honestly: no document is fabricated for an unavailable run,
  // but the prior real document (from the earlier successful run) is unaffected.
  const cliExport = (await externalAgentsForScope(orgId, { kind: "client", clientId: client.id, clientName: "Client" })).find((a) => a.id === "sbom");
  check(cliExport?.state === "coming-soon", "a client always reads sbom as roadmap, even after an estate failure");

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`SBOM FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("SBOM OK: parses a real CycloneDX inventory (component, version, OS vs language, license), cross-references CVEs with an honest VEX status (affected with a fix, under_investigation without, never auto not_affected), records an estate-only run a client never sees, raises a finding only for a copyleft license or unavailable coverage (never duplicating the CVEs), exports the real CycloneDX, and degrades honestly when the scanner cannot run.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
