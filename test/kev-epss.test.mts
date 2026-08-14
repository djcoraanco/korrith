/*
 * KEV + EPSS prioritization test (runs under tsx; the pure parsers/priority need no DB,
 * the enrichment + report parity use the DB on a throwaway org). NO live network: the KEV
 * and EPSS feeds are injected as fixtures.
 *
 * Asserts:
 *   - the KEV and EPSS parsers map representative feed output and reject bad bodies (null,
 *     so a bad feed reads unavailable, never empty-but-clean);
 *   - the combined priority sorts a reachable + KEV-listed + high-EPSS CVE to the very top;
 *   - the badge text is honest: on KEV, EPSS present, "no EPSS data" (CVE absent from the
 *     feed), and "feed unavailable" (the feed could not be read);
 *   - enrichment caches each feed once, attaches per CVE, and degrades to honest-
 *     unavailable when a feed is unreachable, leaving the base CVE findings intact;
 *   - the badge, the re-ranked roadmap and the KEV/EPSS summary flow to the report model
 *     (PDF) and the deck (PPTX) on the estate, and a client carries none.
 */
import { PrismaClient } from "@prisma/client";

import {
  parseKevCatalog,
  parseEpssResponse,
  parseEpssCsv,
  cvePriorityScore,
  kevEpssBadge,
  enrichCveFindings,
  isCveId,
} from "@/lib/agents/kev-epss";
import { runVulnScan, vulnScanState, VULN_SCAN_AGENT } from "@/lib/agents/vuln-scan";
import { buildReportModel } from "@/lib/report/model";
import { buildDeckSpec } from "@/lib/report/pptx";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

// A representative Trivy fs result with three CVE findings of different urgency.
const TRIVY = JSON.stringify({
  Results: [
    {
      Target: "package-lock.json",
      Vulnerabilities: [
        { VulnerabilityID: "CVE-2024-0001", PkgName: "left-pad", InstalledVersion: "1.0.0", FixedVersion: "1.0.1", Severity: "HIGH", Title: "Prototype pollution", PrimaryURL: "https://x/CVE-2024-0001" },
        { VulnerabilityID: "CVE-2024-0002", PkgName: "lodash", InstalledVersion: "4.17.0", FixedVersion: "4.17.21", Severity: "CRITICAL", Title: "ReDoS", PrimaryURL: "https://x/CVE-2024-0002" },
        { VulnerabilityID: "CVE-2024-0003", PkgName: "minimist", InstalledVersion: "1.2.0", FixedVersion: "1.2.6", Severity: "MEDIUM", Title: "Prototype pollution", PrimaryURL: "https://x/CVE-2024-0003" },
      ],
    },
  ],
});

// KEV lists only CVE-2024-0001 (exploited in the wild). EPSS has 0001 (high) and 0002
// (low); 0003 is absent, so it reads "no EPSS data".
const KEV_FIXTURE = JSON.stringify({ vulnerabilities: [{ cveID: "CVE-2024-0001" }, { cveID: "CVE-2099-9999" }] });
const EPSS_FIXTURE = JSON.stringify({ status: "OK", data: [{ cve: "CVE-2024-0001", epss: "0.920", percentile: "0.990" }, { cve: "CVE-2024-0002", epss: "0.020", percentile: "0.300" }] });

const fetchKevOk = async () => ({ raw: KEV_FIXTURE, reason: null });
const fetchEpssOk = async () => ({ raw: EPSS_FIXTURE, reason: null });
const fetchKevDown = async () => ({ raw: null, reason: "CISA KEV feed unreachable: simulated outage" });
const fetchEpssDown = async () => ({ raw: null, reason: "EPSS feed unreachable: simulated outage" });

async function main() {
  // 1) Parsers.
  const kev = parseKevCatalog(KEV_FIXTURE);
  check(kev != null && kev.has("CVE-2024-0001") && !kev.has("CVE-2024-0002"), "parseKevCatalog must map the KEV cve set");
  check(parseKevCatalog("not json") === null && parseKevCatalog("{}") === null, "a bad/empty KEV body parses to null (drives unavailable)");
  const epss = parseEpssResponse(EPSS_FIXTURE);
  check(epss != null && Math.abs((epss.get("CVE-2024-0001")?.probability ?? 0) - 0.92) < 1e-9, "parseEpssResponse must map the EPSS probability");
  check(epss != null && !epss.has("CVE-2024-0003"), "an absent CVE is simply not in the EPSS map (no fabricated zero)");
  check(parseEpssResponse("nope") === null, "a bad EPSS body parses to null");
  const csv = parseEpssCsv("#model\ncve,epss,percentile\nCVE-2024-0001,0.5,0.8\n");
  check(csv != null && csv.get("CVE-2024-0001")?.probability === 0.5, "parseEpssCsv must map the bulk CSV");
  check(isCveId("CVE-2024-0001") && !isCveId("GHSA-xxxx-yyyy-zzzz"), "isCveId distinguishes CVE from GHSA");

  // 2) Combined priority: a reachable + KEV + high-EPSS CVE sorts above all others.
  const top = cvePriorityScore({ reachability: "direct, imported", onKev: true, epss: { probability: 0.92, percentile: 0.99 }, severity: "high" });
  const mid = cvePriorityScore({ reachability: "direct, imported", onKev: false, epss: { probability: 0.02, percentile: 0.3 }, severity: "critical" });
  const low = cvePriorityScore({ reachability: "transitive", onKev: false, epss: null, severity: "medium" });
  check(top > mid && mid > low, `priority must rank KEV+high-EPSS > non-KEV critical > transitive medium, got ${top}/${mid}/${low}`);

  // 3) Badge honesty.
  check(/on CISA KEV/.test(kevEpssBadge({ onKev: true, epss: { probability: 0.5, percentile: 0.8 } }, true)), "badge must show on CISA KEV");
  check(/EPSS 0\.500 \(80th percentile\)/.test(kevEpssBadge({ onKev: false, epss: { probability: 0.5, percentile: 0.8 } }, true)), "badge must show the EPSS probability and percentile");
  check(/no EPSS data for this CVE/.test(kevEpssBadge({ onKev: false, epss: null }, true)), "a CVE absent from EPSS reads 'no EPSS data', never zero risk");
  check(/EPSS enrichment unavailable/.test(kevEpssBadge({ onKev: false, epss: null }, false)), "an unavailable EPSS feed reads 'EPSS enrichment unavailable'");

  // 4) enrichCveFindings caches once, attaches per CVE, and degrades honestly.
  const empty = await enrichCveFindings([], { fetchKev: fetchKevOk, fetchEpss: fetchEpssOk });
  check(!empty.attempted && empty.cveCount === 0, "no CVEs to enrich is attempted=false, not unavailable");
  const enr = await enrichCveFindings(["CVE-2024-0001", "CVE-2024-0002", "CVE-2024-0003", "cve-2024-0001"], { fetchKev: fetchKevOk, fetchEpss: fetchEpssOk });
  check(enr.attempted && enr.kevAvailable && enr.epssAvailable, "enrichment with both feeds is available");
  check(enr.cveCount === 3 && enr.kevCount === 1, `enrichment must dedupe to 3 CVEs, 1 on KEV, got ${enr.cveCount}/${enr.kevCount}`);
  check(enr.byId["CVE-2024-0001"].onKev === true && Math.abs((enr.byId["CVE-2024-0001"].epss?.probability ?? 0) - 0.92) < 1e-9, "CVE-0001 is on KEV with its EPSS");
  check(enr.byId["CVE-2024-0003"].onKev === false && enr.byId["CVE-2024-0003"].epss === null, "CVE-0003 is not on KEV and has no EPSS data");
  const down = await enrichCveFindings(["CVE-2024-0001"], { fetchKev: fetchKevDown, fetchEpss: fetchEpssDown });
  check(down.attempted && !down.kevAvailable && !down.epssAvailable, "both feeds down reads unavailable for the sweep");
  check(/simulated outage/.test(down.kevReason ?? "") && /simulated outage/.test(down.epssReason ?? ""), "the real feed reason is carried, never fabricated");
  check(down.byId["CVE-2024-0001"].onKev === false && down.byId["CVE-2024-0001"].epss === null, "a down feed never fabricates a KEV flag or EPSS score");

  // 5) End to end: runVulnScan enriches, re-ranks, badges, and flows to the report.
  const org = await prisma.org.create({ data: { name: `KEV Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "KEV Client", status: "active" } });

  const r = await runVulnScan(orgId, { runNpmAudit: async () => "{}", runTrivy: async () => TRIVY, fetchKev: fetchKevOk, fetchEpss: fetchEpssOk });
  check(r.status === "found" && r.findings.length === 3, `runVulnScan should surface 3 CVE findings, got ${r.status}/${r.findings.length}`);
  // Re-rank: the KEV-listed CVE leads the finding queue.
  check(r.findings[0].id === "CVE-2024-0001" && r.findings[0].onKev === true, `the KEV CVE must lead the priority queue, got ${r.findings[0].id}`);
  const st = await vulnScanState(orgId);
  check(st != null && st.kevAvailable && st.epssAvailable && st.cveCount === 3 && st.kevCount === 1, `state must carry the enrichment summary, got ${JSON.stringify({ k: st?.kevAvailable, e: st?.epssAvailable, c: st?.cveCount, kc: st?.kevCount })}`);
  const insights = await prisma.insight.findMany({ where: { orgId, sourceAgent: VULN_SCAN_AGENT, status: { in: ["open", "acknowledged"] } } });
  const kevIns = insights.find((i) => /CVE-2024-0001/.test(i.title));
  check(!!kevIns && /on CISA KEV/.test(kevIns.recommendation ?? "") && /EPSS 0\.920/.test(kevIns.recommendation ?? ""), "the KEV CVE finding must carry the on-KEV + EPSS badge");
  const noEpssIns = insights.find((i) => /CVE-2024-0003/.test(i.title));
  check(!!noEpssIns && /no EPSS data for this CVE/.test(noEpssIns.recommendation ?? ""), "a CVE absent from EPSS must read 'no EPSS data'");

  // Report model (PDF) and deck (PPTX): the KEV summary + re-ranked roadmap with badges.
  const model = await buildReportModel(orgId, "Korrith", { kind: "estate" });
  check(model.sbom.reachability.kev.kevAvailable && model.sbom.reachability.kev.kevCount === 1 && model.sbom.reachability.kev.cveCount === 3, `report KEV summary wrong: ${JSON.stringify(model.sbom.reachability.kev)}`);
  const rm = model.layer2Roadmap;
  check(rm.length >= 3 && /CVE-2024-0001/.test(rm[0].title), `the roadmap must lead with the KEV CVE, got ${rm[0]?.title}`);
  check(rm[0].kevEpss != null && /on CISA KEV/.test(rm[0].kevEpss), "the lead roadmap entry must carry the KEV badge");
  const deck = buildDeckSpec(model);
  const drm = deck.layer2Roadmap;
  check(drm[0].title === rm[0].title && drm[0].kevEpss === rm[0].kevEpss, "the deck (PPTX) roadmap lead + badge must match the report model (PDF)");
  check(deck.sbom.reachability.kev.kevCount === model.sbom.reachability.kev.kevCount, "the deck KEV summary must match the model (parity)");
  // A client carries no SCA/KEV data (vuln-scan is estate-only).
  const clientModel = await buildReportModel(orgId, "Korrith", { kind: "client", clientId: client.id, clientName: "KEV Client" });
  check(clientModel.sbom.reachability.kev.cveCount === 0 && clientModel.sbom.reachability.kev.attempted === false, "a client report must carry no KEV enrichment");

  // 6) Feed-unavailable path through runVulnScan: enrichment unavailable, base intact.
  const r2 = await runVulnScan(orgId, { runNpmAudit: async () => "{}", runTrivy: async () => TRIVY, fetchKev: fetchKevDown, fetchEpss: fetchEpssDown });
  check(r2.findings.length === 3, "the base CVE findings stand even when the enrichment feeds are down");
  const st2 = await vulnScanState(orgId);
  check(st2 != null && st2.enrichmentAttempted && !st2.kevAvailable && !st2.epssAvailable && /simulated outage/.test(st2.kevReason ?? ""), "a down sweep reads enrichment unavailable with the real reason");
  const model2 = await buildReportModel(orgId, "Korrith", { kind: "estate" });
  check(!model2.sbom.reachability.kev.kevAvailable && model2.sbom.reachability.kev.cveCount === 3, "the report shows enrichment unavailable but keeps the CVE count");

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`KEV-EPSS FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("KEV-EPSS OK: KEV/EPSS parsers map real feed output and reject bad bodies; the combined priority ranks a reachable + KEV-listed + high-EPSS CVE to the top; the badge is honest (on KEV, EPSS present, no EPSS data, feed unavailable); enrichment caches each feed once, attaches per CVE, and degrades to honest-unavailable with the real reason while the base CVE findings stand; and the badge, the re-ranked roadmap and the KEV/EPSS summary flow to the report model (PDF) and the deck (PPTX) on the estate, with a client carrying none.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
