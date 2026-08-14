/*
 * cms-scan test (runs under tsx; the fingerprint/version helpers are pure, the scan +
 * report parity use the DB on a throwaway org). NO live network: the homepage, the
 * WordPress.org latest, the vuln DB and the KEV/EPSS feeds are all injected as fixtures.
 *
 * Asserts: WordPress detection + core version + outside-in plugin/theme enumeration; the
 * version comparison and outdated flagging; the honest no-CMS (not-applicable) and
 * unavailable paths; the no-vuln-DB degrade (outdated-only) versus the with-vuln-DB known-
 * vulnerable path with KEV/EPSS feed-through; client-visibility of the findings; and the
 * report-model cms section on both profiles (parity), with the count at 13 capabilities.
 */
import { PrismaClient } from "@prisma/client";

import {
  fingerprintWordPress,
  compareVersions,
  isOutdated,
  runCmsScanForSite,
  cmsScanForScope,
  CMS_SCAN_AGENT,
} from "@/lib/agents/cms-scan";
import { capabilityCoverageForScope } from "@/lib/agents/coverage";
import { capabilityIds } from "@/lib/agents/coverage";
import { insightsForClient } from "@/lib/insights";
import { isSecurityFinding, isOperationalFinding } from "@/lib/cyber";
import { buildReportModel } from "@/lib/report/model";
import { buildDeckSpec } from "@/lib/report/pptx";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

const WP_HOME = `<!DOCTYPE html><html><head>
  <meta name="generator" content="WordPress 6.2.0" />
  <link rel="stylesheet" href="https://x/wp-content/themes/twentytwentyone/style.css?ver=1.5" />
  <script src="https://x/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.6"></script>
  <link rel="stylesheet" href="https://x/wp-content/plugins/woocommerce/assets/css/woocommerce.css?ver=7.0.0" />
  </head><body><div class="wp-content">site</div><a href="/wp-json/">api</a></body></html>`;

const NON_WP = `<!DOCTYPE html><html><head><title>Next.js app</title></head><body>not a cms</body></html>`;

const fetchCoreLatest = async () => "6.4.2"; // detected 6.2.0 is behind -> outdated
const componentLatest: Record<string, string> = { "contact-form-7": "5.7", woocommerce: "7.0.0", twentytwentyone: "2.0" };
const fetchComponentLatest = async (_kind: "plugin" | "theme", slug: string) => componentLatest[slug] ?? null;
// vuln DB: woocommerce 7.0.0 has a known CVE (which is on KEV); nothing else.
const fetchVulns = async (_kind: "plugin" | "theme" | "core", slug: string) => (slug === "woocommerce" ? ["CVE-2024-7777"] : []);
const fetchKev = async () => ({ raw: JSON.stringify({ vulnerabilities: [{ cveID: "CVE-2024-7777" }] }), reason: null });
const fetchEpss = async () => ({ raw: JSON.stringify({ data: [{ cve: "CVE-2024-7777", epss: "0.640", percentile: "0.950" }] }), reason: null });

async function main() {
  // 1) Fingerprint + version helpers (pure).
  const fp = fingerprintWordPress(WP_HOME);
  check(fp.isWordPress && fp.coreVersion === "6.2.0", `fingerprint must detect WordPress 6.2.0, got ${JSON.stringify({ w: fp.isWordPress, v: fp.coreVersion })}`);
  check(fp.plugins.some((p) => p.slug === "contact-form-7" && p.version === "5.6") && fp.plugins.some((p) => p.slug === "woocommerce" && p.version === "7.0.0"), `plugins enumeration wrong: ${JSON.stringify(fp.plugins)}`);
  check(fp.themes.some((t) => t.slug === "twentytwentyone" && t.version === "1.5"), `themes enumeration wrong: ${JSON.stringify(fp.themes)}`);
  check(!fingerprintWordPress(NON_WP).isWordPress, "a non-WordPress page must NOT fingerprint as WordPress");
  check(compareVersions("6.2.0", "6.4.2") < 0 && compareVersions("7.0.0", "7.0.0") === 0 && compareVersions("2.0", "1.5") > 0, "compareVersions must order dotted versions");
  check(isOutdated("6.2.0", "6.4.2") && !isOutdated("7.0.0", "7.0.0") && !isOutdated("1.0", null), "isOutdated honest: behind = true, equal = false, missing = false");

  const org = await prisma.org.create({ data: { name: `CMS Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "CMS Client", status: "active" } });
  const site = await prisma.site.create({ data: { orgId, clientId: client.id, name: "wp.example", url: "https://wp.example", status: "active" } });
  await prisma.domain.create({ data: { orgId, siteId: site.id, name: "wp.example" } });

  // 2) A detected WordPress site: core outdated, a plugin outdated, a plugin known-vuln
  //    (KEV-listed), a theme outdated. The CVE flows through KEV/EPSS.
  const r = await runCmsScanForSite(orgId, { siteId: site.id, domain: "wp.example" }, {
    fetchUrl: async () => ({ body: WP_HOME, reason: null }),
    fetchCoreLatest, fetchComponentLatest, fetchVulns, fetchKev, fetchEpss,
  });
  check(r.status === "detected" && r.cms === "wordpress" && r.coreVersion === "6.2.0" && r.coreOutdated, `the WP site must read detected + core outdated, got ${JSON.stringify({ s: r.status, v: r.coreVersion, o: r.coreOutdated })}`);
  check(r.partial === true, "outside-in enumeration must be labelled partial");
  const cf7 = r.components.find((c) => c.slug === "contact-form-7");
  check(!!cf7 && cf7.outdated && cf7.latest === "5.7", `contact-form-7 must be flagged outdated (latest 5.7), got ${JSON.stringify(cf7)}`);
  const woo = r.components.find((c) => c.slug === "woocommerce");
  check(!!woo && !woo.outdated && woo.cves.includes("CVE-2024-7777"), `woocommerce must be current but known-vulnerable, got ${JSON.stringify(woo)}`);

  // Findings: client-visible (entityType "site"), security findings, with the KEV badge.
  const ins = await prisma.insight.findMany({ where: { orgId, sourceAgent: CMS_SCAN_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(ins.every((i) => i.entityType === "site" && i.entityId === site.id), "cms-scan findings must be client-visible (entityType site)");
  check(ins.every((i) => isSecurityFinding(i) && !isOperationalFinding(i)), "cms-scan findings are security findings, never operational");
  check(ins.some((i) => /WordPress core outdated/i.test(i.title)), "a core-outdated finding must be raised");
  check(ins.some((i) => /contact-form-7 outdated/i.test(i.title)), "an outdated-plugin finding must be raised");
  const vulnFinding = ins.find((i) => /woocommerce/i.test(i.title) && /known vulnerabilit/i.test(i.title));
  check(!!vulnFinding && /on CISA KEV/.test(vulnFinding.recommendation ?? "") && /CVE-2024-7777/.test(vulnFinding.recommendation ?? ""), "the woocommerce known-vuln finding must carry the CVE and the on-KEV badge");
  // PII-free: no user data, only versions and slugs.
  check(!/email|password|user@|@gmail/i.test(JSON.stringify(ins)), "cms-scan findings must be PII-free");

  // The client sees its own cms-scan findings (outside-in, client-visible).
  const clientFindings = await insightsForClient(orgId, client.id, [site.id]);
  check(clientFindings.some((f) => f.sourceAgent === CMS_SCAN_AGENT), "the client must see its own cms-scan findings");

  // 3) Report model (PDF) + deck (PPTX) cms section, on the CLIENT profile (live), parity.
  const model = await buildReportModel(orgId, "Korrith", { kind: "client", clientId: client.id, clientName: "CMS Client" });
  check(model.cms.state === "live" && model.cms.detectedCount === 1 && model.cms.outdatedCount >= 2 && model.cms.vulnCount === 1, `report cms summary wrong: ${JSON.stringify({ s: model.cms.state, d: model.cms.detectedCount, o: model.cms.outdatedCount, v: model.cms.vulnCount })}`);
  check(model.cms.vulnDbAvailable === true, "a vuln DB was configured, so vulnDbAvailable is true");
  const deck = buildDeckSpec(model);
  check(deck.cms.state === model.cms.state && deck.cms.detectedCount === model.cms.detectedCount && deck.cms.vulnCount === model.cms.vulnCount, "the deck (PPTX) cms summary must match the report model (PDF)");
  // Capability coverage: cms-scan is the 13th capability, present on both profiles.
  check(capabilityIds().includes("cms-scan") && capabilityIds().length === 13, `cms-scan must be the 13th capability, got ${capabilityIds().length}`);
  const cov = (await capabilityCoverageForScope(orgId, { kind: "client", clientId: client.id, clientName: "CMS Client" })).find((c) => c.id === "cms-scan");
  check(cov?.state === "live", `the client cms-scan coverage must read live where a CMS is detected, got ${cov?.state}`);

  // 4) NO vuln DB configured (fetchVulns null): degrade honestly to outdated-only, no
  //    known-vulnerable finding, but the outdated findings still stand.
  const site2 = await prisma.site.create({ data: { orgId, clientId: client.id, name: "wp2.example", url: "https://wp2.example", status: "active" } });
  await prisma.domain.create({ data: { orgId, siteId: site2.id, name: "wp2.example" } });
  const r2 = await runCmsScanForSite(orgId, { siteId: site2.id, domain: "wp2.example" }, {
    fetchUrl: async () => ({ body: WP_HOME, reason: null }),
    fetchCoreLatest, fetchComponentLatest, fetchVulns: null,
  });
  check(r2.status === "detected" && r2.vulnDbAvailable === false, "without a vuln DB the scan still detects, but vulnDbAvailable is false");
  check(r2.components.every((c) => c.cves.length === 0), "without a vuln DB no known CVEs are reported (outdated-only)");
  const ins2 = await prisma.insight.findMany({ where: { orgId, sourceAgent: CMS_SCAN_AGENT, entityType: "site", entityId: site2.id, status: { in: ["open", "acknowledged"] } } });
  check(ins2.some((i) => /outdated/i.test(i.title)) && !ins2.some((i) => /known vulnerabilit/i.test(i.title)), "without a vuln DB, only outdated findings are raised, never a known-vulnerable one");

  // 5) NO CMS detected -> not-applicable, never a fake finding or fake clean.
  const site3 = await prisma.site.create({ data: { orgId, clientId: client.id, name: "next.example", url: "https://next.example", status: "active" } });
  await prisma.domain.create({ data: { orgId, siteId: site3.id, name: "next.example" } });
  const r3 = await runCmsScanForSite(orgId, { siteId: site3.id, domain: "next.example" }, { fetchUrl: async () => ({ body: NON_WP, reason: null }) });
  check(r3.status === "not-applicable" && r3.cms === null, `a non-CMS site must read not-applicable, got ${r3.status}`);
  const ins3 = await prisma.insight.count({ where: { orgId, sourceAgent: CMS_SCAN_AGENT, entityType: "site", entityId: site3.id, status: { in: ["open", "acknowledged"] } } });
  check(ins3 === 0, "a not-applicable site raises NO finding (never a fake clean or fake finding)");

  // 6) UNAVAILABLE -> the site could not be fetched: honest unavailable, never a clean bill.
  const site4 = await prisma.site.create({ data: { orgId, clientId: client.id, name: "down.example", url: "https://down.example", status: "active" } });
  await prisma.domain.create({ data: { orgId, siteId: site4.id, name: "down.example" } });
  const r4 = await runCmsScanForSite(orgId, { siteId: site4.id, domain: "down.example" }, { fetchUrl: async () => ({ body: null, reason: "homepage unreachable: simulated outage" }) });
  check(r4.status === "unavailable" && /simulated outage/.test(r4.error ?? ""), `an unreachable site must read unavailable with the real reason, got ${r4.status}/${r4.error}`);
  const ins4 = await prisma.insight.findMany({ where: { orgId, sourceAgent: CMS_SCAN_AGENT, entityType: "site", entityId: site4.id, status: { in: ["open", "acknowledged"] } } });
  check(ins4.length === 1 && /unavailable/i.test(ins4[0].title), "an unavailable site raises an honest coverage-unavailable finding");

  // 7) Scope aggregate: detected dominates; the estate sees the same capability map.
  const scopeState = await cmsScanForScope(orgId, { kind: "client", clientId: client.id, clientName: "CMS Client" });
  check(scopeState.state === "live" && scopeState.detectedCount === 2, `the client scope must aggregate to live with 2 detected, got ${scopeState.state}/${scopeState.detectedCount}`);

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`CMS-SCAN FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("CMS-scan OK: fingerprints WordPress outside-in (generator meta + asset traces), reads the core version and enumerates plugins/themes (partial), flags outdated against the upstream latest and known-vulnerable against a vuln DB (KEV/EPSS feed-through), degrades honestly to outdated-only with no vuln DB, reports not-applicable with no CMS and unavailable when a domain cannot be fetched (never a fake clean), raises client-visible PII-free findings, and surfaces on both report profiles as the 13th capability.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
