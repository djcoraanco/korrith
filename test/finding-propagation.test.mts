/*
 * Per-client finding propagation guard (Task 3). A sweep scans each client's own
 * domains (outside-in / Layer 1) and the estate's own box (host-internal / Layer 2).
 * Two finding classes with different homes:
 *   - Client-owned (outside-in, entityType "site"): headers, TLS, exposed services,
 *     plugins-outdated (cms-scan), servers/EOL, etc. They belong to the client whose
 *     domain was scanned: they appear on THAT client's page and report attributed to
 *     it, and ALSO aggregate up to the estate.
 *   - Estate-owned (host-internal, entityType "platform"): crowdsec, estate SAST/SBOM/
 *     identity-access, host-malware. Estate only: they NEVER appear on a client page,
 *     and the client shows those capabilities as the honest client-host-agent roadmap.
 *
 * The guard fails if a client-owned finding is missing from its client view (page,
 * PDF model or PPTX deck) or an estate-internal finding leaks to a client.
 */
import { PrismaClient } from "@prisma/client";

import { insightsForClient } from "@/lib/insights";
import { isOperationalFinding, isHostLinkageFinding } from "@/lib/cyber";
import { capabilityCoverageForScope } from "@/lib/agents/coverage";
import { buildReportModel } from "@/lib/report/model";
import { buildDeckSpec } from "@/lib/report/pptx";
import { renderReportHtml } from "@/lib/report/html";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

// Estate-owned host-internal capabilities that must read roadmap on a client.
const ESTATE_OWNED_CAPS = ["crowdsec", "sast", "sbom", "identity-access", "host-malware"];

const CLIENT_HEADERS = "Security headers missing";
const CLIENT_CMS = "Outdated WordPress plugin: contact-form-7";
const ESTATE_SAST = "SQL injection in the query builder";
const ESTATE_CROWDSEC = "CrowdSec flagged credential brute-force: 2 source IPs";

async function main() {
  const org = await prisma.org.create({ data: { name: `Propagation ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "Propagation Client", status: "active" } });
  const site = await prisma.site.create({ data: { orgId, clientId: client.id, name: "prop.example", url: "https://prop.example", status: "active" } });
  await prisma.domain.create({ data: { orgId, siteId: site.id, name: "prop.example", verificationStatus: "verified", verificationEvidence: { method: "dns-txt" } } });
  await prisma.event.create({ data: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: site.id, severity: "info", payload: { host: "prop.example", headers: { grade: "C", score: 3, total: 6, present: ["x-frame-options"], missing: ["content-security-policy"], observed: {} }, tls: { grade: "A", protocol: "TLSv1.3", authorized: true } } } });

  // CLIENT-OWNED (outside-in, entityType "site"): a Layer 1 header finding and a
  // plugins-outdated (cms-scan) finding, both on the client's own domain.
  await prisma.insight.create({ data: { orgId, title: CLIENT_HEADERS, severity: "high", status: "open", sourceAgent: "site-posture", entityType: "site", entityId: site.id, recommendation: "Add the OWASP secure response headers at the edge." } });
  await prisma.insight.create({ data: { orgId, title: CLIENT_CMS, severity: "medium", status: "open", sourceAgent: "cms-scan", entityType: "site", entityId: site.id, recommendation: "Update the contact-form-7 plugin to the latest release." } });

  // ESTATE-OWNED (host-internal, entityType "platform"): a SAST finding and a crowdsec
  // local-detection finding. These belong to the estate only.
  await prisma.insight.create({ data: { orgId, title: ESTATE_SAST, severity: "high", status: "open", sourceAgent: "sast", entityType: "platform", entityId: orgId, recommendation: "Parameterise the query and re-run the SAST scan." } });
  await prisma.insight.create({ data: { orgId, title: ESTATE_CROWDSEC, severity: "medium", status: "open", sourceAgent: "crowdsec", entityType: "platform", entityId: orgId, recommendation: "Review the blocked sources in CrowdSec and confirm the bouncer is enforcing." } });

  const scope = { kind: "client" as const, clientId: client.id, clientName: "Propagation Client" };

  // 1) The CLIENT PAGE source (insightsForClient): both client-owned findings present,
  //    neither estate-owned finding present (the boundary, enforced at the data layer).
  const clientFindings = await insightsForClient(orgId, client.id, [site.id]);
  const clientTitles = clientFindings.map((f) => f.title);
  check(clientTitles.includes(CLIENT_HEADERS), "the client page must show the client-owned header finding");
  check(clientTitles.includes(CLIENT_CMS), "the client page must show the client-owned plugins-outdated (cms-scan) finding");
  check(!clientTitles.includes(ESTATE_SAST), "the estate SAST finding must NOT leak onto the client page");
  check(!clientTitles.includes(ESTATE_CROWDSEC), "the estate crowdsec finding must NOT leak onto the client page");
  // The client page filters out operational/host-linkage exactly as it renders them.
  const clientVisible = clientFindings.filter((f) => !isOperationalFinding(f) && !isHostLinkageFinding(f)).map((f) => f.title);
  check(clientVisible.includes(CLIENT_HEADERS) && clientVisible.includes(CLIENT_CMS), "both client-owned findings survive the client page's security filter");

  // 2) The CLIENT REPORT (PDF model + PPTX deck): the client-owned findings appear
  //    attributed to the client; neither estate-owned finding appears.
  const clientModel = await buildReportModel(orgId, "Korrith", scope);
  const clientIndex = clientModel.index.map((r) => r.title);
  check(clientIndex.includes(CLIENT_HEADERS) && clientIndex.includes(CLIENT_CMS), `the client PDF must carry both client-owned findings, got ${JSON.stringify(clientIndex)}`);
  check(!clientIndex.includes(ESTATE_SAST) && !clientIndex.includes(ESTATE_CROWDSEC), "no estate-owned finding may appear in the client PDF");
  for (const f of clientModel.findings) check(f.attribution.label === "Propagation Client", `a client finding must attribute to the client, got ${f.attribution.label}`);
  const clientDeck = buildDeckSpec(clientModel);
  const clientDeckTitles = clientDeck.index.map((r) => r.title);
  check(clientDeckTitles.includes(CLIENT_HEADERS) && clientDeckTitles.includes(CLIENT_CMS), "the client PPTX must carry both client-owned findings");
  check(!clientDeckTitles.includes(ESTATE_SAST) && !clientDeckTitles.includes(ESTATE_CROWDSEC), "no estate-owned finding may appear in the client PPTX");
  // The rendered client PDF carries the client-owned finding text and not the estate's.
  const clientHtml = renderReportHtml(clientModel);
  check(clientHtml.includes(CLIENT_HEADERS), "the rendered client PDF must show the client-owned header finding");
  check(!clientHtml.includes(ESTATE_SAST) && !clientHtml.includes(ESTATE_CROWDSEC), "the rendered client PDF must not leak an estate-owned finding");

  // 3) The client's estate-owned capabilities read the honest roadmap state (no live
  //    estate read leaks): crowdsec, SAST, SBOM, identity-access, host-malware.
  const clientCov = await capabilityCoverageForScope(orgId, scope);
  for (const id of ESTATE_OWNED_CAPS) {
    const c = clientCov.find((x) => x.id === id);
    check(c?.state === "roadmap", `client capability ${id} must read roadmap, got ${c?.state}`);
  }

  // 4) The ESTATE aggregate carries BOTH the client-owned findings (aggregated up) AND
  //    the estate-owned findings: nothing is dropped between the aggregate and the views.
  const estateModel = await buildReportModel(orgId, "Korrith", { kind: "estate" });
  const estateIndex = estateModel.index.map((r) => r.title);
  for (const t of [CLIENT_HEADERS, CLIENT_CMS, ESTATE_SAST]) check(estateIndex.includes(t), `the estate aggregate must carry ${t}`);
  // The client-owned findings aggregate to the estate attributed to the client brand.
  const aggClient = estateModel.findings.filter((f) => f.title === CLIENT_HEADERS || f.title === CLIENT_CMS);
  check(aggClient.length >= 1 && aggClient.every((f) => f.attribution.label === "Propagation Client"), "client-owned findings must aggregate to the estate attributed to their client");
  // The estate-owned crowdsec is operational (the flagged one is a security finding);
  // either way they appear on the estate (index or operational), never on the client.
  const estateAll = [...estateModel.index.map((r) => r.title), ...estateModel.operational.map((o) => o.title)];
  check(estateAll.includes(ESTATE_CROWDSEC), "the estate must carry its crowdsec finding (index or operational)");

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`FINDING PROPAGATION FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Finding propagation OK: every client-owned (outside-in) finding propagates to its client's page, PDF and PPTX attributed to that client and aggregates up to the estate; every estate-owned (host-internal) finding stays on the estate only and never leaks to a client, whose host-internal capabilities read the honest roadmap state. The guard fails if a client-owned finding is dropped from its client view or an estate-internal finding leaks to a client.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
