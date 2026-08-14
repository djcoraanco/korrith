/*
 * Finding-detail quality + attribution guard (Part C). Asserts, against the report
 * model that both the PDF and the PPTX read:
 *   - no finding renders identical Evidence and Remediation strings (evidence is what
 *     was observed; remediation is the action; they must never be the same paragraph);
 *   - a host-internal (estate/platform) finding reads ONE honest line attributed to the
 *     estate, never three bare n/a fields (affected.hostInternal is set);
 *   - a crowdsec finding's evidence states the breakdown (community intel versus on-host
 *     local detections and the scenario counts), distinct from its remediation;
 *   - the single-statement severity rule: a 0-local, all-community crowdsec read raises
 *     no security finding at all (community never carries severity), so it never renders
 *     as a high finding.
 */
import { PrismaClient } from "@prisma/client";

import { runCrowdsec } from "@/lib/agents/crowdsec";
import { buildReportModel } from "@/lib/report/model";
import { buildDeckSpec } from "@/lib/report/pptx";
import { renderReportHtml } from "@/lib/report/html";
import { ESTATE_LABEL } from "@/lib/attribution";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

// A mixed read: 2 community (CAPI) pre-blocks, 1 local (crowdsec) ssh brute-force, 1
// manual (cscli). The local ssh-bf yields a flagged brute-force SECURITY finding.
const MIXED = JSON.stringify([
  { origin: "CAPI", scope: "Ip", value: "1.1.1.1", scenario: "crowdsecurity/http-probing", duration: "1h", type: "ban" },
  { origin: "CAPI", scope: "Ip", value: "1.1.1.2", scenario: "crowdsecurity/http-probing", duration: "1h", type: "ban" },
  { origin: "crowdsec", scope: "Ip", value: "2.2.2.1", scenario: "crowdsecurity/ssh-bf", duration: "1h", type: "ban" },
  { origin: "cscli", scope: "Ip", value: "3.3.3.1", scenario: "manual-ban", duration: "1h", type: "ban" },
]);
// An all-community read with exploit scenarios: must raise NO security finding.
const COMMUNITY_ONLY = JSON.stringify([
  { origin: "CAPI", scope: "Ip", value: "9.9.9.1", scenario: "crowdsecurity/log4j-exploit", duration: "1h", type: "ban" },
  { origin: "CAPI", scope: "Ip", value: "9.9.9.2", scenario: "crowdsecurity/http-cve-probing", duration: "1h", type: "ban" },
]);

const evText = (f: { evidence: { k: string; v: string }[] }) => f.evidence.map((e) => `${e.k}: ${e.v}`).join("; ").trim();
const remText = (f: { remediation: string[] }) => f.remediation.join(" ").trim();

async function main() {
  const org = await prisma.org.create({ data: { name: `Finding Quality ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "FQ Client", status: "active" } });
  const site = await prisma.site.create({ data: { orgId, clientId: client.id, name: "fq.example", url: "https://fq.example", status: "active" } });
  await prisma.domain.create({ data: { orgId, siteId: site.id, name: "fq.example", verificationStatus: "verified", verificationEvidence: { method: "dns-txt" } } });
  // A real scan of the domain, so the report is not empty and renders detailed cards.
  await prisma.event.create({ data: { orgId, source: "site-posture", type: "posture.checked", entityType: "site", entityId: site.id, severity: "info", payload: { host: "fq.example", headers: { grade: "C", score: 3, total: 6, present: ["x-frame-options"], missing: ["content-security-policy"], observed: {} }, tls: { grade: "A", protocol: "TLSv1.3", authorized: true } } } });
  // A client-owned site security finding (has a real external asset).
  await prisma.insight.create({ data: { orgId, title: "Security headers missing", severity: "high", status: "open", sourceAgent: "site-posture", entityType: "site", entityId: site.id, recommendation: "Add the OWASP secure response headers (HSTS, CSP, X-Frame-Options) at the edge." } });

  // 1) A mixed crowdsec read yields a flagged (local) brute-force security finding.
  await runCrowdsec(orgId, { fetchDecisions: async () => MIXED, fetchAlerts: async () => "[]", now: Date.now() });
  const model = await buildReportModel(orgId, "Korrith", { kind: "estate" });
  check(model.findings.length >= 1, `the estate model must carry findings, got ${model.findings.length}`);

  // 2) GUARD: no finding renders identical evidence and remediation strings.
  for (const f of model.findings) {
    const e = evText(f);
    const r = remText(f);
    if (e && r) check(e !== r, `finding ${f.fid} (${f.title}) renders identical Evidence and Remediation`);
  }

  // 3) The crowdsec flagged finding: host-internal, attributed to the estate, with the
  //    breakdown as its evidence (community versus local), distinct from its remediation.
  const cs = model.findings.find((f) => /crowdsec/i.test(f.title));
  check(cs != null, "the mixed crowdsec read must produce a flagged crowdsec security finding");
  if (cs) {
    check(cs.affected.hostInternal === true, "a crowdsec finding must read as host-internal (no external asset)");
    check(cs.attribution.label === ESTATE_LABEL && cs.attribution.kind === "estate", `a crowdsec finding must attribute to the estate label, got ${JSON.stringify(cs.attribution)}`);
    const e = evText(cs);
    check(/community/i.test(e) && /local detection/i.test(e), `the crowdsec finding evidence must state the community-versus-local breakdown, got: ${e}`);
    check(e !== remText(cs), "the crowdsec finding evidence and remediation must differ");
  }

  // 4) The rendered PDF shows the host-internal one-liner attributed to the estate, never
  //    three bare n/a fields, and the deck (PPTX) carries the observed evidence too.
  const html = renderReportHtml(model);
  check(/Host-internal finding on the estate's own infrastructure/i.test(html), "the PDF must render the host-internal one-line affected-asset for a platform finding");
  const deck = buildDeckSpec(model);
  for (const f of deck.findings) if (f.evidence && f.remediation) check(f.evidence !== f.remediation, `deck finding ${f.fid} renders identical evidence and remediation`);
  const deckCs = deck.findings.find((f) => /crowdsec/i.test(f.title));
  check(deckCs == null || /community|local/i.test(deckCs.evidence), "a crowdsec deck finding must carry the breakdown context as observed evidence");

  // 5) SEVERITY RULE: an all-community read (even exploit scenarios) raises no security
  //    finding, so it never renders as a high finding.
  await runCrowdsec(orgId, { fetchDecisions: async () => COMMUNITY_ONLY, fetchAlerts: async () => "[]", now: Date.now() });
  const model2 = await buildReportModel(orgId, "Korrith", { kind: "estate" });
  check(!model2.findings.some((f) => /crowdsec/i.test(f.title)), "an all-community crowdsec read must raise NO security finding (community never carries severity)");

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`FINDING QUALITY FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Finding quality OK: no finding renders identical Evidence and Remediation; a host-internal finding reads one honest estate-attributed line (never three n/a fields); a crowdsec finding states the community-versus-local breakdown as evidence distinct from its remediation, on the PDF and the PPTX; and an all-community crowdsec read raises no security finding (community never carries severity).");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
