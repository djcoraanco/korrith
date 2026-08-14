/*
 * crowdsec test (runs under tsx; no browser, no live CrowdSec).
 *
 * crowdsec reads the estate's own CrowdSec read-only and maps real decisions/alerts
 * into a SMALL set of high-signal indicators (never one per IP), with a real
 * threats-blocked-24h count, control mapping routed through the shared control-map
 * (finding type "intrusion"), recorded as ESTATE-ONLY (a client never sees them).
 * It distinguishes clean from unavailable, never fabricates a count, never asserts a
 * breach, and never leaks internal host IPs or the LAPI key. Cleans up its org.
 */
import { PrismaClient } from "@prisma/client";

import {
  parseDecisions,
  parseAlerts,
  buildIndicators,
  bucketDecisions,
  crowdsecBreakdownLines,
  originBucket,
  isLocalDetection,
  runCrowdsec,
  crowdsecHasRun,
  crowdsecState,
  CROWDSEC_AGENT,
} from "@/lib/agents/crowdsec";
import { externalAgentsForScope } from "@/lib/agents/control";
import { capabilityCoverageForScope } from "@/lib/agents/coverage";
import { insightsForClient } from "@/lib/insights";
import { isSecurityFinding, findingType } from "@/lib/cyber";
import { CONTROL_MAP } from "@/lib/cyber-detail";
import { buildReportModel } from "@/lib/report/model";
import { buildDeckSpec } from "@/lib/report/pptx";
import { renderReportHtml } from "@/lib/report/html";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

const NOW = Date.now();
const iso = (ms: number) => new Date(ms).toISOString();
// Representative LAPI/cscli output. Active bans + recent alerts (last 24h).
const DECISIONS = JSON.stringify([
  { id: 4, origin: "crowdsec", type: "ban", scope: "Ip", value: "45.10.20.30", duration: "3h59m", scenario: "crowdsecurity/http-probing" },
  { id: 5, origin: "crowdsec", type: "ban", scope: "Ip", value: "203.0.113.9", duration: "3h59m", scenario: "crowdsecurity/ssh-bf" },
]);
const ALERTS = JSON.stringify([
  { id: 1, scenario: "crowdsecurity/http-probing", created_at: iso(NOW - 2 * 3600_000), source: { scope: "Ip", value: "45.10.20.30" }, events_count: 12 },
  { id: 2, scenario: "crowdsecurity/ssh-bf", created_at: iso(NOW - 1 * 3600_000), source: { scope: "Ip", value: "203.0.113.9" }, events_count: 40 },
  { id: 3, scenario: "crowdsecurity/ssh-bf", created_at: iso(NOW - 5 * 86_400_000), source: { scope: "Ip", value: "198.51.100.7" }, events_count: 5 }, // older than 24h, excluded
]);

async function main() {
  // 1) Parsers map representative output.
  const decisions = parseDecisions(DECISIONS);
  check(decisions.length === 2 && decisions[0].sourceIp === "45.10.20.30", `decisions parse wrong: ${decisions.length}`);
  const alerts = parseAlerts(ALERTS);
  check(alerts.length === 3, `alerts parse wrong: ${alerts.length}`);
  // LAPI returns null (not []) when there are no decisions: a valid empty result.
  check(parseDecisions("null").length === 0 && parseDecisions(null).length === 0, "null decisions must parse as empty, not crash");

  // 2) buildIndicators: a 24h count from real alerts (two within 24h, the third
  //    excluded), a SMALL summary set (not one per IP), and notable-scenario flag.
  const { indicators, blocked24h } = buildIndicators(decisions, alerts, NOW);
  check(blocked24h === 2, `blocked24h should count unique IPs within 24h (2), got ${blocked24h}`);
  check(indicators.length >= 1 && indicators.length <= 3, `indicators should be a SMALL set, got ${indicators.length}`);
  // ONE coherent statement: the operational headline states the breakdown (total
  // active decisions and the community-versus-local split), the same numbers every
  // other crowdsec surface states. Both decisions here are local origin (crowdsec).
  check(/blocked 2 source IPs:/i.test(indicators[0].title) && /2 local detection/i.test(indicators[0].title) && /0 community/i.test(indicators[0].title), `summary title must state the one breakdown (total + community/local split): ${indicators[0].title}`);
  // The blocked-VOLUME headline is informational intel (a positive operational
  // signal), so it is "info" severity and never in the risk/high tiles.
  check(indicators[0].severity === "info", `the blocked-volume summary must be info severity, got ${indicators[0].severity}`);
  check(indicators.some((i) => /brute-force/i.test(i.title)), "ssh-bf (local origin) should be flagged as a notable brute-force scenario");
  // The actionable scenario flags keep a real, calibrated severity (never info).
  check(indicators.filter((i) => /flagged/i.test(i.title)).every((i) => i.severity !== "info"), "an actionable scenario flag must carry a real severity, not info");

  // Part A: a community blocklist read NEVER raises a crowdsec risk finding, even when
  // the alerts feed carries exploit/brute-force scenarios. Severity comes ONLY from
  // local crowdsec/cscli detections, so this all-community read flags nothing and the
  // old "flagged exploitation attempt" risk finding for community data no longer appears.
  const communityWithExploitAlerts = buildIndicators(
    parseDecisions(JSON.stringify([
      { origin: "CAPI", scope: "Ip", value: "8.8.8.1", scenario: "crowdsecurity/http-cve-probing", duration: "1h", type: "ban" },
      { origin: "CAPI", scope: "Ip", value: "8.8.8.2", scenario: "crowdsecurity/log4j-exploit", duration: "1h", type: "ban" },
    ])),
    parseAlerts(JSON.stringify([
      { id: 9, scenario: "crowdsecurity/log4j-exploit", created_at: iso(NOW - 3600_000), source: { scope: "Ip", value: "8.8.8.2" }, events_count: 99 },
    ])),
    NOW,
  );
  check(communityWithExploitAlerts.indicators.every((i) => i.severity === "info"), "a community read with exploit alerts must raise NO risk finding (severity only from local detections)");
  check(!communityWithExploitAlerts.indicators.some((i) => /flagged|exploitation/i.test(i.title)), "the old 'flagged exploitation attempt' risk finding for community data must no longer appear");
  // Never asserts a breach: no positive "you were hacked" claim, and every indicator
  // carries the honest detection framing (not a confirmed breach/compromise).
  check(!indicators.some((i) => /you were hacked|system (was )?compromised|has been (hacked|breached)|is compromised/i.test(`${i.title} ${i.evidence}`)), "an indicator must never assert a breach/hack");
  check(indicators.every((i) => /not a confirmed|detection/i.test(i.evidence)), "every indicator must carry the honest detection-not-breach framing");

  // 2a) Control mapping is routed through the shared control-map (type "intrusion").
  check(findingType({ title: indicators[0].title, sourceAgent: CROWDSEC_AGENT }) === "intrusion", "crowdsec findings must resolve to the 'intrusion' finding type");
  const ctrls = CONTROL_MAP.intrusion.map((c) => `${c.fw} ${c.ctrl}`).join(" | ");
  check(/CIS.*\b8\b/.test(ctrls) && /CIS.*13/.test(ctrls), "intrusion controls must include CIS 8 and 13");
  check(/SI-4/.test(ctrls) && /IR-4/.test(ctrls) && /AU-6/.test(ctrls), "intrusion controls must include NIST SI-4, IR-4, AU-6");
  check(/SOC 2.*CC7\.2/.test(ctrls) && /CC7\.3/.test(ctrls), "intrusion controls must include SOC 2 CC7.2 and CC7.3");

  // 2b) ORIGIN BUCKETING (pure): community (CAPI) versus local (crowdsec) versus manual
  //     (cscli) versus other, plus the scenario counts. Derived from the decisions only.
  check(originBucket("CAPI") === "community" && originBucket("crowdsec") === "local" && originBucket("cscli") === "manual" && originBucket("lists") === "other", "originBucket must split CAPI/crowdsec/cscli/other");
  check(!isLocalDetection("CAPI") && isLocalDetection("crowdsec") && isLocalDetection("cscli"), "only crowdsec and cscli are local detections; CAPI is not");
  const MIXED = parseDecisions(JSON.stringify([
    { origin: "CAPI", scope: "Ip", value: "1.1.1.1", scenario: "crowdsecurity/http-probing", duration: "1h", type: "ban" },
    { origin: "CAPI", scope: "Ip", value: "1.1.1.2", scenario: "crowdsecurity/http-probing", duration: "1h", type: "ban" },
    { origin: "CAPI", scope: "Ip", value: "1.1.1.3", scenario: "crowdsecurity/generic-scan", duration: "1h", type: "ban" },
    { origin: "crowdsec", scope: "Ip", value: "2.2.2.1", scenario: "crowdsecurity/ssh-bf", duration: "1h", type: "ban" },
    { origin: "cscli", scope: "Ip", value: "3.3.3.1", scenario: "manual-ban", duration: "1h", type: "ban" },
  ]));
  const bd = bucketDecisions(MIXED);
  check(bd.total === 5 && bd.community === 3 && bd.local === 1 && bd.manual === 1 && bd.other === 0, `bucketDecisions origin split wrong: ${JSON.stringify(bd)}`);
  check(bd.localDetections === 2, `localDetections must be local+manual (2), got ${bd.localDetections}`);
  check(bd.topScenarios[0]?.scenario === "crowdsecurity/http-probing" && bd.topScenarios[0]?.count === 2, `top scenario must be http-probing (2), got ${JSON.stringify(bd.topScenarios[0])}`);
  check(bd.topScenarios.length <= 5, "top scenarios are capped at 5");
  const lines = crowdsecBreakdownLines(bd);
  check(lines.some((l) => /community blocklist/i.test(l)) && lines.some((l) => /local detection/i.test(l)), "breakdown lines must name the community-versus-local split");
  check(lines.some((l) => /Top scenarios:/i.test(l) && /http-probing \(2\)/.test(l)), "breakdown lines must list the top scenarios with counts");

  // 2c) CAPI-only input (community intel only, even with exploit/bf scenarios) yields 0
  //     local detections and adds NO risk: community decisions never inflate severity.
  const capiOnly = bucketDecisions(parseDecisions(JSON.stringify([
    { origin: "CAPI", scope: "Ip", value: "9.9.9.1", scenario: "crowdsecurity/http-cve-probing", duration: "1h", type: "ban" },
    { origin: "CAPI", scope: "Ip", value: "9.9.9.2", scenario: "crowdsecurity/ssh-bf", duration: "1h", type: "ban" },
  ])));
  check(capiOnly.localDetections === 0 && capiOnly.community === 2, `CAPI-only must be 0 local, 2 community, got ${JSON.stringify(capiOnly)}`);
  const capiInd = buildIndicators(parseDecisions(JSON.stringify([
    { origin: "CAPI", scope: "Ip", value: "9.9.9.1", scenario: "crowdsecurity/http-cve-probing", duration: "1h", type: "ban" },
    { origin: "CAPI", scope: "Ip", value: "9.9.9.2", scenario: "crowdsecurity/ssh-bf", duration: "1h", type: "ban" },
  ])), [], NOW);
  check(capiInd.indicators.every((i) => i.severity === "info"), "a CAPI-only input must produce ONLY info-severity indicators (no risk), since community decisions never flag a scenario");
  check(!capiInd.indicators.some((i) => /flagged/i.test(i.title)), "a CAPI-only input must produce NO flagged (severity-bearing) scenario indicators");

  // 3) runCrowdsec records estate-only insights + a coverage event (found).
  const org = await prisma.org.create({ data: { name: `Crowdsec Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "Crowdsec Client", status: "active" } });

  const r = await runCrowdsec(orgId, { fetchDecisions: async () => DECISIONS, fetchAlerts: async () => ALERTS, now: NOW });
  check(r.status === "found" && r.blocked24h === 2, `runCrowdsec should read found with blocked24h=2, got ${r.status}/${r.blocked24h}`);
  const csInsights = await prisma.insight.findMany({ where: { orgId, sourceAgent: CROWDSEC_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(csInsights.length === r.indicators.length && csInsights.length >= 1, `expected ${r.indicators.length} estate crowdsec insights, got ${csInsights.length}`);
  check(csInsights.every((i) => i.entityType === "platform" && i.entityId === orgId), "crowdsec insights must be estate-scoped (platform/orgId)");
  // The blocked-VOLUME headline is informational operational intel: excluded from the
  // security risk and high tiles (isOperationalFinding true), info severity, framed as
  // a positive signal, but never deleted (still recorded, in the operational section).
  const summaryIns = csInsights.find((i) => /blocked \d+ source ip/i.test(i.title));
  check(!!summaryIns && !isSecurityFinding(summaryIns) && summaryIns.severity === "info", "the blocked-volume summary must be operational intel (excluded from the risk/high tiles), info severity");
  check(!!summaryIns && /positive operational signal|not an exposure|IPS/i.test(summaryIns.recommendation ?? ""), "the blocked-volume summary must read as a positive operational signal, not an action item");
  // The genuinely actionable scenario flags ARE security findings at a real severity.
  const flaggedIns = csInsights.filter((i) => /flagged/i.test(i.title));
  check(flaggedIns.length >= 1 && flaggedIns.every((i) => isSecurityFinding(i) && i.severity !== "info"), "the actionable scenario flags must be security findings at a real severity");
  // PII: attacker source IPs are fine; the LAPI key and "internal" host markers must not appear.
  const blob = JSON.stringify(csInsights);
  check(!/X-Api-Key|BOUNCER|CROWDSEC_/.test(blob), "no LAPI key / env marker may appear in a crowdsec finding");

  // 4) A client NEVER sees crowdsec data.
  const clientFindings = await insightsForClient(orgId, client.id, []);
  check(!clientFindings.some((f) => f.sourceAgent === CROWDSEC_AGENT), "a client view leaked an estate crowdsec finding");

  // 5) Card: live for the estate (with the real 24h count), roadmap for a client.
  check(await crowdsecHasRun(orgId), "crowdsecHasRun should be true after a reachable read");
  const estCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "crowdsec");
  const cliCard = (await externalAgentsForScope(orgId, { kind: "client", clientId: client.id, clientName: "Crowdsec Client" })).find((a) => a.id === "crowdsec");
  check(estCard?.state === "live" && /active decision/i.test(estCard?.note ?? "") && /local detection/i.test(estCard?.note ?? ""), `estate crowdsec card should be live and state the one breakdown (active decisions + community/local split), got ${estCard?.state}: ${estCard?.note}`);
  check(cliCard?.state === "coming-soon", `client crowdsec card should read coming-soon (roadmap), got ${cliCard?.state}`);

  // 6) Reachable with no decisions/alerts is CLEAN (live), distinct from unavailable.
  const cleanRun = await runCrowdsec(orgId, { fetchDecisions: async () => "null", fetchAlerts: async () => "[]", now: NOW });
  check(cleanRun.status === "clean" && cleanRun.blocked24h === 0, `a reachable read with no decisions should be clean/0, got ${cleanRun.status}/${cleanRun.blocked24h}`);
  const cleanCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "crowdsec");
  check(cleanCard?.state === "live", "a clean (reachable) read should read live on the estate");

  // 7) Cannot reach CrowdSec -> unavailable, never clean, never a fabricated count.
  const failRun = await runCrowdsec(orgId, { skip: true, now: NOW });
  check(failRun.status === "unavailable" && failRun.blocked24h === 0, `unreachable must read unavailable/0, got ${failRun.status}`);
  check(!(await crowdsecHasRun(orgId)), "an unreachable read is NOT a successful run");
  const failState = await crowdsecState(orgId);
  check(failState?.status === "unavailable", `crowdsecState should read unavailable, got ${failState?.status}`);
  const failCard = (await externalAgentsForScope(orgId, { kind: "estate" })).find((a) => a.id === "crowdsec");
  check(failCard?.state === "unavailable" && !/blocked|no active/i.test(failCard?.note ?? ""), "an unreachable estate read must read unavailable, never a count or clean bill");
  const failClient = (await externalAgentsForScope(orgId, { kind: "client", clientId: client.id, clientName: "Crowdsec Client" })).find((a) => a.id === "crowdsec");
  check(failClient?.state === "coming-soon", "a client always reads crowdsec as roadmap");

  // 8) A re-run supersedes the prior set rather than piling up.
  await runCrowdsec(orgId, { fetchDecisions: async () => DECISIONS, fetchAlerts: async () => ALERTS, now: NOW });
  const after = await prisma.insight.count({ where: { orgId, sourceAgent: CROWDSEC_AGENT, status: { in: ["open", "acknowledged"] } } });
  check(after === r.indicators.length, `a re-run should keep the current indicator set, got ${after}`);

  // 9) BREAKDOWN PARITY: a mixed-origin read surfaces the breakdown in the state, the
  //    shared coverage model, and the report model + deck (PDF + PPTX), all matching.
  const MIXED_JSON = JSON.stringify([
    { origin: "CAPI", scope: "Ip", value: "1.1.1.1", scenario: "crowdsecurity/http-probing", duration: "1h", type: "ban" },
    { origin: "CAPI", scope: "Ip", value: "1.1.1.2", scenario: "crowdsecurity/http-probing", duration: "1h", type: "ban" },
    { origin: "crowdsec", scope: "Ip", value: "2.2.2.1", scenario: "crowdsecurity/ssh-bf", duration: "1h", type: "ban" },
    { origin: "cscli", scope: "Ip", value: "3.3.3.1", scenario: "manual-ban", duration: "1h", type: "ban" },
  ]);
  await runCrowdsec(orgId, { fetchDecisions: async () => MIXED_JSON, fetchAlerts: async () => "[]", now: NOW });
  const st = await crowdsecState(orgId);
  check(st?.breakdown != null && st.breakdown.community === 2 && st.breakdown.localDetections === 2, `crowdsecState must carry the breakdown (2 community, 2 local), got ${JSON.stringify(st?.breakdown)}`);
  // ONE statement: the operational headline insight states the SAME numbers (total
  // active decisions and the community/local split) as the persisted breakdown, so the
  // finding feed and the coverage surfaces can never show different counts.
  const mixedSummary = (await prisma.insight.findFirst({ where: { orgId, sourceAgent: CROWDSEC_AGENT, status: { in: ["open", "acknowledged"] }, title: { contains: "blocked" } } }));
  check(mixedSummary != null && /blocked 4 source IPs:/i.test(mixedSummary.title) && /2 community/i.test(mixedSummary.title) && /2 local detection/i.test(mixedSummary.title), `the operational headline must state the one breakdown (4 total, 2 community, 2 local), got ${mixedSummary?.title}`);
  // Shared coverage model: the crowdsec row on the estate carries the breakdown; a
  // client keeps the host-gated roadmap state with NO breakdown (no estate data).
  const estCov = (await capabilityCoverageForScope(orgId, { kind: "estate" })).find((c) => c.id === "crowdsec");
  check(estCov?.crowdsec != null && estCov.crowdsec.localDetections === 2, `estate coverage crowdsec breakdown missing/wrong: ${JSON.stringify(estCov?.crowdsec)}`);
  const cliCov = (await capabilityCoverageForScope(orgId, { kind: "client", clientId: client.id, clientName: "Crowdsec Client" })).find((c) => c.id === "crowdsec");
  check(cliCov != null && cliCov.crowdsec == null && cliCov.state === "roadmap", `a client crowdsec row must be roadmap with NO breakdown, got state=${cliCov?.state} breakdown=${JSON.stringify(cliCov?.crowdsec)}`);
  // Report model (PDF) and deck (PPTX) both carry the breakdown, matching (parity).
  const model = await buildReportModel(orgId, "Korrith", { kind: "estate" });
  const modelCs = model.capabilities.find((c) => c.id === "crowdsec")?.crowdsec;
  check(modelCs != null && modelCs.community === 2 && modelCs.localDetections === 2, `report model crowdsec breakdown missing/wrong: ${JSON.stringify(modelCs)}`);
  const deck = buildDeckSpec(model);
  const deckCs = deck.capabilities.find((c) => c.id === "crowdsec")?.crowdsec;
  check(deckCs != null && deckCs.community === modelCs!.community && deckCs.localDetections === modelCs!.localDetections, "the deck (PPTX) crowdsec breakdown must match the report model (PDF) breakdown");
  // The PDF document renders the breakdown lines (community vs local, top scenarios).
  const html = renderReportHtml(model);
  check(/community blocklist/i.test(html) && /local detection/i.test(html), "the PDF report must render the crowdsec community-versus-local breakdown");
  check(/http-probing \(2\)/.test(html), "the PDF report must render the crowdsec top scenarios with counts");
  // A client report must NOT carry the estate's crowdsec breakdown.
  const clientModel = await buildReportModel(orgId, "Korrith", { kind: "client", clientId: client.id, clientName: "Crowdsec Client" });
  const clientCs = clientModel.capabilities.find((c) => c.id === "crowdsec")?.crowdsec;
  check(clientCs == null, "a client report must carry NO crowdsec breakdown (host-gated roadmap, no estate data)");

  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`CROWDSEC FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Crowdsec OK: parsers map decisions/alerts (null-safe), a small high-signal indicator set with a real 24h count and shared control-map routing, recorded estate-only a client never sees; the origin/scenario breakdown buckets community (CAPI) versus local (crowdsec/cscli) detections and the top scenarios, a CAPI-only input adds 0 local detections and 0 risk, and the breakdown flows to the shared coverage model, the PDF report model and the PPTX deck (parity), with a client carrying none; clean distinct from unavailable, no fabricated count or breakdown, no breach assertion, no LAPI key leak.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
