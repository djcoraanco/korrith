import { ShieldCheck, Users, Globe, Bug, Flame, DatabaseBackup, Camera, Server, Radar, ListChecks } from "lucide-react";

import { prisma } from "@/lib/prisma";
import { severityColor, severityKind, agentLabel, reconcileFindings, insightBreakdownFromRows, insightBreakdownLabel } from "@/lib/insights";
import { getPlatformTelemetry, isEstateHostAsset, estateHostedSiteIds } from "@/lib/platform";
import { sbomState } from "@/lib/agents/sbom";
import { vulnScanState } from "@/lib/agents/vuln-scan";
import { SbomPanel } from "@/components/cyber/sbom-panel";
import { Layer2CoveragePanel } from "@/components/cyber/layer2-coverage";
import { IdentityAccessPanel } from "@/components/cyber/identity-access-panel";
import { NhiPanel } from "@/components/cyber/nhi-posture-panel";
import { nhiPostureForScope } from "@/lib/agents/nhi-posture";
import { ValidatedRecoveryPanel } from "@/components/cyber/validated-recovery-panel";
import { validatedRecoveryForScope } from "@/lib/agents/validated-recovery";
import { ToolSkillSupplyChainPanel } from "@/components/cyber/tool-skill-supply-chain-panel";
import { toolSkillSupplyChainForScope } from "@/lib/agents/tool-skill-supply-chain";
import { CryptoInventoryPanel } from "@/components/cyber/crypto-inventory-panel";
import { capabilityCoverageForScope } from "@/lib/agents/coverage";
import { identityAccessState } from "@/lib/agents/identity-access";
import { cryptoInventoryForScope } from "@/lib/agents/crypto-inventory";
import { OsPatchPanel } from "@/components/cyber/os-patch-panel";
import { osPatchState, osEolForScope } from "@/lib/agents/os-patch";
import { HostMalwarePanel } from "@/components/cyber/host-malware-panel";
import { hostMalwareState } from "@/lib/agents/host-malware";
import { CmsPanel } from "@/components/cyber/cms-panel";
import { cmsScanForScope } from "@/lib/agents/cms-scan";
import { SupplyChainPanel } from "@/components/cyber/supply-chain-panel";
import { supplyChainForScope } from "@/lib/agents/supply-chain";
import { NucleiPanel } from "@/components/cyber/nuclei-panel";
import { nucleiScanForScope } from "@/lib/agents/nuclei-scan";
import { AiBomPanel } from "@/components/cyber/ai-bom-panel";
import { aiBomState } from "@/lib/agents/ai-bom";
import { ExposureGraphPanel } from "@/components/cyber/exposure-graph-panel";
import { UnifiedExposurePanel } from "@/components/cyber/unified-exposure-panel";
import { buildUnifiedView } from "@/lib/unified-view";
import { RemediationPanel } from "@/components/cyber/remediation-panel";
import { PrioritizationPanel } from "@/components/cyber/prioritization-panel";
import type { Severity } from "@prisma/client";
import { attackPathAssetExtensions } from "@/lib/exposure-graph";
import { corroborationForScope, assessmentFor } from "@/lib/argus/corroboration";
import { effectiveSeverityRead, readSeverity } from "@/lib/argus/evidence-invariant";
import { severityProvenance } from "@/lib/argus/severity-provenance";
import { optimizeRemediation } from "@/lib/argus/remediation";
import { AcceptedRisksPanel } from "@/components/cyber/accepted-risks-panel";
import { acceptedRisksForScope } from "@/lib/insights";
import { severityCounts, emptyCounts, findingType, classifyScopeInsights, groupFindingsByClient, type SeverityCounts } from "@/lib/cyber";
import { aggregateScore, gradedChecksFromPayload, scoreBand, scoreGrade, POSTURE_SCORE_LABEL, type GradedCheck, type PostureScore } from "@/lib/posture-score";
import { computeCompliance, passedTypesFromChecks } from "@/lib/compliance";
import { ScoreBreakdown } from "@/components/cyber/score-breakdown";
import { ComplianceGrid } from "@/components/cyber/compliance-grid";
import { relativeTime } from "@/lib/utils";
import { Panel, Cell, toneColor } from "@/components/instrument/instrument";
import { discoveredAssetsForScope } from "@/lib/agents/attack-surface-discovery";
import { CyberScanProvider, ScanRunButton, ScanRegion } from "@/components/cyber/scan-shell";
import { EstateFindingsFeed, type FeedRow } from "@/components/cyber/findings-feed";
import { buildAttributionIndex } from "@/lib/attribution";
import { ExportReportButton } from "@/components/cyber/export-report-button";
import { HistoryLink } from "@/components/cyber/history-link";
import { ResolvedLink } from "@/components/cyber/resolved-link";
import { DomainsLink } from "@/components/cyber/domains-link";
import { PendingDomainBanner } from "@/components/cyber/pending-domain-banner";
import { unverifiedDomainsForScope } from "@/lib/domain-verify";
import { Layer1Cards, type SiteLayer1, type EmailEvidence, type DnsEvidence, type AttackEvidence } from "@/components/cyber/layer1";
import { PostureTrendPanel } from "@/components/cyber/posture-trend";
import { postureTrend } from "@/lib/posture-trend";
import { Layer2TrendPanel } from "@/components/cyber/layer2-trend";
import { layer2Trend, layer2Snapshot } from "@/lib/layer2-posture";
import { OpenClientButton } from "@/components/cyber/open-client-button";

type Json = Record<string, unknown>;
function obj(v: unknown): Json | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : null;
}
const SEVS = ["critical", "high", "medium", "low", "info"] as const;
const GRADES = ["A", "B", "C", "D", "F"] as const;

export async function EstateCybersecurity({ orgId, orgName }: { orgId: string; orgName: string }) {
  // Reconcile before findings are read, so the estate roll-up never counts
  // findings that contradict current state or near-duplicates. Uses the same
  // single source of host-link truth as the client view and the report, so the
  // host-unverified finding clears for a linked site in every profile alike.
  await reconcileFindings(orgId, { estateHostedSiteIds: await estateHostedSiteIds(orgId) });

  const pendingDomains = await unverifiedDomainsForScope(orgId, { kind: "estate" });
  const [clients, sites, openInsights, postureEvents, telemetry] = await Promise.all([
    prisma.client.findMany({
      where: { orgId, status: { not: "archived" } },
      include: { _count: { select: { sites: true } } },
      orderBy: { name: "asc" },
    }),
    prisma.site.findMany({ where: { orgId }, select: { id: true, clientId: true, name: true, domain: { select: { name: true } } } }),
    prisma.insight.findMany({
      where: { orgId, status: { in: ["open", "acknowledged"] } },
      select: { id: true, severity: true, entityType: true, entityId: true, title: true, sourceAgent: true, createdAt: true },
      orderBy: { createdAt: "desc" },
    }),
    prisma.event.findMany({
      where: { orgId, source: "site-posture", type: "posture.checked" },
      orderBy: { createdAt: "desc" },
      select: { entityId: true, payload: true, createdAt: true },
    }),
    getPlatformTelemetry(orgId),
  ]);

  // The estate's real software bill of materials (SBOM + VEX), estate-only.
  const sbom = await sbomState(orgId);
  // vuln-scan (SCA) state, for the KEV + EPSS exploitation-prioritization readout shown
  // in the SBOM/SCA panel. Honest availability; never fabricated.
  const vulnSt = await vulnScanState(orgId);
  const scaKev = vulnSt
    ? { attempted: vulnSt.enrichmentAttempted, cveCount: vulnSt.cveCount, kevCount: vulnSt.kevCount, kevAvailable: vulnSt.kevAvailable, epssAvailable: vulnSt.epssAvailable, reason: vulnSt.kevReason ?? vulnSt.epssReason ?? null }
    : null;

  // One canonical "findings" set, reconciled the same way the score is: open SECURITY
  // findings only (an Argus-authored risk counts as a finding; operational/platform
  // items and Argus recommendations are INITIATIVES, kept separate, never folded into
  // a "findings" number). This is the same set the report and the client page count,
  // and the same number the posture-trend "open findings" reads, so the severity
  // tiles, the activity header and the trend all read one number. The insights TOTAL
  // (findings + initiatives) is only ever shown explicitly as a breakdown, never as a
  // severity tile sitting above a "findings" headline.
  // The ONE reconciled classification, shared with the client surfaces and the Dashboard feed. For the
  // estate, hidden is always empty (the estate owns its infrastructure, so host linkage is a real estate
  // finding and stays in security), so security + operational is the full open set.
  const classified = classifyScopeInsights(openInsights, "estate");
  const securityInsights = classified.security;
  const operationalInsights = classified.operational;
  const insightBreakdown = insightBreakdownFromRows(openInsights);

  // Escalation invariant (read-time): thread corroboration so the estate severity tiles, the security feed
  // ranking, and the per-client "clients at risk" dot read EFFECTIVE severity (capped to the evidence tier),
  // not the raw scanner claim. The loader returns the exposure graph, reused below (never built twice). An
  // unknown-corroboration finding preserves its raw severity -- never silently capped.
  const corr = await corroborationForScope(orgId, { kind: "estate" });
  const effSev = (f: { id: string; severity: Severity }): Severity => readSeverity(effectiveSeverityRead(f, assessmentFor(corr, f.id)));

  const counts = severityCounts(securityInsights.map((f) => ({ severity: effSev(f) })));

  // Site -> client map, and latest headers grade per site.
  const siteToClient = new Map(sites.map((s) => [s.id, s.clientId]));
  const latestGrade = new Map<string, string>();
  for (const e of postureEvents) {
    if (latestGrade.has(e.entityId)) continue;
    const p = obj(e.payload);
    const h = p ? obj(p.headers) : null;
    if (h && typeof h.grade === "string") latestGrade.set(e.entityId, h.grade);
  }
  // Grade distribution counted once per unique DOMAIN, not per site row: a domain
  // with several site rows is one entry. Unique scanned domains drive the counts.
  const siteHost = new Map(sites.map((s) => [s.id, s.domain?.name ?? s.name]));
  const domainKey = (id: string) => (siteHost.get(id) ?? id).split(":")[0].trim().toLowerCase();
  const gradeByDomain = new Map<string, string>();
  for (const [siteId, g] of latestGrade) {
    const d = domainKey(siteId);
    if (!gradeByDomain.has(d)) gradeByDomain.set(d, g);
  }
  const gradeDist: Record<string, number> = { A: 0, B: 0, C: 0, D: 0, F: 0 };
  for (const g of gradeByDomain.values()) if (g in gradeDist) gradeDist[g] += 1;
  const allDomains = new Set(sites.map((s) => domainKey(s.id)));
  const scoredSites = gradeByDomain.size;
  const unscoredSites = Math.max(0, allDomains.size - scoredSites);

  // Latest full posture payload per site, for the deterministic posture score.
  const latestPayloadAll = new Map<string, Json>();
  for (const e of postureEvents) if (!latestPayloadAll.has(e.entityId)) latestPayloadAll.set(e.entityId, obj(e.payload) ?? {});

  // Per-client risk from real findings (the dot colour) and per-client posture
  // score (the grade-based, deterministic, higher-is-better number).
  const perClient = new Map<string, SeverityCounts>();
  const clientChecks = new Map<string, GradedCheck[]>();
  for (const c of clients) {
    perClient.set(c.id, emptyCounts());
    clientChecks.set(c.id, []);
  }
  for (const i of openInsights) {
    const clientId = i.entityType === "client" ? i.entityId : i.entityType === "site" ? siteToClient.get(i.entityId) : undefined;
    if (clientId && perClient.has(clientId)) perClient.get(clientId)![effSev(i)] += 1;
  }
  for (const s of sites) {
    const cid = s.clientId;
    if (!cid || !clientChecks.has(cid)) continue;
    clientChecks.get(cid)!.push(...gradedChecksFromPayload(latestPayloadAll.get(s.id) ?? null, siteHost.get(s.id)));
  }
  // Per-client and estate posture: one graded-check set per unique domain (no
  // double count across duplicate site rows), with documented per-domain scores.
  const clientPosture = new Map<string, PostureScore>();
  for (const c of clients) clientPosture.set(c.id, aggregateScore(clientChecks.get(c.id)!).aggregate);

  // Estate posture score: a portfolio roll-up, the weighted average across each
  // unique domain's graded checks. Deterministic, higher is better.
  const estateChecks = sites.flatMap((s) => gradedChecksFromPayload(latestPayloadAll.get(s.id) ?? null, siteHost.get(s.id)));
  const { aggregate: estatePosture, perDomain: estatePerDomain } = aggregateScore(estateChecks);

  // Estate compliance alignment, computed from the real SECURITY findings across
  // the portfolio (operational findings are not control failures) and the checks
  // that passed. Same security-only basis as the estate report and the tiles above.
  const estateCompliance = computeCompliance({
    findings: securityInsights.map((i) => ({ id: i.id, title: i.title, type: findingType(i) })),
    passedTypes: passedTypesFromChecks(estateChecks, securityInsights.map((i) => findingType(i))),
    // The estate's PCI readiness lens is in scope when any client takes card payments.
    commerce: clients.some((c) => c.commerce),
    // The estate's CRA readiness is in scope when any client places an EU-market product;
    // the estate's own machine-readable SBOM confirms the inventory duty.
    euMarket: clients.some((c) => c.euMarket),
    sbomAvailable: Boolean(sbom),
  });

  // Clients at risk: ranked by LOWEST posture score first (most at risk),
  // unscored clients last.
  const ranked = [...clients].sort((a, b) => {
    const sa = clientPosture.get(a.id)!.score;
    const sb = clientPosture.get(b.id)!.score;
    if (sa == null && sb == null) return 0;
    if (sa == null) return 1;
    if (sb == null) return -1;
    return sa - sb;
  });

  // The estate's open findings, each drilling into the deep finding detail. The
  // estate's oversight surface; PR3 expands this into a full activity feed.
  const sevRank = (s: string) => (SEVS as readonly string[]).indexOf(s);
  // The one shared domain-to-brand resolver: every finding row leads with its real
  // client/brand, and an estate-scoped (host-internal) finding reads as the explicit
  // estate label, never a bare "estate" or domain the operator has to recognise.
  const attribution = buildAttributionIndex({ clients, sites });
  // The roll-up shows security findings and operational/platform items in clearly
  // labelled groups (the same separation the estate report makes); the canonical
  // security/operational split was computed once above.
  const findingsList = [...securityInsights].sort((a, b) => sevRank(effSev(a)) - sevRank(effSev(b))).slice(0, 12);
  const operationalList = [...operationalInsights].sort((a, b) => sevRank(a.severity) - sevRank(b.severity)).slice(0, 8);
  const toFeedRow = (f: (typeof openInsights)[number], group: "security" | "operational"): FeedRow => ({
    id: f.id,
    title: f.title,
    group,
    dotColor: group === "operational" ? "var(--k-faint)" : toneColor(severityColor(f.severity)),
    meta: `${group === "operational" ? "operational" : agentLabel(f.sourceAgent)} · ${severityKind(f.severity)}`,
    // Compact severity provenance for SECURITY rows only (operational items are not security findings, so the
    // security-evidence cap does not apply to them). Resolved server-side; omitted when there is nothing to tell.
    provenance: group === "security" ? severityProvenance(f.severity, effectiveSeverityRead(f, assessmentFor(corr, f.id))) ?? undefined : undefined,
    attribution: { label: attribution.resolve(f.entityType, f.entityId).label, kind: attribution.resolve(f.entityType, f.entityId).kind },
  });
  const securityRows = findingsList.map((f) => toFeedRow(f, "security"));
  const operationalRows = operationalList.map((f) => toFeedRow(f, "operational"));
  // The grouped-by-client view is built from the COMPLETE finding set (not the capped flat feed) and
  // enumerates EVERY active client, so a tracked client whose only findings are action-level (e.g. an
  // SRI) or external-threat (attributed to the estate roll-up) still appears, honest-empty if it has no
  // own-surface finding. This keeps the active-client set identical to "Clients at risk" above and the
  // dashboard "Clients & sites under watch". Each finding keeps its real tier and attribution; nothing is
  // re-scored. Security findings lead, then operational, both severity-ranked, within each client group.
  const allSecurityRows = [...securityInsights].sort((a, b) => sevRank(effSev(a)) - sevRank(effSev(b))).map((f) => toFeedRow(f, "security"));
  const allOperationalRows = [...operationalInsights].sort((a, b) => sevRank(a.severity) - sevRank(b.severity)).map((f) => toFeedRow(f, "operational"));
  const clientGroups = groupFindingsByClient([...allSecurityRows, ...allOperationalRows], clients.map((c) => c.name));

  // Discovered external assets across the portfolio (attack-surface-discovery). Candidates are NOT
  // scanned or scored until ownership is verified (scope discipline); NEW assets are flagged as drift.
  const discovery = await discoveredAssetsForScope(orgId, { kind: "estate" });

  // Estate-owned domains: the org's own sites linked to the estate host. They get
  // the SAME deep Layer 1 cards as a client, fed by their real posture scans.
  const estateSiteRows = (
    await prisma.site.findMany({ where: { orgId, assetId: { not: null } }, include: { domain: true, asset: true } })
  ).filter((s) => isEstateHostAsset(s.asset));
  const latestPayload = new Map<string, Json>();
  for (const e of postureEvents) if (!latestPayload.has(e.entityId)) latestPayload.set(e.entityId, obj(e.payload) ?? {});
  const arr = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : []);
  const numOf = (v: unknown): number => (typeof v === "number" ? v : Number(v) || 0);
  const estateLayer1: SiteLayer1[] = estateSiteRows.map((s) => {
    const p = latestPayload.get(s.id) ?? null;
    const h = p ? obj(p.headers) : null;
    const tls = p ? obj(p.tls) : null;
    const em = p ? obj(p.email) : null;
    const dn = p ? obj(p.dns) : null;
    const at = p ? obj(p.attack) : null;
    return {
      siteId: s.id,
      host: s.domain?.name ?? s.name,
      hasDomain: Boolean(s.domain),
      reachable: p ? true : null,
      web: h ? { grade: String(h.grade ?? "?"), present: arr(h.present), missing: arr(h.missing), score: numOf(h.score), total: numOf(h.total) || 6 } : null,
      transport: tls ? { grade: String(tls.grade ?? "?"), protocol: typeof tls.protocol === "string" ? tls.protocol : null, authorized: Boolean(tls.authorized), certDays: (() => { const c = obj(tls.cert); return c && typeof c.daysRemaining === "number" ? c.daysRemaining : null; })(), certExpiry: (() => { const c = obj(tls.cert); return c && typeof c.validTo === "string" ? c.validTo.slice(0, 10) : null; })(), issuer: (() => { const c = obj(tls.cert); return c && typeof c.issuer === "string" ? c.issuer : null; })() } : null,
      email: em ? { grade: String(em.grade ?? "?"), state: String(em.state ?? ""), summary: String(em.summary ?? ""), evidence: (obj(em.evidence) as unknown as EmailEvidence) ?? null } : null,
      dns: dn ? { grade: String(dn.grade ?? "?"), state: String(dn.state ?? ""), summary: String(dn.summary ?? ""), evidence: (obj(dn.evidence) as unknown as DnsEvidence) ?? null } : null,
      attack: at ? { grade: String(at.grade ?? "?"), state: String(at.state ?? ""), summary: String(at.summary ?? ""), evidence: (obj(at.evidence) as unknown as AttackEvidence) ?? null } : null,
    };
  });
  const estateSiteIds = new Set(estateSiteRows.map((s) => s.id));
  const kindOfFinding = (title: string): string | null => {
    const t = title.toLowerCase();
    if (t.includes("security header")) return "web";
    if (t.includes("tls")) return "transport";
    if (t.includes("email auth")) return "email";
    if (t.includes("dns hygiene") || t.includes("subdomain takeover")) return "dns";
    if (t.includes("exposed service")) return "attack";
    return null;
  };
  const estateFindingMap: Record<string, string> = {};
  for (const f of openInsights) {
    if (f.entityType === "site" && estateSiteIds.has(f.entityId)) {
      const k = kindOfFinding(f.title);
      if (k) estateFindingMap[`${f.entityId}:${k}`] = f.id;
    }
  }

  // Recent scans across the estate (real posture events): the activity side of the
  // roll-up. Latest scan per site, with the host and grades it produced.
  const hostById = new Map(sites.map((s) => [s.id, s.domain?.name ?? s.name]));
  const clientById = new Map(clients.map((c) => [c.id, c.name]));
  const seenScan = new Set<string>();
  const recentScans: { siteId: string; host: string; client: string; at: Date; headers: string; tls: string }[] = [];
  for (const e of postureEvents) {
    if (seenScan.has(e.entityId)) continue;
    seenScan.add(e.entityId);
    const p = obj(e.payload);
    const h = p ? obj(p.headers) : null;
    const tls = p ? obj(p.tls) : null;
    recentScans.push({
      siteId: e.entityId,
      host: hostById.get(e.entityId) ?? "site",
      client: clientById.get(siteToClient.get(e.entityId) ?? "") ?? "n/a",
      at: e.createdAt,
      headers: h ? String(h.grade ?? "?") : "?",
      tls: tls ? String(tls.grade ?? "?") : "?",
    });
    if (recentScans.length >= 8) break;
  }

  const trend = await postureTrend(orgId, { kind: "estate" });

  // Layer 2 posture trend for the estate: the per-sweep Layer 2 snapshots (coverage
  // and open finding counts) plus the current per-capability states. Degrades to the
  // honest "not enough history yet" state below the minimum.
  const l2trend = await layer2Trend(orgId, { kind: "estate" });
  const l2snap = await layer2Snapshot(orgId, { kind: "estate" });

  // Layer 2 capability coverage for the estate: every capability with its true,
  // live state on the estate's own software. The same builder the client page and
  // the report use, so the capability map is identical across surfaces.
  const coverage = await capabilityCoverageForScope(orgId, { kind: "estate" });

  // Identity and access posture (identity-access), live on the estate's own auth
  // store. PII-free: counts, roles and states only.
  const identity = await identityAccessState(orgId);
  const nhi = await nhiPostureForScope(orgId, { kind: "estate" });

  // Cryptographic inventory (crypto-inventory), the Layer 2 deepening: all four
  // sections live on the estate (the estate is its own host).
  const cryptoInv = await cryptoInventoryForScope(orgId, { kind: "estate" });

  // OS patch posture (os-patch), live on the estate's deployed container image.
  const osPatch = await osPatchState(orgId);
  // EOL/outdated context (Part C) for the estate: the box's own OS release and Node
  // runtime, checked against endoflife.date. Rendered inside the os-patch panel.
  const osEol = await osEolForScope(orgId, { kind: "estate" });
  const hostMalware = await hostMalwareState(orgId);
  // CMS plugins/components outdated (cms-scan), outside-in across the estate's own
  // domains. The estate's Next.js app reads not-applicable (no CMS).
  const cms = await cmsScanForScope(orgId, { kind: "estate" });
  // Web supply-chain monitor (Magecart): third-party scripts on the estate domains.
  const supply = await supplyChainForScope(orgId, { kind: "estate" });
  const nuclei = await nucleiScanForScope(orgId, { kind: "estate" });
  const aiBom = await aiBomState(orgId);
  const exposure = corr.graph; // reuse the graph the corroboration loader already built (never built twice)
  // Phase C2b: the estate sees a COUNTS-ONLY indicator of grounded asset extensions behind its paths (no
  // single client's asset detail); a client profile sees them in full with their grade.
  const exposureAssetExt = await attackPathAssetExtensions(orgId, { kind: "estate" }, exposure);
  const exposureAssetExtTotal = new Set(Object.values(exposureAssetExt).flat().map((x) => x.assetId)).size;
  const unifiedView = await buildUnifiedView(orgId, { kind: "estate" });

  // Accepted risks across the estate: documented, auditable, excluded from the open
  // count and tiles above.
  const acceptedRisks = await acceptedRisksForScope(orgId, { kind: "estate" });

  return (
    <CyberScanProvider sweepUrl="/api/argus/run" body={{}}>
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <PendingDomainBanner domains={pendingDomains} />
      {/* Portfolio band */}
      <Panel icon={ShieldCheck} title={`Cybersecurity · ${orgName} estate`} right={<div style={{ display: "flex", gap: 8 }}><DomainsLink /><HistoryLink /><ResolvedLink /><ExportReportButton /><ScanRunButton /></div>}>
        <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(130px, 1fr))" }}>
          <div className="px-4 py-3" style={{ borderRight: "1px solid var(--k-line)" }}>
            <div className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>clients</div>
            <div className="font-mono" style={{ fontSize: 24, fontWeight: 500, marginTop: 6, lineHeight: 1, color: "var(--k-text)" }}>{String(clients.length).padStart(2, "0")}</div>
          </div>
          <div className="px-4 py-3" style={{ borderRight: "1px solid var(--k-line)" }}>
            <div className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>sites</div>
            <div className="font-mono" style={{ fontSize: 24, fontWeight: 500, marginTop: 6, lineHeight: 1, color: "var(--k-text)" }}>{String(sites.length).padStart(2, "0")}</div>
          </div>
          {SEVS.map((s) => (
            <div key={s} className="px-4 py-3" style={{ borderRight: "1px solid var(--k-line)" }}>
              <div className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>{s}</div>
              <div className="font-mono" style={{ fontSize: 22, fontWeight: 500, marginTop: 6, lineHeight: 1, color: counts[s] ? toneColor(severityColor(s)) : "var(--k-faint)" }}>{String(counts[s]).padStart(2, "0")}</div>
            </div>
          ))}
        </div>
        <div className="flex flex-wrap items-center gap-4 px-4 py-3" style={{ borderTop: "1px solid var(--k-line)" }}>
          <div>
            <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>{POSTURE_SCORE_LABEL.toLowerCase()}</span>
            {estatePosture.score == null ? (
              <span className="font-mono" style={{ fontSize: 13, marginLeft: 10, color: "var(--k-faint)" }}>not scored yet</span>
            ) : (
              <span className="font-mono" data-posture-score={estatePosture.score} style={{ fontSize: 20, fontWeight: 500, marginLeft: 10, color: toneColor(scoreBand(estatePosture.score)) }}>
                {estatePosture.score}<span style={{ fontSize: 11, color: "var(--k-faint)" }}> / 100 · higher is better · grade {scoreGrade(estatePosture.score)}</span>
              </span>
            )}
          </div>
          {estatePosture.score != null ? <ScoreBreakdown posture={estatePosture} scope="estate" perDomain={estatePerDomain} /> : null}
        </div>
        <div className="flex flex-wrap items-center gap-3 px-4 py-3" style={{ borderTop: "1px solid var(--k-line)" }}>
          <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>grade distribution</span>
          {scoredSites === 0 ? (
            <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>no sites scored yet</span>
          ) : (
            <>
              {GRADES.map((g) => (
                <span key={g} className="font-mono" style={{ fontSize: 11, color: gradeDist[g] ? "var(--k-text)" : "var(--k-faint)" }}>{g} {gradeDist[g]}</span>
              ))}
              {unscoredSites > 0 ? <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>· {unscoredSites} not scored yet</span> : null}
            </>
          )}
        </div>
        <ComplianceGrid items={estateCompliance} />
      </Panel>

      {/* Posture trend over time (estate sweep snapshots) */}
      <PostureTrendPanel trend={trend} />

      {/* Layer 2 posture trend over time (per-sweep Layer 2 snapshots) */}
      <Layer2TrendPanel trend={l2trend} snapshot={l2snap} />

      {/* Clients at risk */}
      <ScanRegion>
      <Panel icon={Users} title="Clients at risk" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>ranked by lowest posture score</span>}>
        {clients.length === 0 ? (
          <div className="px-5 py-8 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>No clients yet. Add a client to assess its posture.</div>
        ) : (
          ranked.map((c, i) => {
            const cc = perClient.get(c.id)!;
            const score = clientPosture.get(c.id)!.score;
            const worst = SEVS.find((s) => cc[s] > 0);
            return (
              <div key={c.id} className="flex flex-wrap items-center gap-3 px-5 py-3" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
                <span style={{ width: 7, height: 7, borderRadius: 9, background: worst ? toneColor(severityColor(worst)) : "var(--k-faint)" }} />
                <span style={{ fontSize: 14, flex: "1 1 160px", color: "var(--k-text)" }}>{c.name}</span>
                <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)", width: 70 }}>{c._count.sites} sites</span>
                <span className="font-mono" style={{ fontSize: 11, width: 150, color: score == null ? "var(--k-faint)" : toneColor(scoreBand(score)) }} title={POSTURE_SCORE_LABEL}>
                  {score == null ? "not assessed yet" : `posture ${score} / 100`}
                </span>
                <OpenClientButton clientId={c.id} />
              </div>
            );
          })
        )}
      </Panel>

      {/* Estate activity roll-up: every client's open findings (each drilling into
          the deep finding detail) and the recent scans behind them. */}
      <Panel icon={ListChecks} title="Estate activity · findings and scans" right={<span className="font-mono" style={{ fontSize: 11, color: securityInsights.length ? "var(--k-amber)" : "var(--k-faint)" }}>{insightBreakdownLabel(insightBreakdown)} open</span>}>
        {/* Findings feed with a clear leading client/brand label on every row and a
            group/filter-by-client control (default view unchanged). */}
        <EstateFindingsFeed security={securityRows} operational={operationalRows} clientGroups={clientGroups} />
        <div className="px-5 py-2 font-mono" style={{ fontSize: 10, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", borderBottom: "1px solid var(--k-line)" }}>recent scans</div>
        {recentScans.length === 0 ? (
          <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>No scans yet. Run a sweep to assess the estate.</div>
        ) : (
          recentScans.map((s, i) => (
            <div key={s.siteId} className="flex flex-wrap items-center gap-3 px-5 py-2.5 font-mono" style={{ fontSize: 11, borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
              <span style={{ color: "var(--k-sub)", flex: "1 1 200px" }}>{s.host}</span>
              <span style={{ color: "var(--k-faint)" }}>{s.client}</span>
              <span style={{ color: "var(--k-faint)" }}>headers {s.headers} · tls {s.tls}</span>
              <span style={{ color: "var(--k-faint)" }}>{relativeTime(s.at)}</span>
            </div>
          ))
        )}
      </Panel>
      </ScanRegion>

      {/* Discovered assets / shadow IT across the portfolio. Candidates are NOT scanned or scored until
          ownership is verified through the domain-verification gate (scope discipline). */}
      {discovery.candidateCount > 0 || discovery.state === "unavailable" ? (
        <ScanRegion>
        <Panel
          icon={Radar}
          title="Discovered assets (verify to bring into scope)"
          right={<span className="font-mono" style={{ fontSize: 11, color: discovery.newCount > 0 ? "var(--k-amber)" : "var(--k-faint)" }}>{discovery.candidateCount} candidate{discovery.candidateCount === 1 ? "" : "s"}{discovery.newCount > 0 ? ` · ${discovery.newCount} new` : ""}</span>}
        >
          <div className="px-5 py-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
            {discovery.state === "unavailable"
              ? "The discovery provider was unavailable this run, so no external footprint was read. This is an honest unavailable state, never a shadow-IT clean bill."
              : "Found outside-in from certificate-transparency and DNS, beyond the declared domains. Each is a CANDIDATE (possible shadow IT): it is not scanned or scored until ownership is verified through the domain gate. Outside-in and partial, never a complete map."}
          </div>
          {discovery.candidates.map((d, i) => (
            <div key={d.hostname} data-discovered-asset className="flex flex-wrap items-center gap-3 px-5 py-3" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
              <Radar size={14} color={d.isNew ? "var(--k-amber)" : "var(--k-faint)"} style={{ flexShrink: 0 }} />
              <div style={{ flex: "2 1 280px", minWidth: 0 }}>
                <div style={{ fontSize: 14, color: "var(--k-text)" }}>{d.hostname}{d.isNew ? <span className="font-mono" style={{ fontSize: 10, color: "var(--k-amber)", marginLeft: 8 }}>NEW</span> : null}</div>
                <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 2 }}>via {d.source} · first seen {relativeTime(d.firstSeen)} · candidate, not scanned until verified</div>
              </div>
            </div>
          ))}
        </Panel>
        </ScanRegion>
      ) : null}

      {/* Accepted risks: documented, auditable, excluded from the open count above */}
      <AcceptedRisksPanel risks={acceptedRisks} />

      {/* Estate Layer 1 · the SAME deep cards, for the org's own domains */}
      <ScanRegion>
        <Panel icon={Globe} title="Your own Layer 1 · estate domains">
          {estateLayer1.length === 0 ? (
            <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
              No estate domains linked yet. Assign one of your own domains to the estate host (from a client&apos;s host posture) to assess your own infrastructure with the full Layer 1 depth here. We do not score unscanned domains.
            </div>
          ) : (
            <Layer1Cards sites={estateLayer1} findingMap={estateFindingMap} />
          )}
        </Panel>
      </ScanRegion>

      {/* Estate Layer 2 (LIVE) - reuse the dashboard Infrastructure & security sources */}
      <Panel icon={Server} title="Your own Layer 2 · host posture (live)">
        <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))" }}>
          <Cell borderLeft={false} icon={Flame} label="Firewall" status={telemetry.firewall.status} sc={toneColor(telemetry.firewall.tone)} l1={telemetry.firewall.l1} l2={telemetry.firewall.l2} />
          <Cell icon={Bug} label="Malware scanner" status={telemetry.malware.status} sc={toneColor(telemetry.malware.tone)} l1={telemetry.malware.l1} l2={telemetry.malware.l2} />
          <Cell icon={DatabaseBackup} label="Backups" status={telemetry.backups.status} sc={toneColor(telemetry.backups.tone)} l1={telemetry.backups.l1} l2={telemetry.backups.l2} />
          <Cell icon={Camera} label="Snapshots" status={telemetry.snapshots.status} sc={toneColor(telemetry.snapshots.tone)} l1={telemetry.snapshots.l1} l2={telemetry.snapshots.l2} />
        </div>
        <div className="px-5 py-3 font-mono" style={{ fontSize: 10, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>
          host-agent deep checks (process, kernel, runtime intrusion) are honest hooks, not connected yet.
        </div>
      </Panel>

      {/* Estate Layer 2 (LIVE) · SBOM + VEX on the estate's own software */}
      <SbomPanel sbom={sbom} exportHref="/cybersecurity/report/sbom" scaKev={scaKev} />

      {/* Estate Layer 2 (LIVE) · identity and access posture on the estate's own
          auth store (PII-free: counts, roles and states only) */}
      <IdentityAccessPanel state={identity} />
      {/* C3 -- non-human-identity + secrets-sprawl posture (composes secret-scan + IdP/IAM; honest-unavailable
          per dimension until a producer is wired, never a fabricated inventory). */}
      <NhiPanel nhi={nhi} />

      {/* Estate Layer 2 (LIVE) · cryptographic inventory (the Layer 2 deepening of
          the Layer 1 quantum readiness readout) */}
      <CryptoInventoryPanel inv={cryptoInv} />

      {/* Estate Layer 2 (LIVE) · OS patch posture on the deployed container image */}
      <OsPatchPanel state={osPatch} eol={osEol} />

      {/* Estate Layer 2 (LIVE) · host malware defence from the ClamAV scan evidence */}
      <HostMalwarePanel state={hostMalware} />

      {/* Layer 2 (OUTSIDE-IN) · outdated/vulnerable CMS components on the estate domains */}
      <CmsPanel cms={cms} />

      {/* Layer 2 (OUTSIDE-IN) web supply-chain monitor (Magecart-class skimming) */}
      <SupplyChainPanel supply={supply} />

      {/* Layer 2 (OUTSIDE-IN) passive Nuclei web scan */}
      <NucleiPanel nuclei={nuclei} />

      {/* Layer 2 (host-internal) AI exposure / AI-BOM */}
      <AiBomPanel state={aiBom} />

      {/* X1c -- AI tool/skill supply chain + deepened lethal trifecta (composes X1b; unvetted != malicious;
          confirmed-malicious/compromised unrepresentable without evidence). */}
      <ToolSkillSupplyChainPanel tsc={await toolSkillSupplyChainForScope(orgId, { kind: "estate" })} />

      {/* X2 -- validated recovery: per-recovery-path restore-PROOF (proven-recoverable / failed / could-not-run),
          composing backup-verify + the ransomware exfil context. Reflects the real degraded state honestly. */}
      <ValidatedRecoveryPanel recovery={await validatedRecoveryForScope(orgId, { kind: "estate" })} />

      {/* Exposure graph / prioritized attack paths (CTEM) */}
      <ExposureGraphPanel graph={exposure} assetExtensionTotal={exposureAssetExtTotal} />
      <UnifiedExposurePanel unified={unifiedView} />
      <RemediationPanel plan={optimizeRemediation(exposure)} />
      <PrioritizationPanel orgId={orgId} scope={{ kind: "estate" }} />

      {/* Layer 2 capability coverage: every external capability with its true live
          state on the estate. Present on both profiles (roadmap on a client). */}
      <Layer2CoveragePanel coverage={coverage} />

      {/* Layer 3 + foundation */}
      <div className="grid gap-5" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))" }}>
        <Panel icon={Radar} title="Layer 3 · test here first">
          <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
            Pre-production assessment of estate changes is on the roadmap.
          </div>
        </Panel>
        <Panel icon={ShieldCheck} title="Foundation">
          <div className="px-5 py-6 font-mono" style={{ fontSize: 11, color: "var(--k-sub)", lineHeight: 1.7 }}>
            cert-watch · TLS expiry. site-posture · headers and TLS grade. argus-core · reasoning. All
            findings flow into the insight lifecycle and the approvals queue.
          </div>
        </Panel>
      </div>
    </div>
    </CyberScanProvider>
  );
}
