import { ShieldCheck, ListChecks, Globe, Radar, History, Server, Flame, Bug, DatabaseBackup, Camera } from "lucide-react";

import { prisma } from "@/lib/prisma";
import { insightsForClient, severityColor, severityKind, reconcileFindings, agentLabel } from "@/lib/insights";
import { relativeTime } from "@/lib/utils";
import { severityCounts, findingType, REMEDIATION, classifyScopeInsights } from "@/lib/cyber";
import { aggregateScore, gradedChecksFromPayload, scoreBand, scoreGrade, POSTURE_SCORE_LABEL } from "@/lib/posture-score";
import { computeCompliance, passedTypesFromChecks } from "@/lib/compliance";
import { ScoreBreakdown } from "@/components/cyber/score-breakdown";
import { ComplianceGrid } from "@/components/cyber/compliance-grid";
import { getPlatformTelemetry, resolveEstateHostLinks } from "@/lib/platform";
import { Panel, Cell, toneColor } from "@/components/instrument/instrument";
import { discoveredAssetsForScope } from "@/lib/agents/attack-surface-discovery";
import { SbomPanel } from "@/components/cyber/sbom-panel";
import { Layer2CoveragePanel } from "@/components/cyber/layer2-coverage";
import { ClientHostPosturePanel } from "@/components/cyber/client-host-posture";
import { hostAgentPostureForClient } from "@/lib/agents/host-agent";
import { Layer2TrendPanel } from "@/components/cyber/layer2-trend";
import { layer2Trend, layer2Snapshot } from "@/lib/layer2-posture";
import { IdentityAccessPanel } from "@/components/cyber/identity-access-panel";
import { NhiPanel } from "@/components/cyber/nhi-posture-panel";
import { nhiPostureForScope } from "@/lib/agents/nhi-posture";
import { ValidatedRecoveryPanel } from "@/components/cyber/validated-recovery-panel";
import { validatedRecoveryForScope } from "@/lib/agents/validated-recovery";
import { ToolSkillSupplyChainPanel } from "@/components/cyber/tool-skill-supply-chain-panel";
import { toolSkillSupplyChainForScope } from "@/lib/agents/tool-skill-supply-chain";
import { CryptoInventoryPanel } from "@/components/cyber/crypto-inventory-panel";
import { capabilityCoverageForScope } from "@/lib/agents/coverage";
import { cryptoInventoryForScope } from "@/lib/agents/crypto-inventory";
import { OsPatchPanel } from "@/components/cyber/os-patch-panel";
import { osEolForScope } from "@/lib/agents/os-patch";
import { HostMalwarePanel } from "@/components/cyber/host-malware-panel";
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
import { attackPathAssetExtensions } from "@/lib/exposure-graph";
import { corroborationForScope, assessmentFor } from "@/lib/argus/corroboration";
import { effectiveSeverityRead, readSeverity } from "@/lib/argus/evidence-invariant";
import { SeverityProvenanceLine } from "@/components/cyber/severity-provenance";
import { optimizeRemediation } from "@/lib/argus/remediation";
import { AcceptedRisksPanel } from "@/components/cyber/accepted-risks-panel";
import { acceptedRisksForScope } from "@/lib/insights";
import { ApproveFixButton } from "@/components/cyber/approve-fix-button";
import { AssignHostButton } from "@/components/cyber/assign-host-button";
import { CyberScanProvider, ScanRunButton, ScanRegion } from "@/components/cyber/scan-shell";
import { ExportReportButton } from "@/components/cyber/export-report-button";
import { HistoryLink } from "@/components/cyber/history-link";
import { ResolvedLink } from "@/components/cyber/resolved-link";
import { DomainsLink } from "@/components/cyber/domains-link";
import { PendingDomainBanner } from "@/components/cyber/pending-domain-banner";
import { unverifiedDomainsForScope } from "@/lib/domain-verify";
import { NavLink } from "@/components/loader/nav-link";
import { Layer1Cards, type SiteLayer1, type EmailEvidence, type DnsEvidence, type AttackEvidence } from "@/components/cyber/layer1";
import { PostureTrendPanel } from "@/components/cyber/posture-trend";
import { postureTrend } from "@/lib/posture-trend";
import { assignEstateHostAction } from "@/app/(dashboard)/cybersecurity/actions";
import { EntitlementGate } from "@/components/entitlement/entitlement-gate";
import { currentSubject } from "@/lib/entitlement-context";
import { resolveEntitlement } from "@/lib/entitlements";

type Json = Record<string, unknown>;
function obj(v: unknown): Json | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : null;
}

const SEVS = ["critical", "high", "medium", "low", "info"] as const;

export async function ClientCybersecurity({
  orgId,
  clientId,
  clientName,
}: {
  orgId: string;
  clientId: string;
  clientName: string;
}) {
  const sites = await prisma.site.findMany({
    where: { orgId, clientId },
    include: { domain: true, asset: true },
    orderBy: { createdAt: "desc" },
  });
  const siteIds = sites.map((s) => s.id);
  const pendingDomains = await unverifiedDomainsForScope(orgId, { kind: "client", clientId });

  const events = siteIds.length
    ? await prisma.event.findMany({
        where: {
          orgId,
          source: "site-posture",
          entityType: "site",
          entityId: { in: siteIds },
          type: { in: ["posture.checked", "posture.error"] },
        },
        orderBy: { createdAt: "desc" },
        take: 60,
      })
    : [];

  const latest = new Map<string, (typeof events)[number]>();
  for (const e of events) if (!latest.has(e.entityId)) latest.set(e.entityId, e);
  const scanned = events.some((e) => e.type === "posture.checked");

  // Host linking, from the single source of truth (platform.resolveEstateHostLinks)
  // so the finding engine, this Layer 2 panel, and the report agree. A site served
  // from our estate VPS shares the estate's real host posture; a manual assignment
  // wins over IP matching (proxy/CDN hides the IP).
  const links = await resolveEstateHostLinks(orgId);
  const estateSites = sites.filter((s) => links.get(s.id)?.onEstate);
  const nonEstateSites = sites.filter((s) => !links.get(s.id)?.onEstate);
  const estateHostedSiteIds = estateSites.map((s) => s.id);
  const nonEstateSiteCount = nonEstateSites.length;

  // Reconcile before findings are read, using the genuinely-linked site ids from
  // the single source, so the host-unverified finding only clears for a site that
  // is really linked (and stays open otherwise).
  await reconcileFindings(orgId, { estateHostedSiteIds: [...links.values()].filter((l) => l.onEstate).map((l) => l.siteId) });

  // Client-facing security findings only: operational/platform findings (a client
  // onboarded, a site without a domain) are not part of a client's external
  // security assessment, so the client page and the client report both omit them.
  // Client-facing external-posture findings only: operational/data-hygiene
  // findings and estate-context host-linkage findings are excluded. Host posture
  // for a client is the honest "Layer 2 not connected" state (the Layer 2 panel
  // below), never a HIGH priority-queue finding with an estate-host remediation.
  // One reconciled classification, identical to the client Dashboard: security findings drive the
  // priority queue and the score; operational items get their own panel below (so an operational client
  // item that shows on the Dashboard feed always has a home here too); a client's host-linkage findings
  // are hidden (rendered as the honest "Layer 2 not connected" host-posture state, never a finding).
  const allClientInsights = await insightsForClient(orgId, clientId, siteIds);
  const classified = classifyScopeInsights(allClientInsights, "client");
  const findings = classified.security;
  const operationalList = classified.operational;

  // Discovered external assets (attack-surface-discovery): candidates found outside-in beyond the
  // declared domains. SCOPE DISCIPLINE: a candidate is NOT scanned or scored until ownership is verified;
  // this panel surfaces it as "verify ownership to bring into scope," with NEW assets flagged as drift.
  const discovery = await discoveredAssetsForScope(orgId, { kind: "client", clientId, clientName });

  // Real estate host posture, fetched only when at least one site is estate-hosted.
  const telemetry = estateHostedSiteIds.length ? await getPlatformTelemetry(orgId) : null;

  // Per-site Layer 1 evidence for the external-surface cards (web headers, TLS,
  // email auth, DNS hygiene), read from the latest posture scan. Honest nulls when
  // a site has no domain or has not been scanned yet.
  const arr = (v: unknown): string[] => (Array.isArray(v) ? v.map(String) : []);
  const numOf = (v: unknown): number => (typeof v === "number" ? v : Number(v) || 0);
  const layer1Sites: SiteLayer1[] = sites.map((s) => {
    const ev = latest.get(s.id);
    const p = ev?.type === "posture.checked" ? obj(ev.payload) : null;
    const h = p ? obj(p.headers) : null;
    const tls = p ? obj(p.tls) : null;
    const em = p ? obj(p.email) : null;
    const dn = p ? obj(p.dns) : null;
    const at = p ? obj(p.attack) : null;
    return {
      siteId: s.id,
      host: s.domain?.name ?? s.name,
      hasDomain: Boolean(s.domain),
      reachable: !ev ? null : ev.type === "posture.error" ? false : true,
      web: h ? { grade: String(h.grade ?? "?"), present: arr(h.present), missing: arr(h.missing), score: numOf(h.score), total: numOf(h.total) || 6 } : null,
      transport: tls ? { grade: String(tls.grade ?? "?"), protocol: typeof tls.protocol === "string" ? tls.protocol : null, authorized: Boolean(tls.authorized), certDays: (() => { const c = obj(tls.cert); return c && typeof c.daysRemaining === "number" ? c.daysRemaining : null; })(), certExpiry: (() => { const c = obj(tls.cert); return c && typeof c.validTo === "string" ? c.validTo.slice(0, 10) : null; })(), issuer: (() => { const c = obj(tls.cert); return c && typeof c.issuer === "string" ? c.issuer : null; })() } : null,
      email: em ? { grade: String(em.grade ?? "?"), state: String(em.state ?? ""), summary: String(em.summary ?? ""), evidence: (obj(em.evidence) as unknown as EmailEvidence) ?? null } : null,
      dns: dn ? { grade: String(dn.grade ?? "?"), state: String(dn.state ?? ""), summary: String(dn.summary ?? ""), evidence: (obj(dn.evidence) as unknown as DnsEvidence) ?? null } : null,
      attack: at ? { grade: String(at.grade ?? "?"), state: String(at.state ?? ""), summary: String(at.summary ?? ""), evidence: (obj(at.evidence) as unknown as AttackEvidence) ?? null } : null,
    };
  });

  // Map each Layer 1 check (per site) to its open finding id, so a card row links
  // to the deep finding detail when a real finding exists.
  const kindOfFinding = (title: string): string | null => {
    const t = title.toLowerCase();
    if (t.includes("security header")) return "web";
    if (t.includes("tls")) return "transport";
    if (t.includes("email auth")) return "email";
    if (t.includes("dns hygiene") || t.includes("subdomain takeover")) return "dns";
    if (t.includes("exposed service")) return "attack";
    return null;
  };
  const layer1FindingMap: Record<string, string> = {};
  for (const f of findings) {
    if (f.entityType === "site") {
      const k = kindOfFinding(f.title);
      if (k) layer1FindingMap[`${f.entityId}:${k}`] = f.id;
    }
  }

  // Escalation invariant (read-time): thread corroboration so the security priority queue and the severity
  // count tiles rank/count by EFFECTIVE severity (capped to the evidence tier), not the raw scanner claim.
  // The loader also returns the exposure graph, reused below so it is never built twice. A finding whose
  // corroboration cannot be determined (unknown) preserves its raw severity -- never silently capped.
  const escScope = { kind: "client" as const, clientId, clientName };
  const corr = await corroborationForScope(orgId, escScope);
  const effSev = (f: (typeof findings)[number]) => readSeverity(effectiveSeverityRead(f, assessmentFor(corr, f.id)));

  const counts = severityCounts(findings.map((f) => ({ severity: effSev(f) })));
  // Security posture score: deterministic, from the graded Layer 1 checks of this
  // client's sites (pooled), higher is better. Independent of finding counts.
  const postureChecks = sites.flatMap((s) => {
    const ev = latest.get(s.id);
    const p = ev?.type === "posture.checked" ? obj(ev.payload) : null;
    return gradedChecksFromPayload(p, s.domain?.name ?? s.name);
  });
  // Consolidate by domain: one graded-check set per unique domain (no double
  // count across duplicate site rows), with the per-domain scores and a
  // documented aggregate. A single-domain client reads the same number as before.
  const { aggregate: posture, perDomain } = aggregateScore(postureChecks);

  // Compliance alignment computed from the real findings: failing controls from
  // open findings, passing controls from the checks that graded A/B.
  // PCI readiness lens (commerce) and CRA readiness (EU market) are per-client scoped.
  const clientFlags = await prisma.client.findUnique({ where: { id: clientId }, select: { commerce: true, euMarket: true } });
  const compliance = computeCompliance({
    findings: findings.map((f) => ({ id: f.id, title: f.title, type: findingType(f) })),
    passedTypes: passedTypesFromChecks(postureChecks, findings.map((f) => findingType(f))),
    commerce: clientFlags?.commerce ?? false,
    euMarket: clientFlags?.euMarket ?? false,
    // The client's own SBOM is host-gated (the host agent), so the SBOM inventory duty is
    // not confirmed outside-in for a client.
    sbomAvailable: false,
  });
  const order = SEVS as readonly string[];
  // Rank by EFFECTIVE severity (evidence-earned), so an uncorroborated detected critical does not outrank a
  // validated one; a validated/corroborated critical still ranks first, an unknown-corroboration finding by
  // its raw grade.
  const ranked = [...findings].sort((a, b) => order.indexOf(effSev(a)) - order.indexOf(effSev(b)));

  const trend = await postureTrend(orgId, { kind: "client", clientId, clientName });

  // Layer 2 capability coverage for this client: every capability with its true,
  // client-scoped state. Host-gated capabilities read as roadmap (no estate data);
  // crypto-probe reads live against this client's own transport. Same builder the
  // estate page and the report use, so the surfaces cannot diverge.
  const coverage = await capabilityCoverageForScope(orgId, { kind: "client", clientId, clientName });

  // Agent-fed host posture for this client: the honest-states flip across the reader
  // capabilities the host agent reports (roadmap until enrolled, live on fresh signed
  // evidence, unavailable if silent). Client-boundary safe and PII-free.
  const hostPosture = await hostAgentPostureForClient(orgId, clientId);

  // Layer 2 posture trend for this client: the per-sweep Layer 2 snapshots of its live
  // outside-in capabilities (the cryptographic inventory), with the host-gated set
  // honestly marked roadmap. Degrades to "not enough history yet" below the minimum.
  const l2scope = { kind: "client" as const, clientId, clientName };
  const l2trend = await layer2Trend(orgId, l2scope);
  const l2snap = await layer2Snapshot(orgId, l2scope);
  // CMS plugins/components outdated (cms-scan), outside-in for this client's own domains.
  const cms = await cmsScanForScope(orgId, l2scope);
  const supply = await supplyChainForScope(orgId, l2scope);
  const nuclei = await nucleiScanForScope(orgId, l2scope);
  const exposure = corr.graph; // reuse the graph the corroboration loader already built (never built twice)
  // Phase C2b: per-path grounded asset extensions for this client (detail with edge grade).
  const exposureAssetExt = await attackPathAssetExtensions(orgId, l2scope, exposure);
  const unifiedView = await buildUnifiedView(orgId, l2scope);
  // EOL/outdated context (Part C), OUTSIDE-IN for this client's domains (header service
  // versions vs endoflife.date). Rendered inside the os-patch panel even while the OS
  // package layer stays roadmap.
  const osEol = await osEolForScope(orgId, l2scope);

  // Cryptographic inventory (crypto-inventory) for this client. Sections 1, 2 and 4
  // are outside-in, so they render LIVE for this client's own domains now; the
  // host-internal primitives section shows the honest roadmap state.
  const cryptoInv = await cryptoInventoryForScope(orgId, { kind: "client", clientId, clientName });

  // Accepted risks scoped to this client: documented, auditable, and excluded from
  // the open count and tiles above (never the estate's or another client's).
  const acceptedRisks = await acceptedRisksForScope(orgId, { kind: "client", clientId, siteIds });

  // Entitlement gating (Stage 2): resolve this request's subject once from the single source of truth, then
  // gate the genuinely tier-differentiated capability surfaces. Layer 1 external posture is in every tier, so
  // it is never gated. The owner/estate is ungated by construction, so the panels always render for it; a
  // non-owner client on a plan without the capability sees the clean "available at [tier]" affordance, never
  // a broken panel. Gating is orthogonal to each panel's own honest-unavailable state (which still applies
  // once entitled): "not in your plan" and "not wired yet" are kept distinct.
  const subject = await currentSubject();
  const hostAssuranceState = resolveEntitlement(subject, "host-assurance");
  const offensiveValidationState = resolveEntitlement(subject, "offensive-validation");

  return (
    <CyberScanProvider sweepUrl="/api/clients/sweep" body={{ clientId }}>
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <PendingDomainBanner domains={pendingDomains} />
      {/* Triage */}
      <Panel
        icon={ShieldCheck}
        title={`Cybersecurity · ${clientName}`}
        right={<div style={{ display: "flex", gap: 8 }}><DomainsLink /><HistoryLink /><ResolvedLink /><ExportReportButton /><ScanRunButton /></div>}
      >
        <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))" }}>
          <div className="px-4 py-3" style={{ borderRight: "1px solid var(--k-line)" }}>
            <div className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>{POSTURE_SCORE_LABEL.toLowerCase()}</div>
            {posture.score == null ? (
              <div className="font-mono" style={{ fontSize: 14, marginTop: 8, color: "var(--k-faint)" }}>not scored yet</div>
            ) : (
              <>
                <div className="font-mono" data-posture-score={posture.score} style={{ fontSize: 26, fontWeight: 500, marginTop: 4, lineHeight: 1, color: toneColor(scoreBand(posture.score)) }}>
                  {posture.score}
                  <span style={{ fontSize: 12, color: "var(--k-faint)" }}> / 100</span>
                </div>
                <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 4 }}>deterministic · higher is better · grade {scoreGrade(posture.score)}</div>
              </>
            )}
          </div>
          {SEVS.map((s) => (
            <div key={s} className="px-4 py-3" style={{ borderRight: "1px solid var(--k-line)" }}>
              <div className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>{s}</div>
              <div className="font-mono" style={{ fontSize: 22, fontWeight: 500, marginTop: 6, lineHeight: 1, color: counts[s] ? toneColor(severityColor(s)) : "var(--k-faint)" }}>
                {String(counts[s]).padStart(2, "0")}
              </div>
            </div>
          ))}
        </div>
        {posture.score != null ? (
          <div className="px-4 py-3" style={{ borderTop: "1px solid var(--k-line)" }}>
            <ScoreBreakdown posture={posture} scope="client" perDomain={perDomain} />
          </div>
        ) : null}
        <ComplianceGrid items={compliance} />
      </Panel>

      {/* Posture trend over time (this client's own sweep snapshots) */}
      <PostureTrendPanel trend={trend} />

      {/* Priority queue */}
      <ScanRegion>
      <Panel
        icon={ListChecks}
        title="Priority queue"
        right={<span className="font-mono" style={{ fontSize: 11, color: findings.length ? "var(--k-amber)" : "var(--k-faint)" }}>{findings.length} open</span>}
      >
        {ranked.length === 0 ? (
          <div className="px-5 py-8 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
            {scanned ? "No open findings. Posture is clean for the latest scan." : "No findings yet. Run a sweep to assess this client."}
          </div>
        ) : (
          ranked.map((f, i) => {
            const sev = toneColor(severityColor(f.severity));
            const type = findingType(f);
            return (
              <div key={f.id} className="flex flex-wrap items-start gap-3 px-5 py-3" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
                <span style={{ width: 3, alignSelf: "stretch", background: sev }} />
                <NavLink href={`/cybersecurity/finding/${f.id}`} style={{ flex: "2 1 280px", minWidth: 0, display: "block" }}>
                  <div style={{ fontSize: 14, color: "var(--k-text)", lineHeight: 1.35 }}>{f.title}</div>
                  <div className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", marginTop: 3, lineHeight: 1.5 }}>
                    {f.recommendation ?? REMEDIATION[type]}
                  </div>
                  <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3 }}>
                    {agentLabel(f.sourceAgent)} · {severityKind(f.severity)} · {type} · view detail
                  </div>
                  <SeverityProvenanceLine raw={f.severity} eff={effectiveSeverityRead(f, assessmentFor(corr, f.id))} />
                </NavLink>
                {type === "host" && f.entityType === "site" ? (
                  <AssignHostButton siteId={f.entityId} />
                ) : (
                  <ApproveFixButton insightId={f.id} />
                )}
              </div>
            );
          })
        )}
        {/* Honest host gap: only for sites NOT on our infrastructure. Estate-hosted
            sites have real, linked host posture below, so this gap does not apply. */}
        {nonEstateSiteCount > 0 ? (
          <div className="flex flex-wrap items-center gap-3 px-5 py-3" style={{ borderTop: "1px solid var(--k-line)" }}>
            <Server size={14} color="var(--k-faint)" style={{ flexShrink: 0 }} />
            <div style={{ flex: "2 1 280px", minWidth: 0 }}>
              <div style={{ fontSize: 14, color: "var(--k-text)" }}>
                Host posture not assessed{estateSites.length > 0 ? ` (${nonEstateSiteCount} off-estate site${nonEstateSiteCount === 1 ? "" : "s"})` : ""}
              </div>
              <div className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", marginTop: 3 }}>{REMEDIATION.host}</div>
            </div>
            <span className="font-mono" title="Coming soon" style={{ fontSize: 11, color: "var(--k-faint)", border: "1px solid var(--k-line)", padding: "5px 11px", cursor: "not-allowed" }}>
              install agent · coming soon
            </span>
          </div>
        ) : null}
      </Panel>
      </ScanRegion>

      {/* Operational items: onboarding/data-hygiene and Argus recommendations for this client. They are
          NOT security findings (never counted in the severity tiles or the score), but they have a home
          here so anything that shows on the client Dashboard feed is never absent from this page. */}
      {operationalList.length > 0 ? (
        <Panel
          icon={ListChecks}
          title="Operational items"
          right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{operationalList.length}</span>}
        >
          {[...operationalList]
            .sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity))
            .map((f, i) => (
              <div key={f.id} data-operational-item className="flex flex-wrap items-start gap-3 px-5 py-3" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}>
                <span style={{ width: 3, alignSelf: "stretch", background: "var(--k-faint)" }} />
                <NavLink href={`/cybersecurity/finding/${f.id}`} style={{ flex: "2 1 280px", minWidth: 0, display: "block" }}>
                  <div style={{ fontSize: 14, color: "var(--k-text)", lineHeight: 1.35 }}>{f.title}</div>
                  {f.recommendation ? (
                    <div className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", marginTop: 3, lineHeight: 1.5 }}>{f.recommendation}</div>
                  ) : null}
                  <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3 }}>
                    {agentLabel(f.sourceAgent)} · operational · view detail
                  </div>
                </NavLink>
              </div>
            ))}
        </Panel>
      ) : null}

      {/* Discovered assets / shadow IT: outside-in footprint discovery. Candidates are NOT scanned or
          scored until ownership is verified through the domain-verification gate (scope discipline). */}
      {discovery.candidateCount > 0 || discovery.state === "unavailable" ? (
        <Panel
          icon={Radar}
          title="Discovered assets (verify to bring into scope)"
          right={<span className="font-mono" style={{ fontSize: 11, color: discovery.newCount > 0 ? "var(--k-amber)" : "var(--k-faint)" }}>{discovery.candidateCount} candidate{discovery.candidateCount === 1 ? "" : "s"}{discovery.newCount > 0 ? ` · ${discovery.newCount} new` : ""}</span>}
        >
          <div className="px-5 py-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
            {discovery.state === "unavailable"
              ? "The discovery provider was unavailable this run, so no external footprint was read. This is an honest unavailable state, never a shadow-IT clean bill."
              : "Found outside-in from certificate-transparency and DNS, beyond the declared domains. Each is a CANDIDATE (possible shadow IT): it is not scanned or scored until you verify ownership through the domain gate. Outside-in and partial, never a complete map."}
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
      ) : null}

      {/* Accepted risks: documented, auditable, excluded from the open count above */}
      <AcceptedRisksPanel risks={acceptedRisks} />

      {/* Layer 1 · external surface, with per-check drill-down */}
      <ScanRegion>
        <Panel icon={Globe} title="Layer 1 · external surface">
          <Layer1Cards sites={layer1Sites} findingMap={layer1FindingMap} />
        </Panel>
      </ScanRegion>

      {/* History */}
      <Panel icon={History} title="Scan history">
        {events.filter((e) => e.type === "posture.checked").length === 0 ? (
          <div className="px-5 py-8 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>Not enough scans yet.</div>
        ) : (
          events
            .filter((e) => e.type === "posture.checked")
            .slice(0, 12)
            .map((e, i) => {
              const p = obj(e.payload);
              const h = p ? obj(p.headers) : null;
              const tls = p ? obj(p.tls) : null;
              return (
                <div key={e.id} className="flex flex-wrap items-center gap-3 px-5 py-2.5 font-mono" style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none", fontSize: 11 }}>
                  <span style={{ color: "var(--k-sub)", flex: "1 1 160px" }}>{p ? String(p.host ?? "") : ""}</span>
                  <span style={{ color: "var(--k-faint)" }}>headers {h ? String(h.grade ?? "?") : "?"}</span>
                  <span style={{ color: "var(--k-faint)" }}>tls {tls ? String(tls.grade ?? "?") : "?"}</span>
                  <span style={{ color: "var(--k-faint)" }}>{relativeTime(e.createdAt)}</span>
                </div>
              );
            })
        )}
      </Panel>

      {/* Honest hooks */}
      <div className="grid gap-5" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))" }}>
        <Panel
          icon={Server}
          title="Layer 2 · host posture"
          right={
            telemetry ? (
              <span className="font-mono" style={{ fontSize: 10, color: "var(--k-green)" }}>linked to estate host</span>
            ) : null
          }
        >
          {telemetry ? (
            <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))" }}>
              <Cell borderLeft={false} icon={Flame} label="Firewall" status={telemetry.firewall.status} sc={toneColor(telemetry.firewall.tone)} l1={telemetry.firewall.l1} l2={telemetry.firewall.l2} />
              <Cell icon={Bug} label="Malware scanner" status={telemetry.malware.status} sc={toneColor(telemetry.malware.tone)} l1={telemetry.malware.l1} l2={telemetry.malware.l2} />
              <Cell icon={DatabaseBackup} label="Backups" status={telemetry.backups.status} sc={toneColor(telemetry.backups.tone)} l1={telemetry.backups.l1} l2={telemetry.backups.l2} />
              <Cell icon={Camera} label="Snapshots" status={telemetry.snapshots.status} sc={toneColor(telemetry.snapshots.tone)} l1={telemetry.snapshots.l1} l2={telemetry.snapshots.l2} />
            </div>
          ) : null}
          {telemetry ? (
            <div className="px-5 py-3 font-mono" style={{ fontSize: 10, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", lineHeight: 1.6 }}>
              {estateSites.map((s) => `${s.domain?.name ?? s.name}${links.get(s.id)?.assigned ? " (assigned)" : links.get(s.id)?.ip ? ` (${links.get(s.id)!.ip})` : ""}`).join(", ")}{" "}
              {estateSites.length === 1 ? "is" : "are"} on our estate VPS, so {estateSites.length === 1 ? "it shares" : "they share"} the estate host posture above.
            </div>
          ) : null}
          {/* Off-estate sites: assign to the estate host by hand (proxy/CDN hides
              the IP) or install the host agent. Estate-hosted sites are above. */}
          {nonEstateSites.length > 0 ? (
            nonEstateSites.map((s) => (
              <div key={s.id} className="flex flex-wrap items-center gap-3 px-5 py-3" style={{ borderTop: "1px solid var(--k-line)" }}>
                <Server size={14} color="var(--k-faint)" style={{ flexShrink: 0 }} />
                <div style={{ flex: "2 1 240px", minWidth: 0 }}>
                  <div className="font-mono" style={{ fontSize: 12, color: "var(--k-text)" }}>{s.domain?.name ?? s.name}</div>
                  <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 2 }}>
                    no host linked. if this site is on our VPS but behind a proxy, assign it directly.
                  </div>
                </div>
                <form action={assignEstateHostAction}>
                  <input type="hidden" name="siteId" value={s.id} />
                  <button type="submit" className="font-mono" style={{ display: "flex", alignItems: "center", gap: 5, background: "transparent", color: "var(--k-blue)", border: "1px solid var(--k-line)", padding: "5px 10px", fontSize: 11, cursor: "pointer" }}>
                    <Server size={12} /> assign to estate host
                  </button>
                </form>
              </div>
            ))
          ) : null}
          {sites.length === 0 ? (
            <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
              No host connected for {clientName}. Host posture (cpu, firewall, malware) requires the Korrith host agent.
            </div>
          ) : null}
        </Panel>
        {/* SBOM + VEX: estate-only as a live capability. For a client it is the
            honest roadmap state (no host linked, no estate inventory leaked). */}
        <SbomPanel roadmap />
        {/* Identity and access: host-internal, so the honest roadmap state until the
            client host agent connects, then it lights up live for this client. */}
        <IdentityAccessPanel roadmap />
        {/* C3 -- NHI + secrets-sprawl posture. Machine-identity signals are estate-scoped, so a client reads
            honest-unavailable per dimension (never a fabricated per-client inventory). */}
        <NhiPanel nhi={await nhiPostureForScope(orgId, { kind: "client", clientId, clientName })} />
      </div>

      {/* Agent-fed host posture (Layer 2 host assurance): a Professional+ capability. Gated by plan -- the
          owner/estate and an entitled client see the panel with its own honest-states flip; a client whose
          plan does not include Layer 2 sees the clean "available at [tier]" affordance instead. */}
      <EntitlementGate state={hostAssuranceState} capabilityLabel="Layer 2 · host assurance (via agent)">
        <ClientHostPosturePanel rows={hostPosture} />
      </EntitlementGate>

      {/* Cryptographic inventory: outside-in sections live for this client's domains
          now; host-internal primitives section shows roadmap until the host connects. */}
      <CryptoInventoryPanel inv={cryptoInv} />

      {/* OS patch posture: host-internal image, so the honest roadmap state until the
          client host agent connects, then it lights up live for this client. */}
      <OsPatchPanel roadmap eol={osEol} />

      {/* Host malware defence: host-internal, so the honest roadmap state until the
          client host agent connects, then it lights up live from its ClamAV evidence. */}
      <HostMalwarePanel roadmap />

      {/* CMS plugins/components (OUTSIDE-IN): live for this client where a CMS is detected
          on its own domains, not-applicable otherwise. */}
      <CmsPanel cms={cms} />

      {/* Layer 2 (OUTSIDE-IN) web supply-chain monitor (Magecart-class skimming) */}
      <SupplyChainPanel supply={supply} />

      {/* Layer 2 (OUTSIDE-IN) passive Nuclei web scan */}
      <NucleiPanel nuclei={nuclei} />

      {/* Layer 2 (host-internal) AI exposure / AI-BOM: roadmap for a client */}
      <AiBomPanel roadmap />

      {/* X1c -- AI tool/skill supply chain: the AI-BOM producer is estate-scoped, so a client reads
          honest-unavailable (never a fabricated tool inventory or a fabricated compromise). */}
      <ToolSkillSupplyChainPanel tsc={await toolSkillSupplyChainForScope(orgId, { kind: "client", clientId, clientName })} />

      {/* X2 -- validated recovery: the backup/restore producer is estate-scoped, so a client reads
          honest-unavailable per path (never a fabricated per-client recoverable). */}
      <ValidatedRecoveryPanel recovery={await validatedRecoveryForScope(orgId, { kind: "client", clientId, clientName })} />

      {/* Exposure graph / prioritized attack paths (CTEM): client-scoped, only this client's nodes */}
      <ExposureGraphPanel graph={exposure} assetExtensionsByPath={exposureAssetExt} />
      <UnifiedExposurePanel unified={unifiedView} />
      <RemediationPanel plan={optimizeRemediation(exposure)} />
      <PrioritizationPanel orgId={orgId} scope={l2scope} />

      {/* Layer 2 posture trend over time (per-sweep client Layer 2 snapshots) */}
      <Layer2TrendPanel trend={l2trend} snapshot={l2snap} />

      {/* Layer 2 capability coverage: every external capability with its true
          client-scoped state (roadmap where host-gated). Present on both profiles. */}
      <Layer2CoveragePanel coverage={coverage} />

      <div className="grid gap-5" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))" }}>
        {/* Layer 3 offensive validation: an Assurance-Sovereign+ capability. Gated by plan. When ENTITLED
            (owner/estate or a Sovereign client), the panel shows its OWN honest-unavailable roadmap state
            (the producer is not wired yet) -- distinct from the plan-boundary affordance a not-entitled
            client sees. "Not in your plan" and "not built yet" are two different, non-conflated truths. */}
        <EntitlementGate state={offensiveValidationState} capabilityLabel="Layer 3 · offensive validation">
          <Panel icon={Radar} title="Layer 3 · test here first">
            <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
              Pre-production assessment is on the roadmap. External posture is live today.
            </div>
          </Panel>
        </EntitlementGate>
      </div>
    </div>
    </CyberScanProvider>
  );
}
