import { ShieldCheck, ListChecks, Globe, Radar, History, Server, Flame, Bug, DatabaseBackup, Camera } from "lucide-react";

import { prisma } from "@/lib/prisma";
import { insightsForClient, severityColor, severityKind, reconcileFindings, agentLabel } from "@/lib/insights";
import { relativeTime } from "@/lib/utils";
import { severityCounts, findingType, REMEDIATION, isOperationalFinding, isHostLinkageFinding } from "@/lib/cyber";
import { aggregateScore, gradedChecksFromPayload, scoreBand, scoreGrade, POSTURE_SCORE_LABEL } from "@/lib/posture-score";
import { computeCompliance, passedTypesFromChecks } from "@/lib/compliance";
import { ScoreBreakdown } from "@/components/cyber/score-breakdown";
import { ComplianceGrid } from "@/components/cyber/compliance-grid";
import { getPlatformTelemetry, resolveEstateHostLinks } from "@/lib/platform";
import { Panel, Cell, toneColor } from "@/components/instrument/instrument";
import { SbomPanel } from "@/components/cyber/sbom-panel";
import { Layer2CoveragePanel } from "@/components/cyber/layer2-coverage";
import { Layer2TrendPanel } from "@/components/cyber/layer2-trend";
import { layer2Trend, layer2Snapshot } from "@/lib/layer2-posture";
import { IdentityAccessPanel } from "@/components/cyber/identity-access-panel";
import { CryptoInventoryPanel } from "@/components/cyber/crypto-inventory-panel";
import { capabilityCoverageForScope } from "@/lib/agents/coverage";
import { cryptoInventoryForScope } from "@/lib/agents/crypto-inventory";
import { OsPatchPanel } from "@/components/cyber/os-patch-panel";
import { osEolForScope } from "@/lib/agents/os-patch";
import { HostMalwarePanel } from "@/components/cyber/host-malware-panel";
import { CmsPanel } from "@/components/cyber/cms-panel";
import { cmsScanForScope } from "@/lib/agents/cms-scan";
import { AcceptedRisksPanel } from "@/components/cyber/accepted-risks-panel";
import { acceptedRisksForScope } from "@/lib/insights";
import { ApproveFixButton } from "@/components/cyber/approve-fix-button";
import { AssignHostButton } from "@/components/cyber/assign-host-button";
import { CyberScanProvider, ScanRunButton, ScanRegion } from "@/components/cyber/scan-shell";
import { ExportReportButton } from "@/components/cyber/export-report-button";
import { HistoryLink } from "@/components/cyber/history-link";
import { DomainsLink } from "@/components/cyber/domains-link";
import { PendingDomainBanner } from "@/components/cyber/pending-domain-banner";
import { unverifiedDomainsForScope } from "@/lib/domain-verify";
import { NavLink } from "@/components/loader/nav-link";
import { Layer1Cards, type SiteLayer1, type EmailEvidence, type DnsEvidence, type AttackEvidence } from "@/components/cyber/layer1";
import { PostureTrendPanel } from "@/components/cyber/posture-trend";
import { postureTrend } from "@/lib/posture-trend";
import { assignEstateHostAction } from "@/app/(dashboard)/cybersecurity/actions";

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
  const findings = (await insightsForClient(orgId, clientId, siteIds)).filter((f) => !isOperationalFinding(f) && !isHostLinkageFinding(f));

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

  const counts = severityCounts(findings);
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
  const compliance = computeCompliance({
    findings: findings.map((f) => ({ id: f.id, title: f.title, type: findingType(f) })),
    passedTypes: passedTypesFromChecks(postureChecks, findings.map((f) => findingType(f))),
  });
  const order = SEVS as readonly string[];
  const ranked = [...findings].sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity));

  const trend = await postureTrend(orgId, { kind: "client", clientId, clientName });

  // Layer 2 capability coverage for this client: every capability with its true,
  // client-scoped state. Host-gated capabilities read as roadmap (no estate data);
  // crypto-probe reads live against this client's own transport. Same builder the
  // estate page and the report use, so the surfaces cannot diverge.
  const coverage = await capabilityCoverageForScope(orgId, { kind: "client", clientId, clientName });

  // Layer 2 posture trend for this client: the per-sweep Layer 2 snapshots of its live
  // outside-in capabilities (the cryptographic inventory), with the host-gated set
  // honestly marked roadmap. Degrades to "not enough history yet" below the minimum.
  const l2scope = { kind: "client" as const, clientId, clientName };
  const l2trend = await layer2Trend(orgId, l2scope);
  const l2snap = await layer2Snapshot(orgId, l2scope);
  // CMS plugins/components outdated (cms-scan), outside-in for this client's own domains.
  const cms = await cmsScanForScope(orgId, l2scope);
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

  return (
    <CyberScanProvider sweepUrl="/api/clients/sweep" body={{ clientId }}>
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <PendingDomainBanner domains={pendingDomains} />
      {/* Triage */}
      <Panel
        icon={ShieldCheck}
        title={`Cybersecurity · ${clientName}`}
        right={<div style={{ display: "flex", gap: 8 }}><DomainsLink /><HistoryLink /><ExportReportButton /><ScanRunButton /></div>}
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
      </div>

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

      {/* Layer 2 posture trend over time (per-sweep client Layer 2 snapshots) */}
      <Layer2TrendPanel trend={l2trend} snapshot={l2snap} />

      {/* Layer 2 capability coverage: every external capability with its true
          client-scoped state (roadmap where host-gated). Present on both profiles. */}
      <Layer2CoveragePanel coverage={coverage} />

      <div className="grid gap-5" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))" }}>
        <Panel icon={Radar} title="Layer 3 · test here first">
          <div className="px-5 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.6 }}>
            Pre-production assessment is on the roadmap. External posture is live today.
          </div>
        </Panel>
      </div>
    </div>
    </CyberScanProvider>
  );
}
