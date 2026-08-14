import { Globe, ShieldAlert, Server, Eye, ScanLine } from "lucide-react";

import { prisma } from "@/lib/prisma";
import { insightsForClient, reconcileFindings, insightBreakdownLabel, insightBreakdownFromRows } from "@/lib/insights";
import { classifyScopeInsights } from "@/lib/cyber";
import { certExpiryLabel } from "@/lib/utils";
import { Panel, toneColor } from "@/components/instrument/instrument";
import { ReScanButton, ClientSweepButton } from "@/components/dashboard/posture-actions";
import { PendingDomainBanner } from "@/components/cyber/pending-domain-banner";
import { PostureTrendPanel } from "@/components/cyber/posture-trend";
import { AlertsPanel } from "@/components/dashboard/alerts-panel";
import { ArgusRadarPanel } from "@/components/argus/argus-radar-panel";
import { ArgusRecommendsCard } from "@/components/dashboard/argus-recommends-card";
import { ArgusAssuranceCard } from "@/components/dashboard/argus-assurance-card";
import { buildArgusInsightStream, type ArgusStreamItem } from "@/lib/argus-stream";
import { unverifiedDomainsForScope } from "@/lib/domain-verify";
import { postureTrend } from "@/lib/posture-trend";
import { quantumReadinessForScope } from "@/lib/crypto-probe";
import { recentAlerts } from "@/lib/alerts";
import { buildClientRadar } from "@/lib/argus";

/*
 * Client dashboard: an external assessment view of one customer. We see the
 * client only from the outside (no host on our server), so this is a different
 * layout from the estate console. Every value is real and scoped to this client:
 * its sites, the latest grades the site-posture agent produced, its cert state,
 * and the insights raised against it. Where a scan has not finished it shows an
 * honest state. The host section is honestly empty: no host agent is connected.
 */

type Json = Record<string, unknown>;
function obj(v: unknown): Json | null {
  return v && typeof v === "object" && !Array.isArray(v) ? (v as Json) : null;
}

export async function ClientDashboard({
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
    include: { domain: true },
    orderBy: { createdAt: "desc" },
  });
  const siteIds = sites.map((s) => s.id);
  const pendingDomains = await unverifiedDomainsForScope(orgId, { kind: "client", clientId });

  // Reconcile so the client's findings reflect the current distinct set.
  await reconcileFindings(orgId);

  const [events, findings] = await Promise.all([
    siteIds.length
      ? prisma.event.findMany({
          where: {
            orgId,
            source: "site-posture",
            entityType: "site",
            entityId: { in: siteIds },
            type: { in: ["posture.checked", "posture.error"] },
          },
          orderBy: { createdAt: "desc" },
        })
      : Promise.resolve([]),
    insightsForClient(orgId, clientId, siteIds),
  ]);

  // Latest posture event per site.
  const latest = new Map<string, (typeof events)[number]>();
  for (const e of events) if (!latest.has(e.entityId)) latest.set(e.entityId, e);

  // One reconciled classification, identical to the Cybersecurity page: the items with a home
  // (security findings + operational initiatives) drive the feed and the open-insight count, while a
  // client's host-linkage findings are hidden (rendered as the honest host-posture state, never a
  // client finding). So nothing shows on this feed yet is absent from the Cybersecurity page.
  const classified = classifyScopeInsights(findings, "client");
  const order = ["critical", "high", "medium", "low", "info"];
  const sortedFindings = [...classified.withHome].sort(
    (a, b) => order.indexOf(a.severity) - order.indexOf(b.severity)
  );
  const gradedCount = sites.filter((s) => latest.get(s.id)?.type === "posture.checked").length;

  // Posture trend, alerts and the Argus radar from this client's own data only.
  const trend = await postureTrend(orgId, { kind: "client", clientId, clientName });
  const alerts = await recentAlerts(orgId, { kind: "client", clientId, clientName });
  const radar = await buildClientRadar(orgId, clientId);

  // The Argus findings list beside the radar, scoped to this client's own findings (built by the
  // SAME shared stream builder the estate uses, so the two are identical). Each row links through to
  // its individual detail; the findings come from insightsForClient, so a link can never cross the
  // client boundary.
  const clientStream: ArgusStreamItem[] = buildArgusInsightStream(sortedFindings);

  // Quantum readiness for this client's own domains (crypto-probe, Layer 1
  // outside-in). Live in the client profile too, scoped to this client; a separate
  // readiness dimension that does not move the posture score.
  const clientQr = await quantumReadinessForScope(orgId, { kind: "client", clientId, clientName });

  // Open-insight breakdown for this client (findings vs Argus-authored
  // initiatives), so the count is legible the same way as on the estate. The total
  // is unchanged; this only explains it. Derived from the real fetched insights.
  // Classified by type, not author, and aligned to the client posture trend (which
  // excludes host-linkage findings, an estate-context concern).
  const clientInsightSub = insightBreakdownLabel(insightBreakdownFromRows(classified.withHome, { excludeHostLinkage: true }));

  const stat: { label: string; value: number | string; sub?: string }[] = [
    { label: "sites", value: sites.length },
    { label: "graded", value: gradedCount },
    { label: "open insights", value: classified.withHome.length, sub: clientInsightSub },
    { label: "quantum readiness", value: clientQr.enough ? `${clientQr.assessedDomains}/${clientQr.totalDomains}` : "n/a" },
  ];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <PendingDomainBanner domains={pendingDomains} />
      {/* Mode header */}
      <Panel>
        <div className="flex items-center gap-3 px-4 py-3">
          <span style={{ display: "flex", alignItems: "center", justifyContent: "center", width: 28, height: 28, background: "var(--k-blue)" }}>
            <ScanLine size={15} color="var(--k-on-blue)" />
          </span>
          <div style={{ flex: 1 }}>
            <div style={{ fontSize: 14, color: "var(--k-text)" }}>External assessment · {clientName}</div>
            <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 2 }}>
              outside-in posture. host telemetry requires the korrith host agent (not connected)
            </div>
          </div>
          {/* The single Run sweep control lives in the Argus panel below, matching
              the estate dashboard, so there is exactly one per profile. */}
        </div>
        <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))", borderTop: "1px solid var(--k-line)" }}>
          {stat.map((s, i) => (
            <div key={s.label} className="px-4 py-3" style={{ borderLeft: i === 0 ? "none" : "1px solid var(--k-line)" }}>
              <div className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>{s.label}</div>
              <div className="font-mono" style={{ fontSize: 24, fontWeight: 500, marginTop: 4, color: "var(--k-text)" }}>
                {String(s.value).padStart(2, "0")}
              </div>
              {s.sub ? (
                <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 2 }}>{s.sub}</div>
              ) : null}
            </div>
          ))}
        </div>
      </Panel>

      {/* Argus, scoped to this client's own assets and findings. Uses the SAME
          shared layout as the estate (radar left, this client's findings list on
          the right) so the two cannot drift. It reacts to the live sweep
          (idle/scanning/complete via the shared activity feed) and to this
          client's real risk profile: a clean client reads calm, a client with
          high-severity findings reads agitated. No estate or other-client data
          ever appears here. */}
      <ArgusRadarPanel
        right={
          <div className="flex items-center gap-3">
            <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
              open findings · {radar.insights}
            </span>
            <ClientSweepButton clientId={clientId} />
          </div>
        }
        targets={radar.targets}
        scanOrder={radar.scanOrder}
        agents={0}
        insights={radar.insights}
        stream={clientStream}
        seedKey={`client:${clientId}`}
        emptyText={`No findings for ${clientName} yet. Run a sweep to assess this client.`}
      />

      {/* Argus recommends: the entry point to this client's prioritized, plain-language action list. */}
      <ArgusRecommendsCard register="client" />

      {/* Argus assurance: this client's validated-exposure evidence entry point. */}
      <ArgusAssuranceCard register="client" />

      {/* Posture trend over time (this client's own snapshots) */}
      <PostureTrendPanel trend={trend} />

      {/* Security alerts (this client's own threshold breaches) */}
      <AlertsPanel alerts={alerts} />

      {/* Website posture */}
      <Panel
        icon={Globe}
        title="Website posture"
        right={
          <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
            site-posture · cert-watch
          </span>
        }
      >
        {sites.length === 0 ? (
          <div className="px-5 py-10 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
            No sites yet for {clientName}. Add a website with a domain to start the first scan.
          </div>
        ) : (
          sites.map((site, i) => {
            const ev = latest.get(site.id);
            const p = ev?.type === "posture.checked" ? obj(ev.payload) : null;
            const headersP = p ? obj(p.headers) : null;
            const tlsP = p ? obj(p.tls) : null;

            let headersText: string;
            let tlsText: string;
            if (!site.domain) {
              headersText = "no domain";
              tlsText = "n/a";
            } else if (!ev) {
              headersText = "no result yet";
              tlsText = "no result yet";
            } else if (ev.type === "posture.error") {
              headersText = "unreachable";
              tlsText = "unreachable";
            } else if (headersP && tlsP) {
              headersText = `headers ${String(headersP.grade ?? "?")} (${String(headersP.score ?? "?")}/${String(headersP.total ?? "6")})`;
              tlsText = tlsP.authorized
                ? `tls ${String(tlsP.grade ?? "?")} · ${String(tlsP.protocol ?? "?")}`
                : "tls chain not trusted";
            } else {
              headersText = "no result yet";
              tlsText = "no result yet";
            }
            const certText = site.domain?.tlsExpiresAt
              ? certExpiryLabel(site.domain.tlsExpiresAt)
              : "cert not checked yet";

            return (
              <div
                key={site.id}
                className="flex flex-wrap items-center gap-3 px-5 py-3"
                style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}
              >
                <div style={{ flex: "2 1 220px", minWidth: 0 }}>
                  <div style={{ fontSize: 14, color: "var(--k-text)" }}>{site.name}</div>
                  <div className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)", marginTop: 2 }}>
                    {site.domain?.name ?? "no domain"}
                  </div>
                </div>
                <div className="font-mono" style={{ flex: "1 1 130px", fontSize: 11, color: "var(--k-sub)" }}>{headersText}</div>
                <div className="font-mono" style={{ flex: "1 1 130px", fontSize: 11, color: "var(--k-sub)" }}>{tlsText}</div>
                <div className="font-mono" style={{ flex: "1 1 130px", fontSize: 11, color: "var(--k-faint)" }}>{certText}</div>
                {site.domain ? <ReScanButton siteId={site.id} /> : null}
              </div>
            );
          })
        )}
      </Panel>

      {/* The client's findings now read beside the radar in the Argus panel above
          (the same layout as the estate), so there is no separate Findings panel:
          the two profiles render findings the same way and cannot drift. */}

      {/* Host: honest empty. No host agent is connected for a client. */}
      <Panel icon={Server} title="Host">
        <div className="px-5 py-8 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)", lineHeight: 1.7 }}>
          No host connected for {clientName}. External posture only.
          <br />
          Host telemetry (cpu, memory, disk, firewall, backups, snapshots) requires the Korrith host agent.
        </div>
      </Panel>
    </div>
  );
}
