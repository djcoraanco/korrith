import {
  Server,
  Eye,
  Users,
  Workflow,
  History,
  Cpu,
  MemoryStick,
  HardDrive,
  ArrowLeftRight,
  Bug,
  Flame,
  DatabaseBackup,
  Camera,
  Bot,
  type LucideIcon,
} from "lucide-react";

import { redirect } from "next/navigation";

import { requireTenant } from "@/lib/tenant";
import { prisma } from "@/lib/prisma";
import { resolveJourneyGate } from "@/lib/entitlement-context";
import { latestVersionLogEntries } from "@/lib/version-log";
import { buildArgusTargets } from "@/lib/argus";
import { topInsights, reconcileFindings, agentLabel, openInsightBreakdown, insightBreakdownLabel } from "@/lib/insights";
import {
  getPlatformTelemetry,
  type Metric,
} from "@/lib/platform";
import { listInternalAgents } from "@/lib/agents/control";
import { Panel, Bar, Cell, toneColor } from "@/components/instrument/instrument";
import { RunSweepButton } from "@/components/argus/run-sweep-button";
import { ArgusRadarPanel } from "@/components/argus/argus-radar-panel";
import { buildArgusInsightStream } from "@/lib/argus-stream";
import { PostureTrendPanel } from "@/components/cyber/posture-trend";
import { AlertsPanel } from "@/components/dashboard/alerts-panel";
import { ArgusRecommendsCard } from "@/components/dashboard/argus-recommends-card";
import { ArgusAssuranceCard } from "@/components/dashboard/argus-assurance-card";
import { postureTrend } from "@/lib/posture-trend";
import { quantumReadinessForScope } from "@/lib/crypto-probe";
import { currentPostureForScope } from "@/lib/posture-current";
import { crowdsecState } from "@/lib/agents/crowdsec";
import { recentAlerts } from "@/lib/alerts";
import { RefreshHostButton } from "@/components/shell/refresh-host-button";
import { getActiveScope } from "@/lib/profile";
import { platformLogCounts } from "@/lib/observability";
import { ClientDashboard } from "@/components/dashboard/client-dashboard";
import { PendingDomainBanner } from "@/components/cyber/pending-domain-banner";
import { unverifiedDomainsForScope } from "@/lib/domain-verify";

const metricIcon: Record<string, LucideIcon> = {
  cpu: Cpu,
  memory: MemoryStick,
  disk: HardDrive,
  bandwidth: ArrowLeftRight,
};

function metricCell(g: Metric) {
  const Icon = metricIcon[g.label] ?? Cpu;
  return (
    <div
      key={g.label}
      className="flex flex-col px-4 py-3"
      style={{ gap: 8, borderLeft: "1px solid var(--k-line)" }}
    >
      <div className="flex items-center gap-2">
        <Icon size={14} color="var(--k-faint)" />
        <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", flex: 1 }}>
          {g.label}
        </span>
        <span className="font-mono" style={{ fontSize: 12, color: "var(--k-text)" }}>
          {g.value}
        </span>
      </div>
      <Bar p={g.pct} c="var(--k-blue)" />
      {g.source === "placeholder" || g.source === "fallback" ? (
        <span className="font-mono" style={{ fontSize: 9, color: "var(--k-faint)" }}>
          {g.source === "fallback" ? "container fallback" : "placeholder"}
        </span>
      ) : null}
    </div>
  );
}

export default async function DashboardHomePage() {
  const tenant = await requireTenant();

  // First-login journey gate (the trigger). The post-login landing is /dashboard, so this is where a real
  // client's first login after their subscription is active is caught and routed into the onboarding
  // journey. The owner/estate is exempt by construction (the gate returns fire:false), so it is never forced
  // through the client journey. Gating here (not in the layout) means /journey itself never re-triggers, so
  // there is no redirect loop.
  const journey = await resolveJourneyGate();
  if (journey.fire) redirect("/journey");

  // Two modes, driven by the top-bar profile selector. A client profile renders
  // the external-assessment view scoped to that client; nothing estate-scoped
  // (VPS telemetry, platform-health pills, all-client insights) leaks into it.
  const scope = await getActiveScope(tenant);
  if (scope.kind === "client") {
    return (
      <ClientDashboard orgId={tenant.orgId} clientId={scope.clientId} clientName={scope.clientName} />
    );
  }

  // Reconcile first so the open-insight count and the rendered stream both reflect
  // the current distinct set (no contradictions, no near-duplicates). Idempotent.
  await reconcileFindings(tenant.orgId);

  const pendingDomains = await unverifiedDomainsForScope(tenant.orgId, { kind: "estate" });
  // Estate posture trend and alerts from the estate sweep snapshots only.
  const estateTrend = await postureTrend(tenant.orgId, { kind: "estate" });
  const estateAlerts = await recentAlerts(tenant.orgId, { kind: "estate" });

  // Estate mode: our internal oversight console. One batched round trip. The honest
  // signals (open-insight breakdown, the real CrowdSec threats-blocked count) are
  // fetched here too rather than in extra sequential awaits.
  const [
    clientCount,
    siteCount,
    openInsightCount,
    telemetry,
    insights,
    clientsRaw,
    latestLog,
    insightBreakdown,
    crowdsecSt,
    internalAgents,
  ] = await Promise.all([
    prisma.client.count({ where: { orgId: tenant.orgId } }),
    prisma.site.count({ where: { orgId: tenant.orgId } }),
    prisma.insight.count({
      where: { orgId: tenant.orgId, status: { in: ["open", "acknowledged"] } },
    }),
    getPlatformTelemetry(tenant.orgId),
    topInsights(tenant.orgId, 50),
    prisma.client.findMany({
      where: { orgId: tenant.orgId },
      include: { _count: { select: { sites: true } } },
      orderBy: { createdAt: "desc" },
      take: 8,
    }),
    latestVersionLogEntries(tenant.orgId, 4),
    // The open-insight breakdown (findings vs initiatives, classified by type), so
    // the "open insights" count is legible against the posture-trend open findings.
    openInsightBreakdown(tenant.orgId),
    // The threats-blocked-24h headline comes ONLY from real CrowdSec decisions
    // (crowdsec runner), never a fabricated count; "unavailable" when CrowdSec
    // cannot be reached.
    crowdsecState(tenant.orgId),
    listInternalAgents(tenant.orgId),
  ]);

  // Provisional security posture from open insights by severity. Until posture
  // agents exist this is clearly labeled provisional, and "not yet measured"
  // when no signals have been collected at all.
  // The one canonical estate posture, from the documented rubric (weighted Layer 1
  // graded checks aggregated across all assessed domains). This is the SAME number
  // the posture trend and the report show; the stat tile no longer computes a
  // separate ad-hoc figure. vuln-scan and secret-scan never move it (no graded
  // check key). "not yet measured" until at least one domain has a scored check.
  const estatePosture = await currentPostureForScope(tenant.orgId, { kind: "estate" });
  const posture =
    estatePosture.score == null
      ? { value: "n/a", delta: "not yet measured", c: "faint" }
      : {
          value: String(estatePosture.score),
          delta: `grade ${estatePosture.grade}`,
          c: estatePosture.band === "green" ? "green" : estatePosture.band === "red" ? "red" : "amber",
        };

  // Platform-health summary derived from real service health, not hardcoded.
  const downServices = telemetry.services.filter((s) => s.state === "down");
  const systemsNominal = downServices.length === 0;
  const systemsLabel = systemsNominal
    ? "all systems nominal"
    : `${downServices.length} service${downServices.length > 1 ? "s" : ""} down`;

  // Quantum readiness (crypto-probe): a Layer 1 outside-in readout from the
  // transport data already collected. A separate readiness dimension; it does not
  // move the security posture score.
  const estateQr = await quantumReadinessForScope(tenant.orgId, { kind: "estate" });

  // Backups: the honest three-state host-posture tile is built in getPlatformTelemetry
  // (VPS restore points on l1, the estate's own off-box DB backup time + restore-test
  // state on l2, headline reflecting the strongest real signal). The off-box backup
  // existence and the real backup-verify outcome are read there, so the dashboard, the
  // cybersecurity estate page and the client host-posture surface all render the same
  // truthful tile. A separate assurance dimension; it does not move the posture score.

  // Each listed insight links through to its individual detail (the same scoped finding/insight
  // detail route the Cybersecurity page links to). The estate passes the org's insights.
  const stream = buildArgusInsightStream(insights);

  // Real watchfloor targets: findings, the real enabled agents, and watched
  // clients. Quiet when there is nothing real to show.
  const { targets: argusTargets, scanOrder: argusScanOrder } = buildArgusTargets(
    clientsRaw.map((c) => ({ name: c.name, status: c.status })),
    insights.map((i) => ({ severity: i.severity, title: i.title })),
    internalAgents.filter((a) => a.enabled).map((a) => agentLabel(a.name))
  );

  const cluster = [
    { label: "clients", value: String(clientCount), delta: "tracked", c: "green" },
    { label: "sites under watch", value: String(siteCount), delta: "tracked", c: "green" },
    {
      label: "open insights",
      value: String(openInsightCount).padStart(2, "0"),
      delta: insightBreakdownLabel(insightBreakdown),
      c: insightBreakdown.initiatives > 0 ? "blue" : "green",
    },
    { label: "security posture", value: posture.value, delta: posture.delta, c: posture.c },
    {
      label: "quantum readiness",
      value: estateQr.enough ? `${estateQr.assessedDomains}/${estateQr.totalDomains}` : "n/a",
      delta: estateQr.enough ? "classical TLS, exposed" : "not enough signal",
      c: estateQr.enough ? "amber" : "faint",
    },
    // Threats blocked in 24h: the real CrowdSec count, or an honest "unavailable"
    // when CrowdSec cannot be reached (never a fabricated number, never "0" implying
    // safe). crowdsec is a separate detection dimension; it does not move the score.
    crowdsecSt == null || crowdsecSt.status === "unavailable"
      ? { label: "threats blocked · 24h", value: "n/a", delta: crowdsecSt == null ? "crowdsec not run yet" : "CrowdSec unavailable", c: "faint" }
      : {
          label: "threats blocked · 24h",
          value: String(crowdsecSt.blocked24h).padStart(2, "0"),
          delta: crowdsecSt.blocked24h > 0 ? "CrowdSec, last 24h" : "CrowdSec, none in 24h",
          c: crowdsecSt.blocked24h > 0 ? "amber" : "green",
        },
  ];

  const clientStatusTone = (s: string) =>
    s === "active" ? "green" : s === "archived" ? "faint" : "amber";

  // Platform-health: the real 24h error/warning counts from the observability stack
  // (Loki). Operator-only, never a security finding, never moving the score. Honest:
  // a real count, or "unavailable" with the reason when the source cannot be read.
  const logCounts = await platformLogCounts();

  return (
    <>
      <PendingDomainBanner domains={pendingDomains} />
      {/* 1. Platform health */}
      <Panel
        icon={Server}
        title="Platform health"
        right={
          <span
            className="flex items-center gap-2 font-mono"
            style={{ fontSize: 12, color: systemsNominal ? "var(--k-green)" : "var(--k-red)" }}
          >
            <span
              style={{ width: 6, height: 6, borderRadius: 9, background: systemsNominal ? "var(--k-green)" : "var(--k-red)" }}
            />
            {systemsLabel}
          </span>
        }
      >
        <div className="grid" style={{ gridTemplateColumns: "minmax(0,1.6fr) minmax(0,1fr)" }}>
          <div
            className="grid p-4"
            style={{
              gridTemplateColumns: "repeat(auto-fit, minmax(110px, 1fr))",
              gap: 10,
              borderRight: "1px solid var(--k-line)",
            }}
          >
            {telemetry.services.map((s) => {
              const tone =
                s.state === "ok"
                  ? "var(--k-green)"
                  : s.state === "down"
                    ? "var(--k-red)"
                    : "var(--k-faint)";
              const label = s.state === "ok" ? "ok" : s.state === "down" ? "down" : "n/a";
              return (
                <div
                  key={s.name}
                  className="flex items-center gap-2 px-3 py-2"
                  style={{ border: "1px solid var(--k-line)" }}
                >
                  <span style={{ width: 6, height: 6, borderRadius: 9, background: tone }} />
                  <span className="font-mono" style={{ fontSize: 12, flex: 1, color: "var(--k-text)" }}>
                    {s.name}
                  </span>
                  <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
                    {label}
                  </span>
                </div>
              );
            })}
          </div>
          {/*
           * Platform health from the observability stack (Loki): the real 24h error and
           * warning log counts. A real count (0 is a real 0), or an honest "unavailable"
           * with the reason when the source cannot be read, never a fabricated 0. This is
           * Korrith's own platform health, operator-only: never a security finding, never
           * in the posture score. The security-insight severity counts live in the Argus
           * panel below and are never cross-wired here.
           */}
          <div className="p-4 flex items-center gap-3" data-platform-health>
            {([
              { label: "platform errors · 24h", value: logCounts.ok ? logCounts.errors : null },
              { label: "platform warnings · 24h", value: logCounts.ok ? logCounts.warnings : null },
            ] as const).map((tile) => (
              <div
                key={tile.label}
                className="flex-1 flex flex-col justify-center px-3 py-3"
                style={{ border: "1px solid var(--k-line)" }}
                data-health-tile
              >
                {logCounts.ok ? (
                  <span className="font-mono" style={{ fontSize: 18, color: (tile.value ?? 0) > 0 ? "var(--k-amber)" : "var(--k-green)" }} data-health-count>
                    {tile.value}
                  </span>
                ) : (
                  <span className="font-mono" style={{ fontSize: 13, color: "var(--k-amber)" }} data-health-unavailable title={logCounts.reason}>
                    unavailable
                  </span>
                )}
                <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)", marginTop: 2 }}>
                  {tile.label}
                </span>
              </div>
            ))}
          </div>
          {logCounts.ok ? (
            <div className="px-4 pb-3 font-mono" style={{ fontSize: 10, color: "var(--k-faint)" }}>
              from {logCounts.source}, last 24h{logCounts.grafanaUrl ? <> · <a href={logCounts.grafanaUrl} target="_blank" rel="noreferrer" style={{ color: "var(--k-blue)" }}>open in Grafana</a></> : null}
            </div>
          ) : (
            <div className="px-4 pb-3 font-mono" style={{ fontSize: 10, color: "var(--k-faint)" }}>{logCounts.reason}</div>
          )}
        </div>
      </Panel>

      {/* 2. Infrastructure & security */}
      <Panel
        icon={Server}
        title="Infrastructure & security"
        right={
          <div className="flex items-center gap-3">
            <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
              {telemetry.header.line}
            </span>
            {tenant.role === "owner" ? <RefreshHostButton /> : null}
          </div>
        }
      >
        <div
          className="grid"
          style={{
            gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))",
            borderBottom: "1px solid var(--k-line)",
          }}
        >
          {telemetry.metrics.map((g) => metricCell(g))}
        </div>
        <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))" }}>
          <Cell
            borderLeft={false}
            icon={Bug}
            label="Malware scanner"
            status={telemetry.malware.status}
            sc={toneColor(telemetry.malware.tone)}
            l1={telemetry.malware.l1}
            l2={telemetry.malware.l2}
          />
          <Cell
            icon={Flame}
            label="Firewall"
            status={telemetry.firewall.status}
            sc={toneColor(telemetry.firewall.tone)}
            l1={telemetry.firewall.l1}
            l2={telemetry.firewall.l2}
          />
          <Cell
            icon={DatabaseBackup}
            label="Backups"
            status={telemetry.backups.status}
            sc={toneColor(telemetry.backups.tone)}
            l1={telemetry.backups.l1}
            l2={telemetry.backups.l2}
          />
          <Cell
            icon={Camera}
            label="Snapshots"
            status={telemetry.snapshots.status}
            sc={toneColor(telemetry.snapshots.tone)}
            l1={telemetry.snapshots.l1}
            l2={telemetry.snapshots.l2}
          />
        </div>
      </Panel>

      {/* 3. Argus (shared radar-left / findings-right layout, identical to client) */}
      <ArgusRadarPanel
        right={
          <div className="flex items-center gap-3">
            <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
              open insights · {openInsightCount} ({insightBreakdownLabel(insightBreakdown)})
            </span>
            <RunSweepButton />
          </div>
        }
        targets={argusTargets}
        scanOrder={argusScanOrder}
        agents={internalAgents.length}
        insights={openInsightCount}
        stream={stream}
        seedKey="estate"
        emptyText="No insights yet. Run a sweep to generate the first set."
      />

      {/* Argus recommends: the entry point to the prioritized, forward-looking action list. */}
      <ArgusRecommendsCard register="operator" />

      {/* Argus assurance: the audit-grade validated-exposure evidence entry point. */}
      <ArgusAssuranceCard register="operator" />

      {/* Posture trend over time (estate sweep snapshots) */}
      <PostureTrendPanel trend={estateTrend} />

      {/* Security alerts (estate threshold breaches) */}
      <AlertsPanel alerts={estateAlerts} />

      {/* 4. Instrument strip */}
      <Panel>
        <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))" }}>
          {cluster.map((m, i) => (
            <div
              key={m.label}
              className="px-4 py-4"
              style={{ borderLeft: i === 0 ? "none" : "1px solid var(--k-line)" }}
            >
              <div className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>
                {m.label}
              </div>
              <div
                className="font-mono"
                style={{ fontSize: 25, fontWeight: 500, marginTop: 6, lineHeight: 1, color: "var(--k-text)" }}
              >
                {m.value}
              </div>
              <div className="font-mono" style={{ fontSize: 11, color: toneColor(m.c), marginTop: 6 }}>
                {m.delta}
              </div>
            </div>
          ))}
        </div>
      </Panel>

      {/* 5. Clients & sites under watch + Automation */}
      <div className="grid gap-5" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))" }}>
        <Panel
          icon={Users}
          title="Clients & sites under watch"
          right={
            <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
              {siteCount} sites
            </span>
          }
        >
          <div className="px-2 py-1">
            {clientsRaw.length === 0 ? (
              <div className="px-3 py-6 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
                No clients yet.
              </div>
            ) : (
              clientsRaw.map((c, i) => {
                const tone = clientStatusTone(c.status);
                return (
                  <div
                    key={c.id}
                    className="flex items-center gap-3 px-3 py-2.5"
                    style={{ borderTop: i > 0 ? "1px solid var(--k-line)" : "none" }}
                  >
                    <span style={{ width: 7, height: 7, borderRadius: 9, background: toneColor(tone) }} />
                    <span style={{ fontSize: 14, flex: 1, color: "var(--k-text)" }}>{c.name}</span>
                    <span className="font-mono" style={{ fontSize: 12, color: "var(--k-sub)" }}>
                      {c._count.sites} sites
                    </span>
                    <span
                      className="font-mono"
                      style={{
                        fontSize: 11,
                        color: tone === "amber" ? "var(--k-amber)" : "var(--k-faint)",
                        width: 42,
                        textAlign: "right",
                      }}
                    >
                      {tone === "amber" ? "watch" : "ok"}
                    </span>
                  </div>
                );
              })
            )}
          </div>
        </Panel>

        <Panel
          icon={Workflow}
          title="Automation · agents & sub-agents"
          right={
            <span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>
              {internalAgents.length} agents
            </span>
          }
        >
          <div
            className="grid p-3"
            style={{ gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))", gap: 9 }}
          >
            {/* Real agents from the spine. Status is derived from the persisted
                enabled flag and the real last-run time; never fabricated. */}
            {internalAgents.map((a) => {
              const col =
                a.status === "scheduled"
                  ? "var(--k-green)"
                  : a.status === "idle"
                    ? "var(--k-sub)"
                    : "var(--k-faint)";
              const accent = a.isArgus ? "var(--k-cyan)" : "var(--k-blue)";
              return (
                <div
                  key={a.agentId}
                  className="flex items-center gap-2 px-3 py-2.5"
                  style={{ border: "1px solid var(--k-line)" }}
                  title={`${a.status} · watches ${a.watches}`}
                >
                  <Bot size={15} color={accent} />
                  <span className="font-mono" style={{ fontSize: 12, flex: 1, color: "var(--k-text)" }}>
                    {agentLabel(a.name)}
                  </span>
                  <span style={{ width: 6, height: 6, borderRadius: 9, background: col }} />
                </div>
              );
            })}
          </div>
        </Panel>
      </div>

      {/* 6. Version Log */}
      <Panel icon={History} title="Version Log">
        <div className="px-5 py-4">
          {latestLog.length === 0 ? (
            <div className="text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
              No entries yet.
            </div>
          ) : (
            latestLog.map((c, i) => {
              const tone =
                c.changeType === "major" ? "blue" : c.changeType === "minor" ? "sub" : "faint";
              return (
                <div key={c.id} className="flex gap-3">
                  <div className="flex flex-col items-center">
                    <span style={{ width: 8, height: 8, background: toneColor(tone), marginTop: 5 }} />
                    {i < latestLog.length - 1 && (
                      <span style={{ flex: 1, width: 1, background: "var(--k-line)", marginTop: 3 }} />
                    )}
                  </div>
                  <div style={{ paddingBottom: i < latestLog.length - 1 ? 16 : 0 }}>
                    <div className="flex items-center gap-2 flex-wrap">
                      <span style={{ fontSize: 14, color: "var(--k-text)" }}>{c.title}</span>
                      <span
                        className="font-mono"
                        style={{
                          fontSize: 10,
                          color: toneColor(tone),
                          border: "1px solid var(--k-line)",
                          padding: "1px 6px",
                        }}
                      >
                        {c.changeType}
                      </span>
                    </div>
                    <div className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)", marginTop: 3 }}>
                      {c.targetLabel ? `${c.targetLabel} · ` : ""}
                      {c.authorName || c.authorType}
                    </div>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </Panel>
    </>
  );
}
