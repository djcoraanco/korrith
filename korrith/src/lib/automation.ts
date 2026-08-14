import { prisma } from "@/lib/prisma";
import { schedulerStatus, schedulerConfig, offsiteBackupConfigured, backupDue } from "@/lib/scheduler";
import { listInternalAgents } from "@/lib/agents/control";
import { newsFetchDue, DEFAULT_REGION, DEFAULT_CADENCE } from "@/lib/agents/news";
import { kevCatalogStatus, kevFetchDue } from "@/lib/agents/kev";
import { alertDeliveryConfigured, recentAlerts } from "@/lib/alerts";

/*
 * Automation overview: ONE honest, operator-only surface that consolidates the automation that
 * ALREADY EXISTS. It adds no new automation engine; it SURFACES the real ones. Every tile reads a
 * REAL source (the DB-backed scheduler heartbeat, the internal-agent cadence, the NewsFetchRun log,
 * the BackupRun log, the SweepRun history, the alert-channel config) and degrades to an honest state
 * when a source is absent. Nothing here is fabricated: a job with no run log reads "never run", a
 * cadence with no wired cron reads "heartbeat-driven" or "manual only", and an unconfigured channel
 * reads "in-app only". Operator/estate only; it never renders for a client.
 */

const SWEEP_AGENT_IDS = new Set(["argus-core", "site-posture", "cert-watch"]);

export type SchedulerTile = {
  enabled: boolean; // KORRITH_SCHEDULER on
  running: boolean; // a heartbeat was written within the freshness window
  state: "alive" | "stale" | "not-started" | "disabled";
  intervalSec: number;
  lastTickAt: Date | null;
  startedAt: Date | null;
};

export type JobRow = {
  id: string;
  name: string;
  cadence: string;
  source: string; // the real run log / source this row reads
  lastRunAt: Date | null;
  lastStatus: string; // from the real run log, or "never run"
  nextRun: string; // honest: "heartbeat-driven" / a derived time / "manual only" / "nightly window"
  detail: string;
  manualTrigger: "news-refresh" | "kev-refresh" | null; // a safe existing manual trigger, only where one exists
};

export type AlertingTile = {
  channel: "webhook" | "none";
  channelLabel: string;
  emailConfigured: boolean;
  inAppOnly: boolean;
  triggers: { name: string; detail: string }[];
  recent: { title: string; type: string; at: Date }[];
};

export type ActivityRow = { id: string; kind: string; label: string; status: string; at: Date };

export type AutomationOverview = {
  scheduler: SchedulerTile;
  jobs: JobRow[];
  alerting: AlertingTile;
  activity: ActivityRow[];
};

export async function buildAutomationOverview(orgId: string, now: Date = new Date()): Promise<AutomationOverview> {
  const cfg = schedulerConfig();
  const status = await schedulerStatus(orgId);
  const scheduler: SchedulerTile = {
    enabled: cfg.enabled,
    running: status.running,
    state: !cfg.enabled ? "disabled" : status.running ? "alive" : status.lastTickAt ? "stale" : "not-started",
    intervalSec: cfg.intervalSec,
    lastTickAt: status.lastTickAt ? new Date(status.lastTickAt) : null,
    startedAt: status.startedAt ? new Date(status.startedAt) : null,
  };

  // ---- jobs: one row per real recurring job that exists in the codebase ----
  const [agents, lastSweep, lastNews, lastNewsGood, lastBackup, kevStatus, lastKev] = await Promise.all([
    listInternalAgents(orgId),
    prisma.sweepRun.findFirst({ where: { orgId, triggeredByType: "schedule" }, orderBy: { createdAt: "desc" }, select: { createdAt: true, grade: true, score: true } }),
    prisma.newsFetchRun.findFirst({ where: { region: DEFAULT_REGION }, orderBy: { ranAt: "desc" }, select: { ranAt: true, status: true, error: true } }),
    prisma.newsFetchRun.findFirst({ where: { region: DEFAULT_REGION, status: { in: ["ok", "empty"] } }, orderBy: { ranAt: "desc" }, select: { ranAt: true } }),
    prisma.backupRun.findFirst({ where: { kind: "backup" }, orderBy: { createdAt: "desc" }, select: { createdAt: true, status: true, location: true } }),
    kevCatalogStatus({ now }),
    prisma.kevFetchRun.findFirst({ orderBy: { ranAt: "desc" }, select: { ranAt: true, status: true, error: true } }),
  ]);

  const sweepAgents = agents.filter((a) => SWEEP_AGENT_IDS.has(a.agentId));
  const sweepCadence = sweepAgents.length ? Math.min(...sweepAgents.map((a) => a.cadenceMinutes)) : 0;
  const jobs: JobRow[] = [];

  // 1) Continuous posture sweeps (heartbeat-driven via the scheduler; recorded as SweepRun).
  jobs.push({
    id: "sweeps",
    name: "Continuous posture sweeps",
    cadence: sweepCadence ? `every ${sweepCadence} min (per sweep agent)` : "per sweep agent",
    source: "SweepRun (triggeredBy schedule) + internal sweep agents",
    lastRunAt: lastSweep?.createdAt ?? null,
    lastStatus: lastSweep ? `completed${lastSweep.grade ? ` (grade ${lastSweep.grade})` : ""}` : "never run on a schedule",
    nextRun: cfg.enabled ? "heartbeat-driven (the scheduler fires due sweep agents on the next tick)" : "manual only (the in-process scheduler is not enabled on this deployment)",
    detail: cfg.enabled ? "The sweep-class agents (argus-core, site-posture, cert-watch) fire on cadence through the DB-backed scheduler heartbeat." : "With the scheduler disabled these run only when a sweep is triggered manually (on-sweep fallback).",
    manualTrigger: null,
  });

  // 2) News digest fetch (NewsFetchRun; weekly by default, daily configurable; manual refresh-now).
  const newsDue = newsFetchDue(lastNewsGood?.ranAt ?? null, DEFAULT_CADENCE, now.getTime());
  const newsNext = lastNewsGood ? new Date(lastNewsGood.ranAt.getTime() + (DEFAULT_CADENCE === "weekly" ? 7 : 1) * 86_400_000) : null;
  jobs.push({
    id: "news",
    name: "Argus news digest fetch (US)",
    cadence: `${DEFAULT_CADENCE} (default; daily configurable)`,
    source: "NewsFetchRun",
    lastRunAt: lastNews?.ranAt ?? null,
    lastStatus: lastNews ? `${lastNews.status}${lastNews.error ? `: ${lastNews.error}` : ""}` : "never run",
    nextRun: newsDue ? "due now (will run on the next scheduler tick)" : newsNext ? newsNext.toISOString().slice(0, 16).replace("T", " ") + " UTC" : "heartbeat-driven",
    detail: "Argus runs scheduled web searches for the default region and stores deduped items. An operator can refresh now.",
    manualTrigger: "news-refresh",
  });

  // 3) CISA KEV catalog refresh (KevFetchRun; daily; manual refresh-now). The status line carries the
  // real catalog size, the last fetch and the stale reason if any, never fabricated.
  const kevDue = kevFetchDue(kevStatus.lastFetchedAt, now.getTime());
  const kevNext = kevStatus.lastFetchedAt ? new Date(kevStatus.lastFetchedAt.getTime() + 86_400_000) : null;
  jobs.push({
    id: "kev",
    name: "CISA KEV catalog refresh",
    cadence: "daily",
    source: "KevFetchRun",
    lastRunAt: lastKev?.ranAt ?? null,
    lastStatus: lastKev ? `${lastKev.status}${lastKev.error ? `: ${lastKev.error}` : ""}` : "never run",
    nextRun: kevDue ? "due now (will run on the next scheduler tick)" : kevNext ? kevNext.toISOString().slice(0, 16).replace("T", " ") + " UTC" : "heartbeat-driven",
    detail: `Catalog: ${kevStatus.count} known-exploited ${kevStatus.count === 1 ? "entry" : "entries"}${kevStatus.stale ? " (stale: past the daily refresh window)" : " (fresh)"}. The known-exploited overlay ranks matching findings up; it changes no severity or posture score. An operator can refresh now.`,
    manualTrigger: "kev-refresh",
  });

  // 4) Nightly off-site database backup (BackupRun; only when an off-site target is configured).
  const offsite = offsiteBackupConfigured();
  const backupNext = offsite ? (backupDue(lastBackup?.createdAt ?? null, now.getTime()) ? "due in the next nightly window" : "next nightly window (02:00 to 05:59 UTC)") : "no off-site target configured (nothing to back up to)";
  jobs.push({
    id: "backup",
    name: "Nightly off-site database backup",
    cadence: "nightly (02:00 to 05:59 UTC window)",
    source: "BackupRun (kind backup)",
    lastRunAt: lastBackup?.createdAt ?? null,
    lastStatus: lastBackup ? `${lastBackup.status}${lastBackup.location ? ` to ${lastBackup.location}` : ""}` : offsite ? "never run" : "not configured",
    nextRun: backupNext,
    detail: offsite ? "A gzipped pg_dump is written off-site (Backblaze B2 or S3); the script records its own BackupRun." : "Configure an off-site target (Backblaze B2 or S3) to enable the nightly backup.",
    manualTrigger: null,
  });

  // ---- alerting: the real channel config and the triggers that actually fire ----
  const webhook = alertDeliveryConfigured();
  const alerts = await recentAlerts(orgId, { kind: "estate" }, 6);
  const alerting: AlertingTile = {
    channel: webhook ? "webhook" : "none",
    channelLabel: webhook ? "webhook (suited to the n8n in the stack)" : "no external channel configured",
    emailConfigured: false, // no email/SMTP channel is wired in the codebase; honest read, never invented
    inAppOnly: !webhook,
    triggers: [
      { name: "Certificate expiry", detail: `A TLS certificate in scope within the expiry-day threshold (default 14 days).` },
      { name: "New high or critical finding", detail: "A new high or critical finding raised since the previous sweep." },
      { name: "Posture score drop", detail: "The posture score falling beyond the drop threshold versus the previous sweep." },
    ],
    recent: alerts.map((a) => ({ title: a.title, type: a.type, at: a.createdAt })),
  };

  // ---- activity log: a unified recent feed across the real run logs, newest first ----
  const [sweeps, news, backups, kevRuns] = await Promise.all([
    prisma.sweepRun.findMany({ where: { orgId }, orderBy: { createdAt: "desc" }, take: 8, select: { id: true, createdAt: true, triggeredByLabel: true, grade: true, clientName: true } }),
    prisma.newsFetchRun.findMany({ orderBy: { ranAt: "desc" }, take: 8, select: { id: true, ranAt: true, region: true, status: true } }),
    prisma.backupRun.findMany({ where: { kind: "backup" }, orderBy: { createdAt: "desc" }, take: 6, select: { id: true, createdAt: true, status: true } }),
    prisma.kevFetchRun.findMany({ orderBy: { ranAt: "desc" }, take: 6, select: { id: true, ranAt: true, status: true, itemCount: true } }),
  ]);
  const activity: ActivityRow[] = [
    ...sweeps.map((s) => ({ id: `sweep:${s.id}`, kind: "sweep", label: `${s.triggeredByLabel}${s.clientName ? ` (${s.clientName})` : ""}`, status: s.grade ? `grade ${s.grade}` : "completed", at: s.createdAt })),
    ...news.map((n) => ({ id: `news:${n.id}`, kind: "news", label: `News fetch ${n.region}`, status: n.status, at: n.ranAt })),
    ...backups.map((b) => ({ id: `backup:${b.id}`, kind: "backup", label: "Off-site database backup", status: b.status, at: b.createdAt })),
    ...kevRuns.map((k) => ({ id: `kev:${k.id}`, kind: "kev", label: `CISA KEV catalog refresh (${k.itemCount} entries)`, status: k.status, at: k.ranAt })),
  ].sort((a, b) => b.at.getTime() - a.at.getTime()).slice(0, 18);

  return { scheduler, jobs, alerting, activity };
}
