import { notFound } from "next/navigation";
import { Workflow, Clock, ListChecks, BellRing, ScrollText } from "lucide-react";

import { requireOperator } from "@/lib/tenant";
import { getActiveScope } from "@/lib/profile";
import { buildAutomationOverview } from "@/lib/automation";
import { Panel } from "@/components/instrument/instrument";
import { relativeTime } from "@/lib/utils";
import { RefreshNewsButton } from "@/components/news/refresh-news-button";
import { RefreshKevButton } from "@/components/automation/refresh-kev-button";

/*
 * Automation: the operator-only surface consolidating the automation that already exists. It adds no
 * new engine; it surfaces the real ones honestly. Every tile reads a REAL source (the scheduler
 * heartbeat, the internal-agent cadence, the NewsFetchRun log, the BackupRun log, the SweepRun
 * history, the alert-channel config) and degrades to an honest state when a source is absent.
 *
 * CLIENT BOUNDARY: this operational page never renders in a client profile. The nav hides it on a
 * client profile (estateOnly) and this page guards it: a client scope is notFound, so no estate
 * automation detail can leak into a client view.
 */
export const dynamic = "force-dynamic";

const SCHED_TONE: Record<string, string> = { alive: "var(--k-green)", stale: "var(--k-amber)", "not-started": "var(--k-faint)", disabled: "var(--k-faint)" };
const SCHED_LABEL: Record<string, string> = { alive: "alive (heartbeat fresh)", stale: "stale (no recent heartbeat)", "not-started": "not started yet", disabled: "disabled on this deployment" };

function stamp(d: Date | null): string {
  return d ? `${relativeTime(d)} (${d.toISOString().slice(0, 16).replace("T", " ")} UTC)` : "never";
}

export default async function AutomationPage() {
  const t = await requireOperator();
  const scope = await getActiveScope(t);
  // Operator/estate only: never render for a client profile or a non-operator role.
  if (scope.kind === "client" || (t.role !== "owner" && t.role !== "admin")) notFound();

  const a = await buildAutomationOverview(t.orgId);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }} data-automation-page data-scope="estate">
      <Panel icon={Workflow} title="Automation">
        <div className="px-4 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-faint)", lineHeight: 1.6 }}>
          One honest view of the automation that already runs. Every row reads a real source (the scheduler heartbeat, the agent cadence, the News and backup run logs, the sweep history, the alert config). Nothing here is fabricated: a job with no run log reads never-run, a cadence with no wired cron reads heartbeat-driven, and an unconfigured channel reads in-app only. This is an operator surface; it never appears in a client profile.
        </div>
      </Panel>

      {/* 1) SCHEDULER: the DB-backed heartbeat. */}
      <Panel icon={Clock} title="Scheduler" right={<span data-scheduler-state className="font-mono" style={{ fontSize: 11, color: SCHED_TONE[a.scheduler.state] ?? "var(--k-faint)" }}>{SCHED_LABEL[a.scheduler.state] ?? a.scheduler.state}</span>}>
        <div className="px-4 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-sub)", lineHeight: 1.8 }}>
          <div>state: <span style={{ color: SCHED_TONE[a.scheduler.state] }}>{SCHED_LABEL[a.scheduler.state] ?? a.scheduler.state}</span></div>
          <div style={{ color: "var(--k-faint)" }}>enabled: {a.scheduler.enabled ? "yes (KORRITH_SCHEDULER on)" : "no (not enabled on this deployment)"} · tick interval: {a.scheduler.intervalSec}s</div>
          <div style={{ color: "var(--k-faint)" }}>last heartbeat: {stamp(a.scheduler.lastTickAt)}</div>
          <div style={{ color: "var(--k-faint)" }}>started: {stamp(a.scheduler.startedAt)}</div>
          <div style={{ color: "var(--k-faint)", marginTop: 4 }}>The scheduler recovers its state from the DB on every tick and lazy-starts from the dashboard layout; the alive/stale state is read from the heartbeat the running tick writes, never assumed.</div>
        </div>
      </Panel>

      {/* 2) SCHEDULED JOBS: one row per real recurring job. */}
      <Panel icon={ListChecks} title="Scheduled jobs" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{a.jobs.length}</span>}>
        <div className="px-4 py-3 font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", borderBottom: "1px solid var(--k-line)", lineHeight: 1.6 }}>
          Each row is a real recurring job that exists in the codebase, with its cadence, its last run and status from its own run log, and an honest next run. A job with no run log reads never-run; a heartbeat-driven job says so rather than inventing a cron time.
        </div>
        {a.jobs.map((j) => (
          <div key={j.id} data-automation-job data-job={j.id} className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "flex-start", gap: 12, padding: "11px 16px", borderTop: "1px solid var(--k-line)" }}>
            <div style={{ flex: "1 1 340px", minWidth: 0 }}>
              <div style={{ fontSize: 12.5, color: "var(--k-text)" }}>{j.name}</div>
              <div style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 3 }}>cadence: {j.cadence} · source: {j.source}</div>
              <div style={{ fontSize: 10, color: "var(--k-faint)" }}>last run: {stamp(j.lastRunAt)} · status: {j.lastStatus}</div>
              <div style={{ fontSize: 10, color: "var(--k-faint)" }}>next run: {j.nextRun}</div>
              <div style={{ fontSize: 10, color: "var(--k-faint)", marginTop: 2 }}>{j.detail}</div>
            </div>
            {j.manualTrigger === "news-refresh" ? <RefreshNewsButton region="US" /> : null}
            {j.manualTrigger === "kev-refresh" ? <RefreshKevButton /> : null}
          </div>
        ))}
      </Panel>

      {/* 3) ALERTING: the configured channel(s) and the triggers that actually fire. */}
      <Panel icon={BellRing} title="Alerting" right={<span data-alert-channel className="font-mono" style={{ fontSize: 11, color: a.alerting.inAppOnly ? "var(--k-faint)" : "var(--k-green)" }}>{a.alerting.channelLabel}</span>}>
        <div className="px-4 py-3 font-mono" style={{ fontSize: 11, color: "var(--k-sub)", lineHeight: 1.7, borderBottom: "1px solid var(--k-line)" }}>
          <div>external channel: {a.alerting.channel === "webhook" ? "webhook configured (suited to the n8n in the stack)" : "none configured"}</div>
          <div style={{ color: "var(--k-faint)" }}>email channel: not wired in this build (no SMTP or email provider integrated); alerts are always recorded in-app</div>
          {a.alerting.inAppOnly ? <div style={{ color: "var(--k-amber)" }} data-alert-inapp>in-app only: alerts are recorded in the app, no external channel is configured</div> : null}
        </div>
        <div className="px-4 py-2 font-mono" style={{ fontSize: 10, color: "var(--k-faint)" }}>triggers that fire (after a scheduled sweep, de-duped, recorded in-app)</div>
        {a.alerting.triggers.map((tr) => (
          <div key={tr.name} className="font-mono" style={{ display: "flex", flexWrap: "wrap", gap: 10, padding: "7px 16px", borderTop: "1px solid var(--k-line)", fontSize: 11 }}>
            <span style={{ color: "var(--k-text)", minWidth: 200 }}>{tr.name}</span>
            <span style={{ color: "var(--k-faint)", flex: 1 }}>{tr.detail}</span>
          </div>
        ))}
        {a.alerting.recent.length ? (
          <>
            <div className="px-4 py-2 font-mono" style={{ fontSize: 10, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)" }}>recent alerts</div>
            {a.alerting.recent.map((r, i) => (
              <div key={i} className="font-mono" style={{ display: "flex", flexWrap: "wrap", gap: 10, padding: "7px 16px", borderTop: "1px solid var(--k-line)", fontSize: 11 }}>
                <span style={{ color: "var(--k-amber)", flex: "1 1 240px" }}>{r.title}</span>
                <span style={{ color: "var(--k-faint)" }}>{r.type}</span>
                <span style={{ color: "var(--k-faint)" }}>{relativeTime(r.at)}</span>
              </div>
            ))}
          </>
        ) : null}
      </Panel>

      {/* 4) ACTIVITY LOG: a unified recent feed of automated runs from the real logs. */}
      <Panel icon={ScrollText} title="Activity log" right={<span className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)" }}>{a.activity.length} recent</span>}>
        {a.activity.length === 0 ? (
          <div className="px-4 py-6 font-mono" data-automation-activity-empty style={{ fontSize: 12, color: "var(--k-faint)" }}>No automated runs recorded yet. This is the honest empty state, never a fabricated run.</div>
        ) : (
          a.activity.map((r) => (
            <div key={r.id} data-automation-activity className="font-mono" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 10, padding: "8px 16px", borderTop: "1px solid var(--k-line)", fontSize: 11 }}>
              <span style={{ color: "var(--k-cyan)", minWidth: 60 }}>{r.kind}</span>
              <span style={{ color: "var(--k-text)", flex: "1 1 240px" }}>{r.label}</span>
              <span style={{ color: "var(--k-faint)" }}>{r.status}</span>
              <span style={{ color: "var(--k-faint)" }}>{relativeTime(r.at)}</span>
            </div>
          ))
        )}
      </Panel>
    </div>
  );
}
