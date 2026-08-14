# Scheduled assurance pipeline

This is the unattended assurance tail of Layer 1: a scheduled sweep that turns
manual scanning into continuous external assurance, with posture trends, a
verification loop that closes findings on a passing re-scan, and threshold-based
alerting. The sandbox cannot run cron, reach the live VPS, or hit external
targets, so the logic is built and unit-tested with seeded inputs (see the node
tests below) and then verified on prod with the checklist at the end.

## What runs

`POST /api/cron/sweep` (guarded by `KORRITH_CRON_SECRET`) runs
`runScheduledSweeps(orgId)` for every operator org (or one org when an `orgId`
body is given). For each active client it runs the existing sweep
(`runClientSweep`), then evaluates alert thresholds; it also runs one estate
sweep. The sweep honours the domain gate (only verified domains are scanned),
isolates per-client errors so one failure never aborts the batch, refuses to
stack a sweep that is already running for a client, and records each run in sweep
history as `triggeredBy = schedule` (a distinct icon and label in the history UI).

Every sweep writes a posture snapshot (score, grade, severity counts, min
days-to-cert-expiry) to `SweepRun`. The dashboards, cybersecurity pages, the PDF
and the deck all read those snapshots for the posture trend, degrading to an
honest "not enough history yet" state below two scored sweeps. A finding closed
by a passing re-scan is resolved with the verifying scan stored as evidence and
shown as a verified resolution; a regression reopens it honestly.

## Environment variables

Set these in Coolify (never in the repo):

| Variable | Required | Default | Purpose |
| --- | --- | --- | --- |
| `KORRITH_CRON_SECRET` | yes (for the cron route) | unset = route closed | Shared secret the scheduled task presents to `POST /api/cron/sweep`. |
| `KORRITH_ALERT_WEBHOOK` | no | unset = in-app only | Webhook the alert dispatch POSTs to (n8n routes it to email/Slack). `NOTIFY_WEBHOOK` is a fallback. |
| `KORRITH_ALERT_CERT_DAYS` | no | `14` | Days-to-expiry threshold for the certificate alert. |
| `KORRITH_ALERT_SCORE_DROP` | no | `10` | Posture-score-drop (points) threshold for the score alert. |

With no webhook configured, alerts are still recorded in the in-app alerts log and
marked dispatched `none`; nothing crashes.

## In-process scheduler vs cron route

The app ships an internal scheduler that runs inside the long-running server
process. It recovers state from the database on every tick, fires each enabled
agent on its cadence, records each run as `triggeredBy=schedule`, updates the
posture trend, and fires alerts on real breaches. It is idempotent across restarts
(the next run is recomputed from the last run in the audit log) and never stacks
on a running sweep.

Enable it in production by setting `KORRITH_SCHEDULER=1` (optionally
`KORRITH_SCHEDULER_INTERVAL_SEC`, default 60).

### Why the indicator is database-backed (standalone module isolation)

In dev the scheduler started cleanly from the Next.js instrumentation
`register()` hook and module-level state (a `started` flag, the last tick time)
was readable by the Agents page render. In the production **standalone** build
that assumption breaks: Next bundles `instrumentation.ts` into a separate module
graph from the route/page handlers, so `@/lib/scheduler` is instantiated as two
distinct module instances. The instance that the instrumentation hook starts is
not the instance the Agents page imports, so a module-level `started` flag set by
the scheduler is invisible to the page render. That is why the indicator read
"scheduler not running" even with `KORRITH_SCHEDULER=1` and the timer firing.

The fix removes the reliance on shared module state. The scheduler now writes a
**database heartbeat** (`ModuleState`, module id `scheduler`, recording
`startedAt`/`lastTickAt`) on every tick, and the Agents page reads that heartbeat:
the indicator shows "scheduler active" only when a tick wrote within a freshness
window, and "scheduler not running · runs via the cron route until enabled
in-process" otherwise. This is truthful regardless of which module instance owns
the timer, and it cannot show green unless a tick actually ran. Startup is also
made resilient: besides the instrumentation hook, the dashboard layout calls
`ensureSchedulerStarted()` lazily (fire-and-forget, guarded by a recent-heartbeat
check so two instances never run duplicate timers).

Because the sandbox cannot run a standalone build with a live timer, the
heartbeat-write-and-read path is unit-tested (`test/scheduler.test.mts` asserts a
tick writes the heartbeat and `schedulerStatus` then reads `running=true`), and
the indicator must be confirmed on prod with step 0 of the checklist below.

The `/api/cron/sweep` route stays available as a manual and backup trigger
whether or not the in-process scheduler is enabled. If the standalone scheduler
ever fails to hold its timer on a given host, the cron route plus the Coolify
Scheduled Task below is the supported mechanism and the indicator will say so
truthfully rather than claiming an in-process scheduler that is not running.

## Coolify scheduled task

Add a Scheduled Task on the app service. Recommended cadence: **daily**
(`0 7 * * *`, after low-traffic hours). Use one of:

- curl to the route (preferred; runs against the live app):

  ```sh
  curl -fsS -X POST "$APP_URL/api/cron/sweep" \
    -H "Authorization: Bearer $KORRITH_CRON_SECRET" \
    -H "content-type: application/json" -d '{}'
  ```

`$APP_URL` is the app's public URL and `$KORRITH_CRON_SECRET` is the same secret
set on the app. An empty body sweeps every operator org; pass `{"orgId":"..."}`
to target one.

## Prod verification checklist

After deploying and setting the env vars:

0. **Scheduler indicator is truthful (standalone).** With `KORRITH_SCHEDULER=1`
   set, load `/agents` and confirm the indicator reads "scheduler active" (it
   turns green only after a tick has written its database heartbeat, so allow up
   to one interval after a cold start). Confirm an enabled agent then fires on its
   cadence with a run recorded as `triggeredBy=schedule`. If the indicator stays
   "scheduler not running" on this host, the standalone process is not holding the
   timer: rely on the cron route plus the Coolify Scheduled Task, which the
   indicator text points to. This is the one step that can only be confirmed on
   prod, because the sandbox cannot run a standalone build with a live timer.
1. **Scheduled run is recorded and scoped.** Trigger the route once (the curl
   above). Confirm a sweep appears in `/cybersecurity/history` (estate and each
   client) as a scheduled run (the calendar-clock icon, label "Scheduled
   sweep"), and that each client's in-scope domains list contains only verified
   domains, never pending/unverified ones.
2. **Trend populates after two runs.** Trigger the route on two separate days (or
   twice with a gap). Confirm the "Posture trend" panel on the dashboard and the
   cybersecurity page (both the estate and a client profile) plots the score and
   open-finding lines, and that the PDF and deck carry the trend section. With
   fewer than two scored sweeps it must read "not enough history yet".
3. **Verification loop closes a fix.** Fix a real finding on a domain (for
   example add the missing security headers), then trigger a sweep. Confirm the
   finding moves to resolved, the finding detail reads "resolved <date> · verified
   by re-scan", and the report's "Verified resolutions" lists it.
4. **An alert fires on a real breach and de-dupes.** Force a breach (for example a
   domain whose certificate is within `KORRITH_ALERT_CERT_DAYS`, or introduce a
   new high finding). Trigger a sweep and confirm an alert appears in the
   dashboard "Security alerts" panel (and at the webhook if configured). Trigger
   another sweep with the condition still true and confirm it does not re-fire;
   once the condition clears, the alert is marked cleared.

## Tests (sandbox)

- `tsx test/cron-sweep.test.mts` — verified-only scope, schedule trigger, per-client failure isolation, secret rejection.
- `tsx test/posture-trend.test.mts` — real snapshots only, honest empty state, profile isolation.
- `tsx test/verify-loop.test.mts` — resolve-with-evidence and reopen-on-regression.
- `tsx test/alerting.test.mts` — each breach type, payloads, de-dupe, clear, no-breach.
- `tsx test/radar.test.mts` — per-client radar scoping and deterministic risk-driven visuals.
- `tsx test/approvals-scope.test.mts` — scoped approval counts and host-absence suppression.
