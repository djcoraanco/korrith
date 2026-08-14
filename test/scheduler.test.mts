/*
 * TASK 3 test (runs under tsx; no browser, no live network for the assertions).
 *
 * The internal scheduler fires enabled agents on their cadence: agentDue is a
 * pure due-check, and a tick fires due agents through the scheduled sweep, which
 * records the run as triggeredBy "schedule", updates the posture trend, and fires
 * an alert on a real breach (through the configured webhook channel). It is
 * idempotent: once an agent has just run it is no longer due, so a second tick
 * does not re-fire. Cleans up the throwaway org it creates.
 */
import { PrismaClient } from "@prisma/client";

import { agentDue, backupDue, runSchedulerTick, triggerNightlyBackup } from "@/lib/scheduler";
import { setAgentEnabled } from "@/lib/agents/control";
import { evaluateScopeAlerts } from "@/lib/alerts";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

async function main() {
  // 1) agentDue is a pure due-check.
  const now = Date.now();
  const minAgo = (m: number) => new Date(now - m * 60_000);
  check(agentDue({ enabled: true, lastRunAt: null, cadenceMinutes: 60 }, now) === true, "an enabled, never-run agent should be due");
  check(agentDue({ enabled: true, lastRunAt: minAgo(120), cadenceMinutes: 60 }, now) === true, "an enabled agent past its cadence should be due");
  check(agentDue({ enabled: true, lastRunAt: minAgo(10), cadenceMinutes: 60 }, now) === false, "an enabled agent within its cadence should not be due");
  check(agentDue({ enabled: false, lastRunAt: null, cadenceMinutes: 60 }, now) === false, "a disabled agent is never due");

  const org = await prisma.org.create({ data: { name: `Scheduler Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "Sched Co", status: "active" } });

  // Only site-posture is enabled and due; the other built-ins are disabled so the
  // scenario is controlled.
  await setAgentEnabled(orgId, "site-posture", true);
  await setAgentEnabled(orgId, "argus-core", false);
  await setAgentEnabled(orgId, "cert-watch", false);

  // A previous good snapshot so a score drop and cert breach can be detected.
  const day = 86400000;
  await prisma.sweepRun.create({
    data: { orgId, scope: "client", clientId: client.id, clientName: "Sched Co", domains: [], triggeredByType: "schedule", triggeredByLabel: "Scheduled sweep", score: 90, grade: "A", openFindings: 0, sevHigh: 0, minCertDays: 100, createdAt: new Date(now - 2 * day) },
  });

  // Inject the sweep: it records a breaching scheduled snapshot for the client and
  // evaluates alerts, exactly as the real scheduled sweep does, but deterministic.
  let sweepCalls = 0;
  const injectedSweep = async (oid: string) => {
    sweepCalls += 1;
    await prisma.sweepRun.create({
      data: { orgId: oid, scope: "client", clientId: client.id, clientName: "Sched Co", domains: ["sched.example"], triggeredByType: "schedule", triggeredByLabel: "Scheduled sweep", score: 60, grade: "D", openFindings: 2, sevHigh: 2, minCertDays: 5, createdAt: new Date() },
    });
    await evaluateScopeAlerts(oid, { kind: "client", clientId: client.id, clientName: "Sched Co" });
  };

  // A configured webhook channel so a fired alert dispatches through it (the fake
  // URL refuses fast, proving the delivery was attempted through the channel).
  const priorWebhook = process.env.KORRITH_ALERT_WEBHOOK;
  process.env.KORRITH_ALERT_WEBHOOK = "http://127.0.0.1:1/hook";

  // 2) A tick fires the due agent through the (injected) scheduled sweep.
  const r1 = await runSchedulerTick(now, { sweep: injectedSweep, orgIds: [orgId] });
  const myOrg = r1.find((x) => x.orgId === orgId);
  check(sweepCalls === 1, `the scheduled sweep should have fired once for the due agent, fired ${sweepCalls}`);
  check(!!myOrg && myOrg.fired.includes("site-posture"), "the tick did not fire the due site-posture agent");

  // The run landed as triggeredBy schedule.
  const scheduleRuns = await prisma.sweepRun.findMany({ where: { orgId, triggeredByType: "schedule", domains: { has: "sched.example" } } });
  check(scheduleRuns.length === 1, "the scheduled run was not recorded as triggeredBy=schedule");

  // The tick wrote a DB heartbeat, so the status reads truthfully (this is what
  // makes the Agents indicator correct across the standalone module boundary).
  const { schedulerStatus } = await import("@/lib/scheduler");
  const status = await schedulerStatus(orgId);
  check(status.running === true, "schedulerStatus should read running after a tick wrote its heartbeat");
  check(status.lastTickAt != null, "the scheduler heartbeat did not record a lastTickAt");

  // agent.ran was recorded for site-posture (so it is no longer due).
  const ran = await prisma.auditEvent.count({ where: { orgId, entityType: "agent", entityId: "site-posture", action: "agent.ran" } });
  check(ran >= 1, "the scheduler did not record an agent.ran for the fired agent");

  // The posture trend updated (now two snapshots for the client).
  const { postureTrend } = await import("@/lib/posture-trend");
  const trend = await postureTrend(orgId, { kind: "client", clientId: client.id, clientName: "Sched Co" });
  check(trend.points.length === 2 && trend.enough, "the posture trend did not update after the scheduled run");

  // A forced threshold breach during the scheduled run fired an alert through the webhook.
  const alerts = await prisma.alert.findMany({ where: { orgId, clientId: client.id, status: "active" } });
  check(alerts.length >= 1, "a forced breach during the scheduled run did not fire an alert");
  check(alerts.some((a) => a.dispatchedVia.startsWith("webhook")), "the alert was not dispatched through the configured webhook channel");

  // 3) Idempotent: a second tick does not re-fire (the agent just ran).
  const r2 = await runSchedulerTick(Date.now(), { sweep: injectedSweep, orgIds: [orgId] });
  check(sweepCalls === 1, `a second tick re-fired a just-run agent (sweepCalls=${sweepCalls}); the scheduler is not idempotent`);
  const myOrg2 = r2.find((x) => x.orgId === orgId);
  check(!!myOrg2 && myOrg2.fired.length === 0, "a second tick fired agents that had just run");

  // 4) Nightly off-site backup cadence (pure): due when never run or overdue, biased
  //    to the UTC night window, with a >26h catch-up; not due within 20h.
  const hourMs = 3600_000;
  const nightT = Date.UTC(2026, 5, 18, 3, 0, 0);
  const dayT = Date.UTC(2026, 5, 18, 12, 0, 0);
  check(backupDue(null, nightT) === true, "a never-run backup is due in the night window");
  check(backupDue(new Date(nightT - 2 * hourMs), nightT) === false, "a backup is not due within 20h");
  check(backupDue(new Date(nightT - 21 * hourMs), nightT) === true, "a 21h-old backup is due in the night window");
  check(backupDue(new Date(dayT - 21 * hourMs), dayT) === false, "a 21h-old backup is not due in daytime (waits for the night window)");
  check(backupDue(new Date(dayT - 27 * hourMs), dayT) === true, "a >26h-old backup is due any time (catch-up)");

  // 5) The backup is fire-and-forget: a tick whose backup step THROWS still writes
  //    the heartbeat and reports running (the throw never reaches the tick). Configure
  //    an off-site target and a due backup so the backup actually attempts.
  await prisma.backupRun.deleteMany({}); // no recent backup -> due
  const priorB2 = { id: process.env.B2_KEY_ID, key: process.env.B2_APP_KEY, bucket: process.env.B2_BUCKET };
  process.env.B2_KEY_ID = "test-key"; process.env.B2_APP_KEY = "test-app"; process.env.B2_BUCKET = "test-bucket";
  let backupCalls = 0;
  const throwingBackup = async () => { backupCalls += 1; throw new Error("backup spawn failed"); };
  const r3 = await runSchedulerTick(Date.now(), { sweep: injectedSweep, runBackup: throwingBackup, orgIds: [orgId] });
  check(Array.isArray(r3), "the tick returns normally even when the backup throws");
  const afterStatus = await schedulerStatus(orgId);
  check(afterStatus.running === true, "the heartbeat is written and the scheduler reports running even when the backup step throws");
  // The fire-and-forget backup runs in the background; let it settle and confirm the
  // throw was swallowed (the test process did not crash on an unhandled rejection).
  await new Promise((res) => setTimeout(res, 60));
  check(backupCalls === 1, "the due backup was triggered by the tick (fire-and-forget)");

  // 6) The cron-route path also triggers the due backup (not gated to the in-process
  //    tick): triggerNightlyBackup runs it directly when due, returns ran:true, and
  //    never rejects.
  await prisma.backupRun.deleteMany({});
  let cronBackupCalls = 0;
  const cronOutcome = await triggerNightlyBackup(Date.now(), async () => { cronBackupCalls += 1; });
  check(cronOutcome.ran === true && cronBackupCalls === 1, "the cron-route path triggers a due backup");
  // Not due (a fresh successful backup just ran) -> skipped, never re-fires per minute.
  await prisma.backupRun.create({ data: { kind: "backup", status: "success", createdAt: new Date() } });
  const skipOutcome = await triggerNightlyBackup(Date.now(), async () => { cronBackupCalls += 1; });
  check(skipOutcome.ran === false && cronBackupCalls === 1, "a fresh backup is not re-run within the cadence");

  // A persistently FAILING backup does not hammer every tick: after a recent failed
  // attempt it is skipped (retry backoff), then runs again once the backoff elapses.
  await prisma.backupRun.deleteMany({});
  const failedAt = new Date(Date.UTC(2026, 5, 18, 3, 0, 0));
  await prisma.backupRun.create({ data: { kind: "backup", status: "failed", createdAt: failedAt } });
  let retryCalls = 0;
  const within = await triggerNightlyBackup(failedAt.getTime() + 5 * 60_000, async () => { retryCalls += 1; });
  check(within.ran === false && retryCalls === 0, "a backup is not retried within the backoff after a recent failure");
  const after = await triggerNightlyBackup(failedAt.getTime() + 31 * 60_000, async () => { retryCalls += 1; });
  check(after.ran === true && retryCalls === 1, "a failed backup retries once the backoff elapses (no success row yet)");

  // restore env + backup rows
  if (priorB2.id === undefined) { delete process.env.B2_KEY_ID; delete process.env.B2_APP_KEY; delete process.env.B2_BUCKET; }
  else { process.env.B2_KEY_ID = priorB2.id; process.env.B2_APP_KEY = priorB2.key; process.env.B2_BUCKET = priorB2.bucket; }
  await prisma.backupRun.deleteMany({});

  if (priorWebhook === undefined) delete process.env.KORRITH_ALERT_WEBHOOK; else process.env.KORRITH_ALERT_WEBHOOK = priorWebhook;

  // cleanup: Alert and SweepRun are org-scoped by scalar (no cascade).
  await prisma.alert.deleteMany({ where: { orgId } });
  await prisma.sweepRun.deleteMany({ where: { orgId } });
  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`SCHEDULER FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Scheduler OK: agentDue is a pure cadence check, a tick fires due agents through the scheduled sweep (recorded as triggeredBy=schedule, trend updated, a forced breach fired an alert through the webhook), and a second tick is idempotent.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
