/*
 * TASK 4 test (runs under tsx; no browser, no network).
 *
 * After a sweep, the alerting engine compares the latest snapshot with the
 * previous one and fires on real breaches only: a certificate within the expiry
 * threshold, a new high/critical finding, and a posture-score drop beyond the
 * threshold. The dispatch channel is called with the right payload, every alert
 * is recorded in-app, the same condition de-dupes across repeated sweeps until it
 * clears, and nothing fires when nothing breached. Cleans up the throwaway org.
 */
import { PrismaClient } from "@prisma/client";

import { evaluateScopeAlerts, type DispatchFn } from "@/lib/alerts";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

async function snap(orgId: string, clientId: string, clientName: string, o: { score: number; high: number; crit?: number; cert: number | null; at: Date }) {
  await prisma.sweepRun.create({
    data: {
      orgId, scope: "client", clientId, clientName, domains: [],
      triggeredByType: "schedule", triggeredByLabel: "Scheduled sweep",
      score: o.score, grade: "C", openFindings: o.high + (o.crit ?? 0),
      sevHigh: o.high, sevCritical: o.crit ?? 0, minCertDays: o.cert, createdAt: o.at,
    },
  });
}

async function main() {
  const org = await prisma.org.create({ data: { name: `Alert Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const a = await prisma.client.create({ data: { orgId, name: "Alpha Co", status: "active" } });
  const b = await prisma.client.create({ data: { orgId, name: "Bravo Co", status: "active" } });
  const day = 86400000;
  const t0 = Date.now() - 5 * day;

  // Record dispatch calls through an injected channel.
  const calls: { type: string; payload: Record<string, unknown>; scope: string; clientName: string | null }[] = [];
  const dispatch: DispatchFn = async (al) => { calls.push({ type: al.type, payload: al.payload, scope: al.scope, clientName: al.clientName }); return "test-channel"; };

  // Client A: a previous and a worse latest snapshot -> all three breaches.
  await snap(orgId, a.id, "Alpha Co", { score: 80, high: 1, crit: 0, cert: 100, at: new Date(t0) });
  await snap(orgId, a.id, "Alpha Co", { score: 65, high: 3, crit: 0, cert: 5, at: new Date(t0 + day) });

  const r1 = await evaluateScopeAlerts(orgId, { kind: "client", clientId: a.id, clientName: "Alpha Co" }, { dispatch });
  check(r1.fired.length === 3, `expected 3 alerts fired (cert, new finding, score drop), got ${r1.fired.length}`);
  const types = new Set(r1.fired.map((f) => f.type));
  check(types.has("cert_expiry") && types.has("new_finding") && types.has("score_drop"), `missing an alert type, got ${[...types].join(",")}`);
  check(calls.length === 3, `dispatch should have been called once per fired alert, got ${calls.length}`);
  const certCall = calls.find((c) => c.type === "cert_expiry");
  check(!!certCall && certCall.payload.minCertDays === 5, "cert alert dispatched with the wrong payload");
  const dropCall = calls.find((c) => c.type === "score_drop");
  check(!!dropCall && dropCall.payload.from === 80 && dropCall.payload.to === 65 && dropCall.payload.drop === 15, "score-drop alert dispatched with the wrong payload");
  check(calls.every((c) => c.scope === "client" && c.clientName === "Alpha Co"), "an alert was dispatched with the wrong scope");
  check(r1.fired.every((f) => f.dispatchedVia === "test-channel" && f.status === "active"), "fired alerts were not recorded active with the dispatch channel");

  // De-dupe: re-evaluating the same snapshots fires nothing more (still active).
  const r2 = await evaluateScopeAlerts(orgId, { kind: "client", clientId: a.id, clientName: "Alpha Co" }, { dispatch });
  check(r2.fired.length === 0, `a still-active condition must not re-fire, got ${r2.fired.length} new alerts`);
  check(calls.length === 3, "dispatch was called again for an already-active alert (de-dupe failed)");
  const activeNow = await prisma.alert.count({ where: { orgId, clientId: a.id, status: "active" } });
  check(activeNow === 3, `expected 3 active alerts after de-dupe, got ${activeNow}`);

  // No breach: client B improves slightly -> nothing fires.
  await snap(orgId, b.id, "Bravo Co", { score: 80, high: 1, crit: 0, cert: 100, at: new Date(t0) });
  await snap(orgId, b.id, "Bravo Co", { score: 82, high: 1, crit: 0, cert: 90, at: new Date(t0 + day) });
  const r3 = await evaluateScopeAlerts(orgId, { kind: "client", clientId: b.id, clientName: "Bravo Co" }, { dispatch });
  check(r3.fired.length === 0, `no alert should fire when nothing breached, got ${r3.fired.length}`);

  // Clear: a recovery snapshot for A clears the three active alerts; they may fire
  // again later (the condition is no longer suppressed).
  await snap(orgId, a.id, "Alpha Co", { score: 90, high: 1, crit: 0, cert: 200, at: new Date(t0 + 2 * day) });
  const r4 = await evaluateScopeAlerts(orgId, { kind: "client", clientId: a.id, clientName: "Alpha Co" }, { dispatch });
  check(r4.fired.length === 0, "recovery sweep should not fire new alerts");
  check(r4.cleared === 3, `recovery should clear the 3 active alerts, cleared ${r4.cleared}`);
  const stillActive = await prisma.alert.count({ where: { orgId, clientId: a.id, status: "active" } });
  check(stillActive === 0, `expected 0 active alerts after recovery, got ${stillActive}`);

  // cleanup: Alert and SweepRun are org-scoped by scalar (no cascade).
  await prisma.alert.deleteMany({ where: { orgId } });
  await prisma.sweepRun.deleteMany({ where: { orgId } });
  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`ALERTING FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Alerting OK: real breaches (cert expiry, new high/critical finding, score drop) fire once with the right payload through the dispatch channel, every alert is recorded in-app, the condition de-dupes until it clears, and nothing fires when nothing breached.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
