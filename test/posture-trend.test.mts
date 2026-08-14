/*
 * TASK 2 test (runs under tsx; no browser, no network).
 *
 * The posture trend must read only real recorded snapshots (the SweepRun rows for
 * the scope), show an honest "not enough history yet" state at zero or one
 * snapshot, render for both the estate and a client profile, and never mix one
 * client's snapshots with another's or with the estate roll-up. Cleans up the
 * throwaway org it creates.
 */
import { PrismaClient } from "@prisma/client";

import { postureTrend, MIN_TREND_POINTS } from "@/lib/posture-trend";
import { buildReportModel } from "@/lib/report/model";

const prisma = new PrismaClient();
const problems: string[] = [];
const check = (cond: boolean, msg: string) => { if (!cond) problems.push(msg); };

async function snapshot(orgId: string, opts: { scope: "estate" | "client"; clientId?: string; clientName?: string; score: number; grade: string; open: number; high?: number; at: Date }) {
  await prisma.sweepRun.create({
    data: {
      orgId,
      scope: opts.scope,
      clientId: opts.clientId ?? null,
      clientName: opts.clientName ?? null,
      domains: [],
      triggeredByType: "schedule",
      triggeredByLabel: "Scheduled sweep",
      score: opts.score,
      grade: opts.grade,
      openFindings: opts.open,
      sevHigh: opts.high ?? 0,
      createdAt: opts.at,
    },
  });
}

async function main() {
  const org = await prisma.org.create({ data: { name: `Trend Test ${Date.now()}`, type: "operator" } });
  const orgId = org.id;
  const client = await prisma.client.create({ data: { orgId, name: "Trend Co", status: "active" } });
  const other = await prisma.client.create({ data: { orgId, name: "Other Co", status: "active" } });
  const day = 86400000;
  const base = Date.now() - 10 * day;

  // 0 snapshots: honest empty state.
  let t = await postureTrend(orgId, { kind: "client", clientId: client.id, clientName: "Trend Co" });
  check(t.points.length === 0 && t.enough === false, "a client with no sweeps should have an empty, insufficient trend");

  // 1 snapshot: still insufficient (need at least MIN_TREND_POINTS).
  await snapshot(orgId, { scope: "client", clientId: client.id, clientName: "Trend Co", score: 60, grade: "D", open: 5, high: 2, at: new Date(base) });
  t = await postureTrend(orgId, { kind: "client", clientId: client.id, clientName: "Trend Co" });
  check(t.points.length === 1 && t.enough === false, `one snapshot should be below the ${MIN_TREND_POINTS}-point minimum and read as insufficient`);

  // 3 snapshots: a real, plottable trend in chronological order.
  await snapshot(orgId, { scope: "client", clientId: client.id, clientName: "Trend Co", score: 72, grade: "C", open: 3, high: 1, at: new Date(base + 2 * day) });
  await snapshot(orgId, { scope: "client", clientId: client.id, clientName: "Trend Co", score: 88, grade: "B", open: 1, high: 0, at: new Date(base + 4 * day) });
  t = await postureTrend(orgId, { kind: "client", clientId: client.id, clientName: "Trend Co" });
  check(t.points.length === 3 && t.enough === true, "three snapshots should make a plottable trend");
  check(t.points.map((p) => p.score).join(",") === "60,72,88", `trend points must be the real scores oldest-to-newest, got ${t.points.map((p) => p.score).join(",")}`);
  check(t.latest?.score === 88 && t.previous?.score === 72, "latest/previous snapshots are wrong");

  // Scope isolation: the other client and the estate have their own (empty) trends.
  const otherTrend = await postureTrend(orgId, { kind: "client", clientId: other.id, clientName: "Other Co" });
  check(otherTrend.points.length === 0, "a different client's trend must not include this client's snapshots");

  // Estate snapshots are separate from any client's.
  await snapshot(orgId, { scope: "estate", score: 50, grade: "D", open: 9, high: 4, at: new Date(base + 1 * day) });
  await snapshot(orgId, { scope: "estate", score: 55, grade: "D", open: 7, high: 3, at: new Date(base + 3 * day) });
  const estateTrend = await postureTrend(orgId, { kind: "estate" });
  check(estateTrend.points.length === 2 && estateTrend.enough === true, "the estate trend should read its own two snapshots");
  check(estateTrend.points.map((p) => p.score).join(",") === "50,55", "estate trend points are wrong or leaked client data");
  const clientTrendAgain = await postureTrend(orgId, { kind: "client", clientId: client.id, clientName: "Trend Co" });
  check(clientTrendAgain.points.length === 3, "the client trend must not absorb the estate snapshots");

  // Renders in both profiles via the report model, and degrades honestly.
  const clientModel = await buildReportModel(orgId, "Korrith", { kind: "client", clientId: client.id, clientName: "Trend Co" });
  check(clientModel.trend.enough === true && clientModel.trend.points.length === 3, "the client report model did not carry the real trend");
  const estateModel = await buildReportModel(orgId, "Korrith", { kind: "estate" });
  check(estateModel.trend.enough === true && estateModel.trend.points.length === 2, "the estate report model did not carry its trend");
  const otherModel = await buildReportModel(orgId, "Korrith", { kind: "client", clientId: other.id, clientName: "Other Co" });
  check(otherModel.trend.enough === false, "a client with fewer than two snapshots must show the insufficient-history state in its report");

  // cleanup: SweepRun is org-scoped by scalar (no cascade), clear it first.
  await prisma.sweepRun.deleteMany({ where: { orgId } });
  await prisma.org.delete({ where: { id: orgId } });

  if (problems.length) {
    console.error(`POSTURE TREND FAILED (${problems.length}):`);
    for (const p of problems) console.error("  - " + p);
    process.exit(1);
  }
  console.log("Posture trend OK: it plots only real snapshots oldest-to-newest, shows the honest insufficient-history state at zero or one snapshot, renders for both profiles, and never mixes a client's snapshots with another client's or the estate's.");
}

main().catch((e) => { console.error(e); process.exit(1); }).finally(() => prisma.$disconnect());
