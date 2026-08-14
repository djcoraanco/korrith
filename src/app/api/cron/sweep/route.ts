import { NextResponse } from "next/server";
import { z } from "zod";

import { authorizeCronRequest } from "@/lib/cron-auth";
import { prisma } from "@/lib/prisma";
import { runScheduledSweeps } from "@/lib/sweep-schedule";
import { triggerNightlyBackup } from "@/lib/scheduler";

/*
 * The unattended scheduled-sweep entrypoint. A Coolify scheduled task (or any
 * runner) POSTs here with the shared secret in KORRITH_CRON_SECRET; without a
 * valid secret the call is rejected. It runs the assurance pipeline over every
 * active client of the targeted org (or every operator org when no orgId is
 * given), recording each run in sweep history as a scheduled run. Long work stays
 * server side. The route never throws to the caller: a per-org failure is
 * captured in the response so a partial run is still reported honestly.
 */
const bodySchema = z.object({ orgId: z.string().optional() }).default({});

export async function POST(request: Request) {
  if (!authorizeCronRequest(request)) {
    return NextResponse.json({ ok: false, error: "Unauthorized" }, { status: 401 });
  }

  let json: unknown = {};
  try {
    json = await request.json();
  } catch {
    // An empty body is fine: it means run every operator org.
  }
  const parsed = bodySchema.safeParse(json ?? {});
  const bodyOrgId = parsed.success ? parsed.data.orgId : undefined;

  const orgs = bodyOrgId
    ? await prisma.org.findMany({ where: { id: bodyOrgId }, select: { id: true } })
    : await prisma.org.findMany({ where: { type: "operator" }, select: { id: true } });

  const results = [];
  for (const o of orgs) {
    try {
      results.push(await runScheduledSweeps(o.id));
    } catch (e) {
      results.push({ orgId: o.id, error: e instanceof Error ? e.message : "scheduled sweep failed" });
    }
  }

  // The nightly off-site DB backup fires on whichever scheduled path runs, so a
  // deployment driven by the cron route (rather than the in-process scheduler) still
  // backs up. Fire-and-forget, gated by cadence + off-site config; never blocks the
  // response, never throws.
  void triggerNightlyBackup();

  return NextResponse.json({ ok: true, orgs: results.length, results });
}
