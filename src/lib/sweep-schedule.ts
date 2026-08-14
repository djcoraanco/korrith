import { prisma } from "@/lib/prisma";
import { runArgusInsights, runClientSweep } from "@/lib/argus";
import { evaluateScopeAlerts } from "@/lib/alerts";

/*
 * The scheduled assurance pipeline: run the existing sweep over every active
 * client on a cadence, with no human in the loop. It reuses the exact manual
 * sweep logic (runClientSweep), so the domain gate is honoured and only verified
 * domains are scanned. Errors are isolated per client so one client's failure
 * never aborts the batch, and a bounded worker pool keeps concurrency sane so the
 * batch completes without overwhelming the host. The estate sweep runs once for
 * the estate snapshot. Every run is recorded in sweep history as triggeredBy
 * "schedule" so an automated run is visibly distinct from a manual one.
 */

export type ScheduledSweepResult = {
  orgId: string;
  clientsConsidered: number;
  swept: { clientId: string; clientName: string; sites: number; insights: number }[];
  skipped: { clientId: string; clientName: string; reason: string }[];
  failed: { clientId: string; clientName: string; error: string }[];
  estate: "ran" | "failed" | "skipped";
};

// The per-client sweep is injectable so the batch logic (concurrency, isolation,
// recording) can be tested without a live network.
type ClientSweepFn = typeof runClientSweep;

export async function runScheduledSweeps(
  orgId: string,
  opts: {
    concurrency?: number;
    includeEstate?: boolean;
    sweepClient?: ClientSweepFn;
    actorLabel?: string;
  } = {}
): Promise<ScheduledSweepResult> {
  const concurrency = Math.max(1, opts.concurrency ?? 3);
  const sweepClient = opts.sweepClient ?? runClientSweep;
  const includeEstate = opts.includeEstate ?? true;
  const triggeredByType = "schedule" as const;
  const triggeredByLabel = opts.actorLabel ?? "Scheduled sweep";

  const clients = await prisma.client.findMany({
    where: { orgId, status: "active" },
    select: { id: true, name: true },
    orderBy: { name: "asc" },
  });

  const result: ScheduledSweepResult = {
    orgId,
    clientsConsidered: clients.length,
    swept: [],
    skipped: [],
    failed: [],
    estate: includeEstate ? "ran" : "skipped",
  };

  // Bounded-concurrency worker pool over the client list. Each client is swept
  // exactly once; a per-client failure is captured, never thrown, so the rest of
  // the batch still runs.
  let cursor = 0;
  const worker = async () => {
    while (cursor < clients.length) {
      const c = clients[cursor++];
      try {
        const r = await sweepClient(orgId, c.id, { triggeredByType, triggeredByLabel });
        if (r.skipped) {
          result.skipped.push({ clientId: c.id, clientName: c.name, reason: "a sweep for this client was already running" });
        } else {
          result.swept.push({ clientId: c.id, clientName: c.name, sites: r.sites, insights: r.insights });
          // After the scheduled sweep, evaluate threshold breaches and fire alerts
          // for this client. Best effort: an alerting failure never aborts the batch.
          await evaluateScopeAlerts(orgId, { kind: "client", clientId: c.id, clientName: c.name }).catch(() => {});
        }
      } catch (e) {
        result.failed.push({ clientId: c.id, clientName: c.name, error: e instanceof Error ? e.message : "sweep failed" });
      }
    }
  };
  const workers = Math.min(concurrency, Math.max(1, clients.length));
  await Promise.all(Array.from({ length: workers }, () => worker()));

  if (includeEstate) {
    try {
      await runArgusInsights(orgId, { triggeredByType, triggeredByLabel });
      await evaluateScopeAlerts(orgId, { kind: "estate" }).catch(() => {});
      result.estate = "ran";
    } catch {
      result.estate = "failed";
    }
  }

  return result;
}
