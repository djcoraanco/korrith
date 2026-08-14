import { prisma } from "@/lib/prisma";
import { runArgusInsights, runClientSweep } from "@/lib/argus";
import { evaluateScopeAlerts } from "@/lib/alerts";
import { recordAudit } from "@/lib/audit";
import { runPool } from "@/lib/concurrency";
import { logSweepStart, logScopeStart, logScopeDone, logSweepDone } from "@/lib/sweep-log";
import { scopeConcurrency, capabilityConcurrency } from "@/lib/sweep-config";
import type { SweepTriggerType } from "@/lib/sweep-history";

/*
 * The scheduled assurance pipeline: run the existing sweep over every active
 * client AND the estate on a cadence, with no human in the loop. It reuses the
 * exact manual sweep logic (runClientSweep / runArgusInsights), so the domain gate
 * is honoured and only verified domains are scanned.
 *
 * SPEED via BOUNDED CONCURRENCY (nothing skipped): the scopes (every active client
 * plus the estate) run through a BOUNDED worker pool sized from KORRITH_SWEEP_SCOPE_CONCURRENCY,
 * so independent scopes run concurrently instead of strictly one after another, while the pool
 * caps how many reasoning calls / scanners run at once (so concurrency never trips the Anthropic
 * rate limit or thrashes the container). Errors are isolated per scope so one client's failure (or
 * one slow scope) never aborts the batch. Every scope runs and reports its honest state; nothing is
 * skipped. Every run is recorded in sweep history as triggeredBy "schedule" so an automated run is
 * visibly distinct from a manual one.
 */

// Per-scope progress for the legible sweep state. Scopes finish OUT OF ORDER under concurrency, so the
// honest reading is a count of completed scopes PLUS the labels of the ones still in flight, e.g.
// "4 of 6 complete, finishing: Skinny Spiritz". `running` is the set of scopes currently being swept.
export type SweepProgress = { scopesTotal: number; scopesDone: number; running: string[] };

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

// The trigger attribution for a sweep batch. Defaults to the automated schedule; a manual "Run sweep"
// passes the operator so the per-scope SweepRuns are attributed to the user, not to the scheduler.
export type SweepBatchTrigger = { triggeredByType?: SweepTriggerType; triggeredByLabel?: string; authorId?: string | null; authorName?: string | null };

export async function runScheduledSweeps(
  orgId: string,
  opts: {
    concurrency?: number;
    includeEstate?: boolean;
    sweepClient?: ClientSweepFn;
    actorLabel?: string;
    trigger?: SweepBatchTrigger;
    onProgress?: (p: SweepProgress) => void;
  } = {}
): Promise<ScheduledSweepResult> {
  const concurrency = Math.max(1, opts.concurrency ?? scopeConcurrency());
  const sweepClient = opts.sweepClient ?? runClientSweep;
  const includeEstate = opts.includeEstate ?? true;
  const triggeredByType: SweepTriggerType = opts.trigger?.triggeredByType ?? "schedule";
  const triggeredByLabel = opts.trigger?.triggeredByLabel ?? opts.actorLabel ?? "Scheduled sweep";
  const authorId = opts.trigger?.authorId ?? null;
  const authorName = opts.trigger?.authorName ?? null;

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

  // The unified scope list: every active client plus (optionally) the estate. They run through one
  // bounded pool so independent scopes overlap, with the pool capping concurrent reasoning calls and
  // scanners. A per-scope failure is captured, never thrown, so the rest of the batch still runs.
  type Scope = { label: string; run: () => Promise<void> };
  const scopes: Scope[] = clients.map((c) => ({
    label: c.name,
    run: async () => {
      const r = await sweepClient(orgId, c.id, { triggeredByType, triggeredByLabel, authorId, authorName });
      if (r.skipped) {
        result.skipped.push({ clientId: c.id, clientName: c.name, reason: "a sweep for this client was already running" });
      } else {
        result.swept.push({ clientId: c.id, clientName: c.name, sites: r.sites, insights: r.insights });
        // After the sweep, evaluate threshold breaches and fire alerts for this client. Best effort.
        await evaluateScopeAlerts(orgId, { kind: "client", clientId: c.id, clientName: c.name }).catch(() => {});
      }
    },
  }));
  if (includeEstate) {
    scopes.push({
      label: "estate",
      run: async () => {
        await runArgusInsights(orgId, { triggeredByType, triggeredByLabel, authorId, authorName });
        await evaluateScopeAlerts(orgId, { kind: "estate" }).catch(() => {});
        result.estate = "ran";
      },
    });
  }

  const scopesTotal = scopes.length;
  let scopesDone = 0;
  const inFlight = new Set<string>();
  const report = () => opts.onProgress?.({ scopesTotal, scopesDone, running: [...inFlight] });

  const sweepT0 = Date.now();
  logSweepStart(orgId, scopesTotal, concurrency, capabilityConcurrency());
  report();

  await runPool(scopes, concurrency, async (scope, index) => {
    inFlight.add(scope.label);
    logScopeStart(orgId, scope.label, index + 1, scopesTotal);
    report();
    const t0 = Date.now();
    let outcome = "ok";
    try {
      await scope.run();
    } catch (e) {
      outcome = "failed";
      // Estate failure is reflected on the result; a client failure is captured in the failed list.
      if (scope.label === "estate") {
        result.estate = "failed";
      } else {
        const c = clients[index];
        if (c) result.failed.push({ clientId: c.id, clientName: c.name, error: e instanceof Error ? e.message : "sweep failed" });
      }
    } finally {
      inFlight.delete(scope.label);
      scopesDone += 1;
      logScopeDone(orgId, scope.label, Date.now() - t0, outcome);
      report();
    }
  });

  logSweepDone(orgId, Date.now() - sweepT0, scopesDone, scopesTotal);
  return result;
}

// The sweep-class agents whose work IS the posture sweep. Mirrors the scheduler's SWEEP_AGENTS so a manual
// sweep updates the same last-run telemetry the scheduled tick does.
const SWEEP_AGENT_IDS = ["argus-core", "site-posture", "cert-watch"];

// A MANUAL "Run sweep": the SAME full pipeline the scheduler runs, on demand. It refreshes BOTH scopes,
// every active client (the reasoning, the recommendations source state, the initiatives and the approvals
// for each client) AND the estate, then records the sweep-class agents' run so the Agents page last-run is
// honest on a manual sweep too (previously only the scheduled tick recorded it, so a manual sweep left
// argus-core reading its stale cadence-based last-run). The composed Layer 3 agents are on-demand coverage
// readouts, so they re-evaluate against the refreshed findings on the next render. Best-effort throughout.
export async function runFullSweep(orgId: string, trigger?: SweepBatchTrigger, onProgress?: (p: SweepProgress) => void): Promise<ScheduledSweepResult> {
  const result = await runScheduledSweeps(orgId, { trigger, onProgress });
  for (const id of SWEEP_AGENT_IDS) {
    await recordAudit({
      orgId,
      actorType: trigger?.authorId ? "user" : "system",
      actorId: trigger?.authorId ?? null,
      action: "agent.ran",
      entityType: "agent",
      entityId: id,
      after: { trigger: "manual", by: trigger?.triggeredByLabel ?? "Manual sweep" },
    }).catch(() => {});
  }
  return result;
}
