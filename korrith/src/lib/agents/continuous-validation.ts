import { prisma } from "@/lib/prisma";
import { recordAudit } from "@/lib/audit";
import type { ActiveScope } from "@/lib/profile";
import { isKillSwitchTripped } from "@/lib/agents/active-testing";
import { validateFinding, findingsWorthValidating, type SafeProber } from "@/lib/agents/safe-validation";

/*
 * Continuous validation. A "proven" finding is only honestly proven if its proof has a RECENCY: an
 * exposure validated once can be remediated, rotated or taken down tomorrow, so a proof left to sit is
 * an assumption, not a fact. This scheduler RE-RUNS the existing gated reachability validator on a
 * cadence so a previously-proven exposure is re-confirmed against reality, and refreshes the proof's
 * recency (reValidatedAt). Nothing here is a new offensive primitive: it COMPOSES the already-gated
 * safe-validation engine (validateFinding), which routes every action through the autonomic safety
 * governor (canRunActiveTest: caps, kill-switch, audit) and is DENIED without an active, armed,
 * in-window authorization that covers the exact target.
 *
 * THE LINE (load-bearing honesty):
 *   - GOVERNED: every re-validation goes through validateFinding, which gates FIRST. No authorization,
 *     no run. The kill-switch halts the whole schedule.
 *   - HONEST FRESHNESS: validatedAt is the FIRST proof (it never moves); reValidatedAt is the recency.
 *     A proven finding whose recency is older than the freshness window reads STALE, never silently
 *     assumed still-true. A stale proof is surfaced, not hidden.
 *   - PROPOSE-ONLY OUTSIDE AUTHORIZATION: with no covering authorization the scheduler proposes what it
 *     WOULD re-validate and runs nothing (the governor denies it). Deeper-phase proofs (credential,
 *     attack-path, exploit, emulation) that this reachability re-run does not cover are proposed for a
 *     gated re-validation through their own validator, never silently re-confirmed here.
 *   - NO SCORE MOVE: re-validation refreshes a proof's recency. It changes no severity and moves no
 *     score; the posture only moves through the normal sweep, never through this overlay.
 */

// The freshness window: a proof re-confirmed within this window reads fresh; older reads stale.
// Read from the environment so an engagement can tighten it; defaults to 7 days.
const DEFAULT_STALE_AFTER_DAYS = 7;
export function staleAfterMs(): number {
  const days = Number(process.env.KORRITH_REVALIDATION_FRESH_DAYS);
  return (Number.isFinite(days) && days > 0 ? days : DEFAULT_STALE_AFTER_DAYS) * 86_400_000;
}

// The validated statuses a "proven" finding can carry (kept in step with the assurance ledger).
const PROVEN_STATUSES = new Set(["confirmed_live", "emulated_benign_proof"]);
// The open finding states continuous validation considers (typed for the Prisma enum filter).
const OPEN_STATES: ("open" | "acknowledged")[] = ["open", "acknowledged"];
export function isProvenStatus(status: string | null | undefined): boolean {
  return status != null && PROVEN_STATUSES.has(status);
}

export type Freshness = "fresh" | "stale";

type FreshnessInput = { validationStatus: string | null; validatedAt: Date | null; reValidatedAt: Date | null };

// The recency of a proof: the last re-validation if there is one, else the first validation. Null
// only when the finding was never proven.
export function recencyOf(f: FreshnessInput): Date | null {
  return f.reValidatedAt ?? f.validatedAt ?? null;
}

// Honest freshness of a proof. Null for a finding that is not proven (it has no proof to age). A proof
// with no recency at all, or a recency older than the window, reads STALE (never assumed still-true).
export function freshnessOf(f: FreshnessInput, now: Date, windowMs: number = staleAfterMs()): Freshness | null {
  if (!isProvenStatus(f.validationStatus)) return null;
  const recency = recencyOf(f);
  if (!recency) return "stale";
  return now.getTime() - recency.getTime() <= windowMs ? "fresh" : "stale";
}

// The scope where-clause for a finding query: an estate read sees the whole org; a client read is
// boundary-bound to that client's own findings (its client-level findings and its sites' findings).
async function scopeWhere(orgId: string, scope: ActiveScope): Promise<Record<string, unknown>> {
  if (scope.kind !== "client") return { orgId };
  const siteIds = (await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } })).map((s) => s.id);
  return { orgId, OR: [{ entityType: "client", entityId: scope.clientId }, { entityType: "site", entityId: { in: siteIds } }] };
}

function scopeLabelOf(scope: ActiveScope): string {
  return scope.kind === "client" ? scope.clientName : "estate";
}

// ---- Honest freshness reader (read-only; no probe, no governor, no score move) ----------------

export type ProvenFreshnessRow = {
  findingId: string;
  title: string;
  severity: string;
  validationStatus: string;
  firstValidatedAt: Date | null;
  reValidatedAt: Date | null;
  recency: Date | null;
  freshness: Freshness;
  reachabilityClass: boolean;
};

// Whether a proof is reachability-class (originally proven by the safe-validation reachability probe).
// Continuous re-validation re-runs that exact probe, so re-confirming a reachability-class proof
// re-proves the SAME claim; a deeper-phase proof (credential, attack-path, exploit, emulation) is NOT
// re-proven by a reachability probe and is proposed for a gated re-validation instead.
function isReachabilityClass(evidence: unknown): boolean {
  return !!evidence && typeof evidence === "object" && (evidence as { probeType?: unknown }).probeType === "safe-validation";
}

// Every proven finding in scope with its honest freshness. Read-only: it runs no probe, calls no
// governor and moves no score. A stale proof reads stale here so the surface never silently assumes a
// proof is still true.
export async function provenFreshness(orgId: string, scope: ActiveScope, opts: { now?: Date; windowMs?: number } = {}): Promise<ProvenFreshnessRow[]> {
  const now = opts.now ?? new Date();
  const windowMs = opts.windowMs ?? staleAfterMs();
  const where = { ...(await scopeWhere(orgId, scope)), validationStatus: { in: [...PROVEN_STATUSES] }, status: { in: OPEN_STATES } };
  const rows = await prisma.insight.findMany({ where, select: { id: true, title: true, severity: true, validationStatus: true, validatedAt: true, reValidatedAt: true, validationEvidence: true } });
  return rows.map((r) => {
    const fresh = freshnessOf(r, now, windowMs) ?? "stale";
    return { findingId: r.id, title: r.title, severity: r.severity, validationStatus: r.validationStatus ?? "", firstValidatedAt: r.validatedAt, reValidatedAt: r.reValidatedAt, recency: recencyOf(r), freshness: fresh, reachabilityClass: isReachabilityClass(r.validationEvidence) };
  });
}

// ---- The scheduled re-validation (governed; denied without authorization) ---------------------

export type ContinuousValidationItem = { findingId: string; title: string; severity: string; reValidatedAt?: Date | null; reason?: string };

export type ContinuousValidationResult = {
  scopeLabel: string;
  halted: boolean;
  haltReason: string | null;
  considered: number;
  authorized: boolean;
  reValidated: ContinuousValidationItem[]; // re-confirmed now; recency refreshed
  attempted: ContinuousValidationItem[]; // gate ALLOWED but the probe did not re-confirm (stays stale)
  denied: ContinuousValidationItem[]; // the governor denied (no authorization / wrong env / etc.)
  proposed: ContinuousValidationItem[]; // deeper-phase proofs this re-run does not cover: propose a gated re-validation
};

const DEFAULT_REVALIDATION_LIMIT = 25;

// Re-validate a scope's proven (and newly-eligible) reachable findings through the governor on a
// cadence. The kill-switch halts the whole schedule first. Each candidate is re-validated via the
// gated validateFinding, which routes through the governor and is DENIED without an active, armed,
// in-window authorization (so nothing runs unauthorized; the denials are the propose-only signal). A
// re-confirm refreshes the proof's recency (reValidatedAt) without touching its first validatedAt or
// any score. The prober is injectable for an owned-staging proof in tests.
export async function runContinuousValidationForScope(
  orgId: string,
  scope: ActiveScope,
  opts: { now?: Date; environment?: string; prober?: SafeProber; limit?: number; windowMs?: number; actorId?: string | null } = {}
): Promise<ContinuousValidationResult> {
  const now = opts.now ?? new Date();
  const environment = opts.environment ?? "staging";
  const limit = opts.limit ?? DEFAULT_REVALIDATION_LIMIT;
  const windowMs = opts.windowMs ?? staleAfterMs();
  const scopeLabel = scopeLabelOf(scope);
  const base: ContinuousValidationResult = { scopeLabel, halted: false, haltReason: null, considered: 0, authorized: false, reValidated: [], attempted: [], denied: [], proposed: [] };

  // 0) The kill-switch halts the entire schedule before any candidate is touched.
  if (await isKillSwitchTripped(orgId)) {
    await recordAudit({ orgId, actorType: "system", actorId: opts.actorId ?? null, action: "continuous-validation.halted", entityType: "continuous-validation", entityId: scopeLabel, after: { reason: "the global kill-switch is tripped; the continuous-validation schedule is halted", scope: scopeLabel } });
    return { ...base, halted: true, haltReason: "the global kill-switch is tripped; the continuous-validation schedule is halted" };
  }

  const where = await scopeWhere(orgId, scope);

  // 1) Previously-proven reachability-class findings (re-confirm the SAME claim) plus the stale
  //    deeper-phase proofs we will only PROPOSE (a reachability probe cannot re-prove them).
  const provenRows = await prisma.insight.findMany({
    where: { ...where, validationStatus: { in: [...PROVEN_STATUSES] }, status: { in: OPEN_STATES } },
    select: { id: true, title: true, severity: true, validationStatus: true, validatedAt: true, reValidatedAt: true, validationEvidence: true, entityType: true, sourceAgent: true },
  });
  const reValidateProven = provenRows.filter((r) => isReachabilityClass(r.validationEvidence));
  // Deeper-phase proofs that are now stale: propose a gated re-validation through their own validator.
  const proposed: ContinuousValidationItem[] = provenRows
    .filter((r) => !isReachabilityClass(r.validationEvidence) && freshnessOf(r, now, windowMs) === "stale")
    .map((r) => ({ findingId: r.id, title: r.title, severity: r.severity, reason: `a stale ${r.validationStatus} proof a reachability re-run cannot re-prove; propose a gated re-validation through its own validator` }));

  // 2) Newly-eligible candidates (not yet confirmed, reachable, in scope) the proposer ranks.
  const eligible = await findingsWorthValidating(orgId, scope, limit);
  const eligibleIds = new Set(eligible.map((c) => c.id));

  // The re-validation set: proven reachability-class first (refresh recency), then newly-eligible,
  // deduped and bounded. A bounded set keeps a scheduled run light.
  const seen = new Set<string>();
  const order: { id: string; title: string; severity: string }[] = [];
  for (const r of reValidateProven) { if (!seen.has(r.id)) { seen.add(r.id); order.push({ id: r.id, title: r.title, severity: r.severity }); } }
  for (const c of eligible) { if (!seen.has(c.id)) { seen.add(c.id); order.push({ id: c.id, title: c.title, severity: c.severity }); } }
  const candidates = order.slice(0, limit);

  const result: ContinuousValidationResult = { ...base, considered: candidates.length, proposed };

  // 3) Re-validate each through the governor. validateFinding gates FIRST (denied without an active,
  //    armed authorization) and re-checks the kill-switch, so nothing runs unauthorized.
  for (const c of candidates) {
    if (await isKillSwitchTripped(orgId)) {
      result.halted = true;
      result.haltReason = "the global kill-switch tripped mid-schedule; the remaining re-validations were halted";
      await recordAudit({ orgId, actorType: "system", actorId: opts.actorId ?? null, action: "continuous-validation.halted", entityType: "continuous-validation", entityId: scopeLabel, after: { reason: result.haltReason, scope: scopeLabel } });
      break;
    }
    const outcome = await validateFinding(orgId, c.id, { environment, prober: opts.prober, actorId: opts.actorId, now });
    if (!outcome.ran) {
      result.denied.push({ findingId: c.id, title: c.title, severity: c.severity, reason: outcome.reason });
      continue;
    }
    result.authorized = true;
    if (outcome.confirmed) {
      result.reValidated.push({ findingId: c.id, title: c.title, severity: c.severity, reValidatedAt: now });
    } else {
      result.attempted.push({ findingId: c.id, title: c.title, severity: c.severity, reason: outcome.observation });
    }
  }

  await recordAudit({
    orgId, actorType: "automation", actorId: opts.actorId ?? null, action: "continuous-validation.ran", entityType: "continuous-validation", entityId: scopeLabel,
    after: { scope: scopeLabel, considered: result.considered, reValidated: result.reValidated.length, attempted: result.attempted.length, denied: result.denied.length, proposed: result.proposed.length, authorized: result.authorized, halted: result.halted },
  });
  return result;
}

// ---- Scheduler cadence (pure) and tick --------------------------------------------------------

// Whether the continuous-validation schedule is enabled (off by default; it routes through the
// governor and is denied without authorization, but it runs nothing at all unless explicitly enabled).
export function continuousValidationEnabled(): boolean {
  return process.env.KORRITH_CONTINUOUS_VALIDATION === "1" || process.env.KORRITH_CONTINUOUS_VALIDATION === "true";
}

const DEFAULT_CADENCE_MIN = 360; // re-validate proofs at most every ~6h by default
export function continuousValidationCadenceMin(): number {
  const m = Number(process.env.KORRITH_CONTINUOUS_VALIDATION_INTERVAL_MIN);
  return Math.max(15, Number.isFinite(m) && m > 0 ? m : DEFAULT_CADENCE_MIN);
}

// Pure cadence: is a continuous-validation pass due now? Due if never run, or its cadence has elapsed.
export function continuousValidationDue(lastRunAt: Date | null, now: number, cadenceMin: number = continuousValidationCadenceMin()): boolean {
  if (lastRunAt == null) return true;
  return lastRunAt.getTime() + cadenceMin * 60_000 <= now;
}

const CV_MODULE = "continuous-validation";

// One continuous-validation tick across operator orgs. Gated by enablement (off by default) and the
// per-org cadence (tracked in ModuleState). For each org it re-validates the estate scope and every
// client scope that currently has an active authorization; a scope with no authorization is left to
// the propose-only path inside runContinuousValidationForScope (the governor denies it). Fire this
// fire-and-forget from the scheduler tick; it never throws into the caller.
export async function runContinuousValidationTick(
  now: number = Date.now(),
  opts: { force?: boolean; orgIds?: string[]; prober?: SafeProber } = {}
): Promise<{ ran: boolean; scopes: number }> {
  if (!opts.force && !continuousValidationEnabled()) return { ran: false, scopes: 0 };
  const cadenceMin = continuousValidationCadenceMin();
  let scopes = 0;
  try {
    const orgs = await prisma.org.findMany({ where: { type: "operator", ...(opts.orgIds ? { id: { in: opts.orgIds } } : {}) }, select: { id: true } });
    for (const o of orgs) {
      // Per-org cadence, recovered from the DB so a restart never double-runs.
      const state = await prisma.moduleState.findUnique({ where: { orgId_moduleId: { orgId: o.id, moduleId: CV_MODULE } }, select: { settings: true } });
      const last = (state?.settings as { lastRunAt?: number } | null)?.lastRunAt ?? null;
      if (!opts.force && !continuousValidationDue(last ? new Date(last) : null, now, cadenceMin)) continue;

      const scopeList: ActiveScope[] = [{ kind: "estate" }];
      const activeAuthClients = await prisma.activeTestAuthorization.findMany({ where: { orgId: o.id, status: "active", clientId: { not: null } }, select: { clientId: true } });
      const clientIds = [...new Set(activeAuthClients.map((a) => a.clientId).filter((id): id is string => !!id))];
      for (const clientId of clientIds) {
        const client = await prisma.client.findFirst({ where: { id: clientId, orgId: o.id }, select: { id: true, name: true } });
        if (client) scopeList.push({ kind: "client", clientId: client.id, clientName: client.name });
      }
      for (const scope of scopeList) {
        await runContinuousValidationForScope(o.id, scope, { now: new Date(now), prober: opts.prober });
        scopes++;
      }
      await prisma.moduleState.upsert({ where: { orgId_moduleId: { orgId: o.id, moduleId: CV_MODULE } }, create: { orgId: o.id, moduleId: CV_MODULE, settings: { lastRunAt: now } }, update: { settings: { lastRunAt: now } } });
    }
  } catch {
    // Best effort: a continuous-validation failure never tears down the scheduler tick.
  }
  return { ran: true, scopes };
}
