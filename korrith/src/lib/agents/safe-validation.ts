import net from "node:net";

import { prisma } from "@/lib/prisma";
import { recordAudit } from "@/lib/audit";
import type { ActiveScope } from "@/lib/profile";
import { canRunActiveTest, isKillSwitchTripped } from "@/lib/agents/active-testing";
import { capabilityOfSource, isSecurityFinding } from "@/lib/cyber";

/*
 * Layer 3 Phase 2: Safe Active Validation. The first active capability: NON-DESTRUCTIVELY confirm
 * that an exposure Layers 1 and 2 already FOUND is genuinely live and reachable, turning a
 * "detected" finding into a "confirmed live" one. NO exploitation, NO disruption, NO authentication
 * attempts (those are Phase 3). Every probe goes through the Phase 1 gate (canRunActiveTest) FIRST
 * and runs ONLY on an ALLOWED decision; on DENIED it records the refusal and does nothing. The
 * kill-switch halts it instantly mid-run.
 *
 * Honest states: a finding becomes "confirmed_live" ONLY when a probe actually confirmed it; if a
 * probe cannot confirm, the finding stays detected-but-unvalidated (validationAttemptedAt records
 * the gated attempt), never falsely confirmed. The probe is the ONLY path to action; Argus may
 * reason about which findings are worth validating, but it never probes directly.
 */

export const SAFE_VALIDATION_TEST_TYPE = "safe-validation";

// Gentle and rate-limited: at most one probe per this interval per process, with a short connect
// timeout so a probe is light and never hangs. Non-destructive by construction (connect only).
const PROBE_MIN_INTERVAL_MS = 1000;
const PROBE_TIMEOUT_MS = 3000;
let lastProbeAt = 0;

export type ProbeOutcome = { confirmed: boolean; method: string; observation: string };
export type SafeProber = (input: { target: string; port: number; insight: { id: string; title: string; sourceAgent: string } }) => Promise<ProbeOutcome>;

// The default non-destructive prober: a TCP CONNECT (and immediate close) to confirm the target
// actually accepts a connection (the exposure is live and reachable). It sends NO payload, makes NO
// write, attempts NO credentials, and reads nothing beyond the handshake. A refused or timed-out
// connection is honestly "not confirmed", never a fabricated confirmation.
export const defaultSafeProber: SafeProber = ({ target, port }) =>
  new Promise<ProbeOutcome>((resolve) => {
    let settled = false;
    const done = (o: ProbeOutcome) => { if (!settled) { settled = true; try { socket.destroy(); } catch { /* already closed */ } resolve(o); } };
    const socket = net.connect({ host: target, port, timeout: PROBE_TIMEOUT_MS });
    socket.once("connect", () => done({ confirmed: true, method: "tcp-connect", observation: `${target}:${port} accepted a TCP connection (live and reachable); no payload sent, no write, no credentials` }));
    socket.once("timeout", () => done({ confirmed: false, method: "tcp-connect", observation: `${target}:${port} did not respond within ${PROBE_TIMEOUT_MS}ms; not confirmed` }));
    socket.once("error", (e) => done({ confirmed: false, method: "tcp-connect", observation: `${target}:${port} could not be reached (${e instanceof Error ? e.message : "error"}); not confirmed` }));
  });

// Resolve the reachable target of a finding: the site's domain for an outside-in (entityType "site")
// finding, or the host for a host-agent finding. Returns "" when the finding has no reachable target
// (then the gate denies a probe with "no target supplied", fail-closed).
export async function resolveTarget(orgId: string, insight: { entityType: string; entityId: string; sourceAgent: string; title: string }): Promise<{ target: string; port: number }> {
  let target = "";
  if (insight.entityType === "site") {
    const site = await prisma.site.findFirst({ where: { id: insight.entityId, orgId }, include: { domain: true } });
    target = site?.domain?.name ?? "";
  } else if (insight.sourceAgent.startsWith("host-agent::")) {
    // host-agent::<capability>::<host>
    target = insight.sourceAgent.split("::")[2] ?? "";
  }
  // A port flagged in the finding title (for example "...:5432...") is used; otherwise default to
  // 443 (the reachable surface). The probe is connect-only regardless.
  const portMatch = /:(\d{2,5})\b/.exec(insight.title);
  const port = portMatch ? Math.min(65535, Math.max(1, parseInt(portMatch[1]!, 10))) : 443;
  return { target: target.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, ""), port };
}

export type ValidationResult =
  | { ran: false; decision: "DENIED"; reason: string }
  | { ran: true; decision: "ALLOWED"; confirmed: boolean; method: string; observation: string; authorizationId: string };

// Validate ONE finding through the gate. The boundary contract: consult canRunActiveTest FIRST, and
// probe ONLY on ALLOWED. environment is the target's environment (owned-staging-first: pass
// "staging" for owned assets). The prober is injectable (tests inject a deterministic, asserted
// non-destructive prober); the default is a connect-only reachability probe.
export async function validateFinding(orgId: string, insightId: string, input: { environment: string; prober?: SafeProber; actorId?: string | null; now?: Date }): Promise<ValidationResult> {
  const now = input.now ?? new Date();
  const insight = await prisma.insight.findFirst({ where: { id: insightId, orgId }, select: { id: true, title: true, sourceAgent: true, entityType: true, entityId: true, validationStatus: true, validatedAt: true } });
  if (!insight) {
    await recordAudit({ orgId, actorType: "system", actorId: input.actorId ?? null, action: "active-test.probe.skipped", entityType: "active-test-probe", entityId: insightId, after: { reason: "finding not found", decision: "DENIED" } });
    return { ran: false, decision: "DENIED", reason: "finding not found" };
  }

  const { target, port } = await resolveTarget(orgId, insight);

  // 1) GATE FIRST: the only path to action. The gate audits its own decision.
  const decision = await canRunActiveTest(orgId, { target, testType: SAFE_VALIDATION_TEST_TYPE, environment: input.environment }, { now, actorId: input.actorId });
  if (!decision.allowed) {
    await recordAudit({ orgId, actorType: "system", actorId: input.actorId ?? null, action: "active-test.probe.skipped", entityType: "active-test-probe", entityId: insight.id, after: { decision: "DENIED", target, testType: SAFE_VALIDATION_TEST_TYPE, environment: input.environment, reason: decision.reason } });
    return { ran: false, decision: "DENIED", reason: decision.reason };
  }

  // 2) The kill-switch halts instantly, even between the gate decision and the probe.
  if (await isKillSwitchTripped(orgId)) {
    await recordAudit({ orgId, actorType: "system", actorId: input.actorId ?? null, action: "active-test.probe.aborted", entityType: "active-test-probe", entityId: insight.id, after: { decision: "ABORTED", target, reason: "the global kill-switch tripped before the probe ran" } });
    return { ran: false, decision: "DENIED", reason: "the global kill-switch tripped before the probe ran" };
  }

  // 3) Gentle and rate-limited.
  const wait = lastProbeAt + PROBE_MIN_INTERVAL_MS - Date.now();
  if (wait > 0) await new Promise((r) => setTimeout(r, wait));
  lastProbeAt = Date.now();

  // 4) The non-destructive probe (connect-only by default; injectable for owned-staging proof).
  const prober = input.prober ?? defaultSafeProber;
  const outcome = await prober({ target, port, insight });

  await recordAudit({ orgId, actorType: "automation", actorId: input.actorId ?? null, action: "active-test.probe.ran", entityType: "active-test-probe", entityId: insight.id, after: { decision: "ALLOWED", target, port, testType: SAFE_VALIDATION_TEST_TYPE, probeMethod: outcome.method, confirmed: outcome.confirmed, authorizationId: decision.authorizationId } });

  if (outcome.confirmed) {
    // Confirmed live: the finding gains the actively-validated status, with the probe as proof.
    // Honest freshness: validatedAt is the FIRST proof and never moves on a re-run (so the assurance
    // ledger's "first validated" stays truthful); reValidatedAt is the recency, stamped on EVERY gated
    // re-confirm. A finding already proven keeps its original validatedAt and only refreshes recency.
    const wasProven = insight.validationStatus === "confirmed_live" && insight.validatedAt != null;
    const evidence = { probeType: SAFE_VALIDATION_TEST_TYPE, method: outcome.method, observation: outcome.observation, target, port, authorizationId: decision.authorizationId, gateDecision: "ALLOWED", confirmedAt: now.toISOString(), reValidation: wasProven };
    await prisma.insight.update({ where: { id: insight.id }, data: { validationStatus: "confirmed_live", ...(wasProven ? {} : { validatedAt: now }), reValidatedAt: now, validationAttemptedAt: now, validationEvidence: evidence } });
    await recordAudit({ orgId, actorType: "automation", actorId: input.actorId ?? null, action: wasProven ? "active-test.finding.revalidated" : "active-test.finding.validated", entityType: "insight", entityId: insight.id, after: { validationStatus: "confirmed_live", method: outcome.method, observation: outcome.observation, authorizationId: decision.authorizationId, reValidatedAt: now.toISOString() } });
  } else {
    // Not confirmed: it stays DETECTED-but-unvalidated. We record the honest attempt; never a
    // fabricated confirmation. A prior "confirmed_live" is NOT cleared by a later inconclusive probe
    // (the earlier confirmation stands until the finding itself resolves).
    await prisma.insight.update({ where: { id: insight.id }, data: { validationAttemptedAt: now, validationEvidence: { probeType: SAFE_VALIDATION_TEST_TYPE, method: outcome.method, observation: outcome.observation, target, port, attemptedAt: now.toISOString(), confirmed: false } } });
    await recordAudit({ orgId, actorType: "automation", actorId: input.actorId ?? null, action: "active-test.probe.unconfirmed", entityType: "insight", entityId: insight.id, after: { observation: outcome.observation, method: outcome.method } });
  }

  return { ran: true, decision: "ALLOWED", confirmed: outcome.confirmed, method: outcome.method, observation: outcome.observation, authorizationId: decision.authorizationId };
}

// ---- Argus prioritization (reasons, never probes) ---------------------------------------------

export type ValidationCandidate = { id: string; title: string; severity: string; sourceAgent: string; reason: string };

// The findings worth validating, RANKED (highest-severity, security, reachable, not yet confirmed
// live first). Argus uses this to PRIORITIZE which findings to put through the gated engine; it does
// NOT probe (no network, no gate call, no status change). The execution boundary alone probes.
export async function findingsWorthValidating(orgId: string, scope: ActiveScope, limit = 20): Promise<ValidationCandidate[]> {
  const open: ("open" | "acknowledged")[] = ["open", "acknowledged"];
  const where = scope.kind === "client"
    ? { orgId, status: { in: open }, OR: [{ entityType: "client", entityId: scope.clientId }, { entityType: "site", entityId: { in: (await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } })).map((s) => s.id) } }] }
    : { orgId, status: { in: open } };
  const rows = await prisma.insight.findMany({ where, select: { id: true, title: true, severity: true, sourceAgent: true, entityType: true, recommendation: true, validationStatus: true } });
  const order = ["critical", "high", "medium", "low", "info"];
  return rows
    .filter((r) => isSecurityFinding(r) && r.validationStatus !== "confirmed_live" && (r.entityType === "site" || r.sourceAgent.startsWith("host-agent::")))
    .sort((a, b) => order.indexOf(a.severity) - order.indexOf(b.severity))
    .slice(0, limit)
    .map((r) => ({ id: r.id, title: r.title, severity: r.severity, sourceAgent: capabilityOfSource(r.sourceAgent), reason: `a ${r.severity}-severity ${r.entityType === "site" ? "outside-in" : "host"} finding with a reachable target, not yet confirmed live` }));
}

// The recent safe-validation probe runs (and their gate decisions) for the control surface.
export async function validationRunsForOrg(orgId: string, limit = 30) {
  return prisma.auditEvent.findMany({
    where: { orgId, action: { in: ["active-test.probe.ran", "active-test.probe.skipped", "active-test.probe.aborted", "active-test.finding.validated", "active-test.probe.unconfirmed"] } },
    orderBy: { createdAt: "desc" },
    take: limit,
    select: { id: true, action: true, actorType: true, entityId: true, after: true, createdAt: true },
  });
}
