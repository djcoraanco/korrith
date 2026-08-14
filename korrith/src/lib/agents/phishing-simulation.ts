import { createHash } from "node:crypto";

import { prisma } from "@/lib/prisma";
import { recordAudit } from "@/lib/audit";
import type { ActiveScope } from "@/lib/profile";
import { canRunActiveTest } from "@/lib/agents/active-testing";

/*
 * Authorized phishing AWARENESS simulation. The ONLY capability that targets real people, so it is
 * built consent-first and safe-by-construction. It MEASURES awareness and DELIVERS training; it NEVER
 * harvests credentials.
 *
 * THE LINE (load-bearing honesty):
 *   - CONSENT-FIRST + AUTHORIZATION-GATED: a send runs ONLY against an explicitly authorized recipient
 *     scope under a signed per-engagement authorization (the governor gate, canRunActiveTest for
 *     testType "phishing-simulation") AND a recorded consent that an awareness program exists. DENIED
 *     without BOTH. Owned staff first; a client engagement requires the client's signed authorization.
 *   - SECRET-NEVER-READ: the simulated email leads to a clearly-educational training page. A value a
 *     person types into the training form is DISCARDED UNREAD: it is never parsed, read, fingerprinted,
 *     logged, or stored. The recorder takes no submitted value at all; only an aggregate count moves.
 *   - GOVERNED: every send routes through the autonomic safety governor (caps on volume, the
 *     kill-switch via the gate, and an anomaly-halt) and writes to the audit and a tamper-evident
 *     forensic custody chain.
 *   - PII-MINIMIZED: reporting is aggregate (delivered / opened / clicked / form-submitted /
 *     training-completed counts and rates). No named individual is targeted or shamed in any output.
 *   - PROPOSE-ONLY + HONEST-UNAVAILABLE: nothing sends without the signed authorization and consent,
 *     and the capability is honest-unavailable until a sender is configured. No offensive primitive
 *     beyond a benign training redirect; it moves no posture score.
 */

export const PHISHING_TEST_TYPE = "phishing-simulation";

// The awareness-program consent wording the operator/client acknowledges, content-hashed to the exact
// text so the recorded consent is verifiable. Bump the version when the wording changes.
export const AWARENESS_CONSENT = {
  version: "awareness-consent-2026-06-1",
  text: "I confirm an authorized security-awareness training program exists for the defined recipient scope, that the recipients are covered by it, and that this simulation measures awareness and delivers training only. It does not capture, read, or store any credential a person types: a submitted value is discarded unread. Reporting is aggregate, with no named individual.",
};
function sha256(s: string): string {
  return createHash("sha256").update(s).digest("hex");
}
export function awarenessConsentHash(): string {
  return sha256(AWARENESS_CONSENT.text);
}

// Volume cap: the most recipients a single simulation may target (a rate/volume ceiling so a send can
// never blast an unbounded audience). Read from the environment; a safe default.
const DEFAULT_MAX_RECIPIENTS = 2000;
export function phishingMaxRecipients(): number {
  const n = Number(process.env.PHISHING_MAX_RECIPIENTS);
  return Number.isFinite(n) && n > 0 ? n : DEFAULT_MAX_RECIPIENTS;
}

// Honest-unavailable until a sender is configured. A test injects a benign sender (which implies a
// sender is wired); production reads the environment and is unavailable until then.
export function phishingSenderConfigured(): boolean {
  return process.env.PHISHING_SENDER_CONFIGURED === "1" || process.env.PHISHING_SENDER_CONFIGURED === "true";
}
export function phishingAvailability(): { state: "available" | "unavailable"; reason: string } {
  return phishingSenderConfigured()
    ? { state: "available", reason: "a phishing-simulation sender is configured" }
    : { state: "unavailable", reason: "no phishing-simulation sender is configured; the capability is honest-unavailable until a sender is wired" };
}

// A benign sender: it delivers the educational training email to the recipient scope and returns how
// many were delivered. It performs no credential capture. Injectable; the default is honest-unavailable.
export type PhishingSender = (input: { recipientScope: string; recipientCount: number; simulationId: string }) => Promise<{ delivered: number }>;

// ---- The tamper-evident forensic custody chain ------------------------------------------------

// Append one event to a simulation's custody chain. The content hash carries the event type and the
// aggregate count ONLY (never a submitted value, never PII); the chain hash links it to the prior
// event, so the custody record is tamper-evident.
async function appendCustody(orgId: string, simulationId: string, eventType: string, aggregateCount: number, prevHead: string | null, prevCount: number, now: Date): Promise<string> {
  const seq = prevCount + 1;
  const contentHash = sha256(`${seq}|${eventType}|${aggregateCount}|${now.toISOString()}`);
  const chainHash = sha256(`${prevHead ?? ""}|${contentHash}`);
  await prisma.phishingCustodyEvent.create({ data: { orgId, simulationId, seq, eventType, contentHash, chainHash } });
  return chainHash;
}

// Recompute the custody chain and report whether it is intact (no event altered). Mirrors the assurance
// chain: it recomputes each link from the stored content hashes and finds the first divergence.
export async function verifyPhishingCustody(orgId: string, simulationId: string): Promise<{ intact: boolean; brokenAtSeq: number | null; eventCount: number; head: string | null }> {
  const events = await prisma.phishingCustodyEvent.findMany({ where: { orgId, simulationId }, orderBy: { seq: "asc" }, select: { seq: true, contentHash: true, chainHash: true } });
  let prev = "";
  for (const e of events) {
    const expected = sha256(`${prev}|${e.contentHash}`);
    if (expected !== e.chainHash) return { intact: false, brokenAtSeq: e.seq, eventCount: events.length, head: events.length ? events[events.length - 1].chainHash : null };
    prev = e.chainHash;
  }
  const sim = await prisma.phishingSimulation.findFirst({ where: { id: simulationId, orgId }, select: { custodyHead: true } });
  const head = events.length ? events[events.length - 1].chainHash : null;
  if ((sim?.custodyHead ?? null) !== head) return { intact: false, brokenAtSeq: null, eventCount: events.length, head };
  return { intact: true, brokenAtSeq: null, eventCount: events.length, head };
}

async function recordCustody(orgId: string, simulationId: string, eventType: string, aggregateCount: number, now: Date): Promise<void> {
  const sim = await prisma.phishingSimulation.findFirst({ where: { id: simulationId, orgId }, select: { custodyHead: true, custodyCount: true } });
  if (!sim) return;
  const head = await appendCustody(orgId, simulationId, eventType, aggregateCount, sim.custodyHead, sim.custodyCount, now);
  await prisma.phishingSimulation.update({ where: { id: simulationId }, data: { custodyHead: head, custodyCount: sim.custodyCount + 1 } });
}

// ---- Configure (record consent; sends nothing) ------------------------------------------------

export type ConfigureInput = {
  recipientScope: string; // the recipient email domain (e.g. "staff.example"); never named individuals
  recipientCount: number; // aggregate count of the authorized recipient scope
  authorizationId?: string | null;
  // The recorded consent that an awareness program exists. Recorded only when consentAck is true.
  consentAck: boolean;
  consentBy?: string; // name / title only
};

// Configure a phishing awareness simulation. Records the awareness-program consent (content-hashed) when
// acknowledged. Sends nothing: configuration is propose-only. Owned staff (estate scope) or a client
// engagement (client scope -> clientId).
export async function configurePhishingSimulation(orgId: string, scope: ActiveScope, input: ConfigureInput, opts: { now?: Date; actorId?: string | null } = {}): Promise<{ id: string }> {
  const now = opts.now ?? new Date();
  const clientId = scope.kind === "client" ? scope.clientId : null;
  const consent = input.consentAck
    ? { awarenessConsentBy: input.consentBy ?? null, awarenessConsentVersion: AWARENESS_CONSENT.version, awarenessConsentHash: awarenessConsentHash(), awarenessConsentAt: now }
    : {};
  const sim = await prisma.phishingSimulation.create({
    data: { orgId, clientId, authorizationId: input.authorizationId ?? null, recipientScope: input.recipientScope.trim().toLowerCase(), recipientCount: Math.max(0, Math.floor(input.recipientCount)), status: "configured", ...consent },
  });
  await recordAudit({ orgId, actorType: "user", actorId: opts.actorId ?? null, action: "phishing.configured", entityType: "phishing-simulation", entityId: sim.id, after: { recipientScope: sim.recipientScope, recipientCount: sim.recipientCount, consentRecorded: input.consentAck === true, clientId } });
  return { id: sim.id };
}

// ---- Send (gated, consent-first, volume-capped) -----------------------------------------------

export type SendResult =
  | { ran: false; status: "unavailable" | "denied" | "halted" | "capped" | "not-found"; reason: string }
  | { ran: true; status: "sent"; delivered: number; authorizationId: string };

// Send the awareness simulation. DENIED unless ALL hold: a sender is configured; the simulation has a
// recorded awareness consent; the recipient count is within the volume cap; and the governor gate
// allows the send for the recipient scope (an active, armed authorization covers it, the kill-switch is
// not tripped). It sends a benign training redirect only and records aggregate metrics, the audit, and
// the forensic custody chain. The sender is injectable (a test injects a benign sender).
export async function sendPhishingSimulation(orgId: string, simulationId: string, opts: { environment?: string; now?: Date; sender?: PhishingSender; actorId?: string | null } = {}): Promise<SendResult> {
  const now = opts.now ?? new Date();
  const environment = opts.environment ?? "staging";
  const sim = await prisma.phishingSimulation.findFirst({ where: { id: simulationId, orgId } });
  if (!sim) return { ran: false, status: "not-found", reason: "phishing simulation not found" };

  const deny = async (status: "unavailable" | "denied" | "halted" | "capped", reason: string): Promise<SendResult> => {
    await recordAudit({ orgId, actorType: "system", actorId: opts.actorId ?? null, action: "phishing.send.denied", entityType: "phishing-simulation", entityId: sim.id, after: { status, reason } });
    return { ran: false, status, reason };
  };

  // 0) Honest-unavailable until a sender is configured (an injected sender implies one is wired).
  const configured = opts.sender ? true : phishingSenderConfigured();
  if (!configured) return deny("unavailable", "no phishing-simulation sender is configured; the capability is honest-unavailable until a sender is wired");

  // 1) Anomaly-halt: a halted simulation sends nothing.
  if (sim.status === "halted") return deny("halted", "the simulation is halted; no send");

  // 2) CONSENT-FIRST: a recorded awareness-program consent is required, even with an authorization.
  if (!sim.awarenessConsentHash || !sim.awarenessConsentAt) return deny("denied", "no recorded consent that an awareness program exists; the simulation is denied (consent-first)");

  // 3) Volume cap: never blast more than the cap.
  const cap = phishingMaxRecipients();
  if (sim.recipientCount > cap) return deny("capped", `the recipient count (${sim.recipientCount}) exceeds the volume cap (${cap}); batch the engagement under the cap`);

  // 4) The governor gate: a signed, active, ARMED authorization must cover the recipient scope for the
  //    phishing-simulation test type, and the kill-switch must not be tripped. The gate audits itself.
  const decision = await canRunActiveTest(orgId, { target: sim.recipientScope, testType: PHISHING_TEST_TYPE, environment }, { now, actorId: opts.actorId });
  if (!decision.allowed) return deny("denied", decision.reason);

  // 5) ALLOWED: send the benign training email only. NO credential capture.
  const sender = opts.sender ?? (async () => ({ delivered: 0 }));
  const outcome = await sender({ recipientScope: sim.recipientScope, recipientCount: sim.recipientCount, simulationId: sim.id });
  const delivered = Math.max(0, Math.min(sim.recipientCount, Math.floor(outcome.delivered)));
  await prisma.phishingSimulation.update({ where: { id: sim.id }, data: { status: "sent", sentCount: sim.recipientCount, deliveredCount: delivered } });
  await recordCustody(orgId, sim.id, "sent", delivered, now);
  await recordAudit({ orgId, actorType: "automation", actorId: opts.actorId ?? null, action: "phishing.sent", entityType: "phishing-simulation", entityId: sim.id, after: { recipientScope: sim.recipientScope, delivered, authorizationId: decision.authorizationId } });
  return { ran: true, status: "sent", delivered, authorizationId: decision.authorizationId };
}

// ---- Aggregate metric events (opened / clicked / training-completed) --------------------------

export type PhishingMetric = "opened" | "clicked" | "training-completed";

// Record one aggregate training event. No named individual, no PII: only an aggregate count moves, and
// the custody chain carries the event type and the new count only.
export async function recordPhishingEvent(orgId: string, simulationId: string, metric: PhishingMetric, opts: { now?: Date } = {}): Promise<void> {
  const now = opts.now ?? new Date();
  let count = 0;
  if (metric === "opened") {
    count = (await prisma.phishingSimulation.update({ where: { id: simulationId }, data: { openedCount: { increment: 1 } }, select: { openedCount: true } })).openedCount;
  } else if (metric === "clicked") {
    count = (await prisma.phishingSimulation.update({ where: { id: simulationId }, data: { clickedCount: { increment: 1 } }, select: { clickedCount: true } })).clickedCount;
  } else {
    count = (await prisma.phishingSimulation.update({ where: { id: simulationId }, data: { trainingCompletedCount: { increment: 1 } }, select: { trainingCompletedCount: true } })).trainingCompletedCount;
  }
  await recordCustody(orgId, simulationId, metric, count, now);
}

// The training-form submission handler. SECRET-NEVER-READ: the value a person typed is DISCARDED
// UNREAD. The raw submitted body is accepted only so the caller can hand it over to be dropped; it is
// never parsed, read, fingerprinted, logged, or stored. Only an aggregate count moves.
export async function handlePhishingFormSubmission(orgId: string, simulationId: string, _submittedDiscardedUnread?: unknown, opts: { now?: Date } = {}): Promise<void> {
  // Discard the submitted value UNREAD. We do not read, parse, fingerprint, log, or store it.
  void _submittedDiscardedUnread;
  const now = opts.now ?? new Date();
  const sim = await prisma.phishingSimulation.update({ where: { id: simulationId }, data: { formSubmittedCount: { increment: 1 } }, select: { formSubmittedCount: true } });
  await recordCustody(orgId, simulationId, "form-submitted", sim.formSubmittedCount, now);
}

// ---- Anomaly-halt --------------------------------------------------------------------------------

// Halt a simulation (an anomaly, or an operator stop). After a halt, sends are denied. Recorded on the
// custody chain.
export async function haltPhishingSimulation(orgId: string, simulationId: string, reason: string, opts: { now?: Date; actorId?: string | null } = {}): Promise<void> {
  const now = opts.now ?? new Date();
  await prisma.phishingSimulation.update({ where: { id: simulationId }, data: { status: "halted" } });
  await recordCustody(orgId, simulationId, "halted", 0, now);
  await recordAudit({ orgId, actorType: "system", actorId: opts.actorId ?? null, action: "phishing.halted", entityType: "phishing-simulation", entityId: simulationId, after: { reason } });
}

// ---- Aggregate, PII-minimized report -----------------------------------------------------------

export type PhishingReportRow = {
  simulationId: string;
  recipientScope: string;
  status: string;
  recipientCount: number;
  sent: number;
  delivered: number;
  opened: number;
  clicked: number;
  formSubmitted: number;
  trainingCompleted: number;
  clickRate: number; // clicked / delivered
  submitRate: number; // formSubmitted / delivered
  trainingCompletionRate: number; // trainingCompleted / clicked
};

const rate = (num: number, den: number): number => (den > 0 ? Math.round((num / den) * 1000) / 1000 : 0);

// The aggregate awareness report for a scope. Aggregate counts and rates only: NO named individual is
// targeted or shamed. Read-only; moves no score.
export async function phishingSimulationReport(orgId: string, scope: ActiveScope): Promise<PhishingReportRow[]> {
  const where = scope.kind === "client" ? { orgId, clientId: scope.clientId } : { orgId };
  const sims = await prisma.phishingSimulation.findMany({ where, orderBy: { createdAt: "desc" } });
  return sims.map((s) => ({
    simulationId: s.id,
    recipientScope: s.recipientScope,
    status: s.status,
    recipientCount: s.recipientCount,
    sent: s.sentCount,
    delivered: s.deliveredCount,
    opened: s.openedCount,
    clicked: s.clickedCount,
    formSubmitted: s.formSubmittedCount,
    trainingCompleted: s.trainingCompletedCount,
    clickRate: rate(s.clickedCount, s.deliveredCount),
    submitRate: rate(s.formSubmittedCount, s.deliveredCount),
    trainingCompletionRate: rate(s.trainingCompletedCount, s.clickedCount),
  }));
}
