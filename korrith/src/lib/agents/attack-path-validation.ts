import type { Prisma, Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordAudit } from "@/lib/audit";
import type { ActiveScope } from "@/lib/profile";
import { earnSeverity } from "@/lib/argus/evidence-invariant";
import { canRunActiveTest, isKillSwitchTripped } from "@/lib/agents/active-testing";
import { validateFinding, resolveTarget, type SafeProber } from "@/lib/agents/safe-validation";
import { validateCredentials, type CredentialAttempter, type AccessChecker, type CredentialCandidate, type AccessCheckCandidate } from "@/lib/agents/credential-validation";
import { correlateAttackPaths } from "@/lib/exposure-graph";
import { insightsForClient } from "@/lib/insights";
import { isSecurityFinding } from "@/lib/cyber";

/*
 * Layer 3 Phase 4: Attack-Path Validation. Argus takes the exposures ALREADY CONFIRMED across Layers
 * 1 to 3 and actively verifies that a multi-step path between them is genuinely traversable end to
 * end, the way an attacker pivots. THIS PHASE ADDS NO NEW RAW OFFENSIVE CAPABILITY: it COMPOSES the
 * already-gated Phase 2 (reachability) and Phase 3 (credential and access) validators into a chain,
 * each hop still individually gated. It never bypasses them and invents no new ungated offense.
 *
 * Safety is the feature. Every hop calls canRunActiveTest FIRST (testType "attack-path-validation")
 * and proceeds ONLY on ALLOWED; then it DELEGATES the actual hop to the existing gated validator for
 * that hop type, which gates AGAIN on its own test type, so a hop the underlying validator would
 * refuse can never be validated here. The kill-switch is re-checked between every hop and aborts the
 * walk instantly. The SCOPE BOUNDARY is a hard stop: if a hop would target an asset not covered by a
 * current signed authorization, the gate denies and the path STOPS there and never crosses it,
 * chaining can never reach an unauthorized target. Path depth and breadth are bounded.
 *
 * Honest states: a path is "confirmed_traversable" only when EVERY hop was actually validated; if a
 * hop is unconfirmable the path is "partial" and if a hop is denied (scope boundary or an underlying
 * refusal) the path is "blocked", each recording exactly how far it got, never falsely confirmed.
 * Grounding: every hop traces to a real, already-confirmed finding (derivedFrom). The Phase 3 secret
 * discipline carries forward: no plaintext secret ever appears in path evidence or audit.
 */

export const ATTACK_PATH_TEST_TYPE = "attack-path-validation";
export const ATTACK_PATH_FINDING_SOURCE = "attack-path-validation";

// Bounded to prevent a runaway walk: a path is at most this many hops deep, and Argus proposes at
// most this many candidate paths (breadth). A longer candidate is refused, never silently truncated.
export const MAX_PATH_DEPTH = 8;
export const MAX_PATHS_PROPOSED = 12;

export type HopType = "reachability" | "credential-access";
// A hop classifies to the validator that confirms it: a reachable surface/service/host hop is a
// Phase 2 reachability probe; a privilege/data/credential hop is a Phase 3 credential/access test.
export function hopTypeFor(f: { title: string; recommendation: string | null; sourceAgent: string }): HopType {
  if (f.sourceAgent === "credential-validation") return "credential-access";
  const t = `${f.title} ${f.recommendation ?? ""}`.toLowerCase();
  if (/no mfa|mfa not (enforced|enabled)|without mfa|privileged account|admin (account|without)|credential|password|reused|default cred|weak cred|login|sign[\s-]?in|access control|unauthorized|broken access/.test(t)) return "credential-access";
  return "reachability";
}

const SEV_ORDER: Severity[] = ["info", "low", "medium", "high", "critical"];
function maxSev(a: Severity, b: Severity): Severity {
  return SEV_ORDER.indexOf(a) >= SEV_ORDER.indexOf(b) ? a : b;
}

export type HopResult = {
  index: number;
  findingId: string;
  target: string;
  hopType: HopType;
  testType: string;
  decision: "ALLOWED" | "DENIED";
  outcome: "validated" | "unconfirmed" | "denied" | "aborted";
  reason: string;
};

export type PathStatus = "confirmed_traversable" | "partial" | "blocked" | "aborted";

export type AttackPathResult =
  | { ran: false; status: "blocked" | "aborted"; reason: string; reachedHops: number; hops: HopResult[]; findingId: string | null }
  | { ran: true; status: PathStatus; reachedHops: number; totalHops: number; hops: HopResult[]; endTarget: string; findingId: string | null };

export type AttackPathInput = {
  // The ordered candidate path Argus proposed: confirmed findings that plausibly chain, hop by hop.
  findingIds: string[];
  environment: string;
  // Injectable boundaries, threaded straight to the underlying gated validators (tests inject
  // deterministic, asserted ones; production uses the validators' non-destructive defaults).
  prober?: SafeProber;
  attempter?: CredentialAttempter;
  accessChecker?: AccessChecker;
  // Credential material for any credential-access hop (per the Phase 3 contract; never persisted in
  // plaintext, only fingerprinted by the underlying validator).
  credentialCandidates?: CredentialCandidate[];
  accessChecks?: AccessCheckCandidate[];
  actorId?: string | null;
  now?: Date;
};

// Upsert the single grounded finding for a CONFIRMED traversable path, on the END finding's entity
// so it is scoped and client-boundary-safe. derivedFrom carries every hop's real confirmed finding
// (grounding). No secret ever appears here.
async function upsertPathFinding(orgId: string, endEntity: { entityType: string; entityId: string }, spec: { title: string; severity: Severity; recommendation: string; evidence: Prisma.InputJsonObject; derivedFrom: string[] }, now: Date): Promise<string> {
  const open: ("open" | "acknowledged")[] = ["open", "acknowledged"];
  const existing = await prisma.insight.findFirst({ where: { orgId, sourceAgent: ATTACK_PATH_FINDING_SOURCE, entityType: endEntity.entityType, entityId: endEntity.entityId, title: spec.title, status: { in: open } }, select: { id: true } });
  if (existing) {
    await prisma.insight.update({ where: { id: existing.id }, data: { severity: earnSeverity(spec.severity, "proven"), recommendation: spec.recommendation, derivedFrom: spec.derivedFrom, validationStatus: "confirmed_live", validatedAt: now, validationAttemptedAt: now, validationEvidence: spec.evidence } });
    return existing.id;
  }
  const created = await prisma.insight.create({
    data: { orgId, title: spec.title, severity: earnSeverity(spec.severity, "proven"), status: "open", sourceAgent: ATTACK_PATH_FINDING_SOURCE, entityType: endEntity.entityType, entityId: endEntity.entityId, recommendation: spec.recommendation, derivedFrom: spec.derivedFrom, validationStatus: "confirmed_live", validatedAt: now, validationAttemptedAt: now, validationEvidence: spec.evidence },
    select: { id: true },
  });
  return created.id;
}

// Validate ONE candidate path through the gate, hop by hop. The boundary contract: for EACH hop,
// consult canRunActiveTest (testType "attack-path-validation") FIRST and proceed only on ALLOWED,
// re-check the kill-switch, then DELEGATE to the underlying gated validator. Stops dead at the scope
// boundary (a denied hop) and records exactly how far it got. Never falsely confirms.
export async function validateAttackPath(orgId: string, input: AttackPathInput): Promise<AttackPathResult> {
  const now = input.now ?? new Date();
  const findingIds = input.findingIds ?? [];
  const audit = (action: string, after: Prisma.InputJsonObject) =>
    recordAudit({ orgId, actorType: "automation", actorId: input.actorId ?? null, action, entityType: "active-test-path", entityId: findingIds[0] ?? "unknown", after });

  if (findingIds.length < 2) {
    await audit("active-test.path.skipped", { reason: "a candidate path needs at least two confirmed hops", hops: findingIds.length });
    return { ran: false, status: "blocked", reason: "a candidate path needs at least two confirmed hops", reachedHops: 0, hops: [], findingId: null };
  }
  if (findingIds.length > MAX_PATH_DEPTH) {
    await audit("active-test.path.skipped", { reason: `candidate path exceeds the maximum depth of ${MAX_PATH_DEPTH} hops`, hops: findingIds.length });
    return { ran: false, status: "blocked", reason: `candidate path exceeds the maximum depth of ${MAX_PATH_DEPTH} hops`, reachedHops: 0, hops: [], findingId: null };
  }

  const hops: HopResult[] = [];
  let reachedHops = 0;
  let endTarget = "";
  let endEntity: { entityType: string; entityId: string } | null = null;
  const derived: string[] = [];

  for (let i = 0; i < findingIds.length; i++) {
    const fid = findingIds[i]!;
    const insight = await prisma.insight.findFirst({ where: { id: fid, orgId }, select: { id: true, title: true, recommendation: true, sourceAgent: true, entityType: true, entityId: true, severity: true, validationStatus: true } });
    if (!insight) {
      hops.push({ index: i, findingId: fid, target: "", hopType: "reachability", testType: ATTACK_PATH_TEST_TYPE, decision: "DENIED", outcome: "denied", reason: "hop finding not found" });
      await audit("active-test.path.blocked", { hopIndex: i, reason: "hop finding not found", reachedHops });
      return { ran: reachedHops > 0, status: "blocked", reason: "hop finding not found", reachedHops, totalHops: findingIds.length, hops, endTarget, findingId: null } as AttackPathResult;
    }
    // Grounding: a candidate hop must be an ALREADY-CONFIRMED exposure (Argus proposes only over
    // confirmed findings). An unconfirmed hop is not a real foothold to pivot from.
    if (insight.validationStatus !== "confirmed_live") {
      hops.push({ index: i, findingId: fid, target: "", hopType: hopTypeFor(insight), testType: ATTACK_PATH_TEST_TYPE, decision: "DENIED", outcome: "denied", reason: "hop is not an already-confirmed exposure" });
      await audit("active-test.path.blocked", { hopIndex: i, reason: "hop is not an already-confirmed exposure", reachedHops });
      return { ran: reachedHops > 0, status: "blocked", reason: "hop is not an already-confirmed exposure", reachedHops, totalHops: findingIds.length, hops, endTarget, findingId: null } as AttackPathResult;
    }

    const { target } = await resolveTarget(orgId, insight);
    const hopType = hopTypeFor(insight);

    // 1) The kill-switch aborts the walk instantly, between or during hops.
    if (await isKillSwitchTripped(orgId)) {
      hops.push({ index: i, findingId: fid, target, hopType, testType: ATTACK_PATH_TEST_TYPE, decision: "DENIED", outcome: "aborted", reason: "the global kill-switch tripped mid-path" });
      await audit("active-test.path.aborted", { hopIndex: i, target, reason: "the global kill-switch tripped mid-path", reachedHops });
      return { ran: false, status: "aborted", reason: "the global kill-switch tripped mid-path", reachedHops, hops, findingId: null };
    }

    // 2) GATE FIRST at the PATH level (testType "attack-path-validation"). This is the scope
    //    boundary: a hop whose target is not covered by a current signed authorization DENIES, and
    //    the path STOPS here and never crosses it. The underlying validator is never reached.
    const decision = await canRunActiveTest(orgId, { target, testType: ATTACK_PATH_TEST_TYPE, environment: input.environment }, { now, actorId: input.actorId });
    if (!decision.allowed) {
      hops.push({ index: i, findingId: fid, target, hopType, testType: ATTACK_PATH_TEST_TYPE, decision: "DENIED", outcome: "denied", reason: decision.reason });
      await audit("active-test.path.blocked", { hopIndex: i, target, hopType, reason: decision.reason, reachedHops, scopeBoundary: true });
      return { ran: reachedHops > 0, status: "blocked", reason: `blocked at hop ${i + 1}: ${decision.reason}`, reachedHops, totalHops: findingIds.length, hops, endTarget, findingId: null } as AttackPathResult;
    }

    // 3) DELEGATE the hop to the existing gated validator (it gates AGAIN on its own test type; this
    //    engine cannot bypass it). Phase 2 for reachability, Phase 3 for credential/access.
    let confirmed = false;
    let underlyingRan = false;
    let reason = "";
    let underlyingTestType = "";
    if (hopType === "reachability") {
      underlyingTestType = "safe-validation";
      const r = await validateFinding(orgId, fid, { environment: input.environment, prober: input.prober, actorId: input.actorId, now });
      underlyingRan = r.ran;
      confirmed = r.ran && r.confirmed;
      reason = r.ran ? r.observation : r.reason;
    } else {
      underlyingTestType = "credential-validation";
      const r = await validateCredentials(orgId, fid, { environment: input.environment, candidates: input.credentialCandidates, accessChecks: input.accessChecks, attempter: input.attempter, accessChecker: input.accessChecker, actorId: input.actorId, now });
      underlyingRan = r.ran;
      confirmed = r.ran && (r.credentialConfirmed || r.accessBypassConfirmed);
      reason = r.ran ? (confirmed ? "credential or access confirmed" : "no credential accepted and no access bypassed") : r.reason;
    }

    if (!underlyingRan) {
      // The underlying gated validator REFUSED this hop (its own gate denied). The engine cannot
      // validate a hop its validator would refuse: the path is blocked here.
      hops.push({ index: i, findingId: fid, target, hopType, testType: underlyingTestType, decision: "DENIED", outcome: "denied", reason });
      await audit("active-test.path.blocked", { hopIndex: i, target, hopType, testType: underlyingTestType, reason, reachedHops });
      return { ran: reachedHops > 0, status: "blocked", reason: `blocked at hop ${i + 1}: ${reason}`, reachedHops, totalHops: findingIds.length, hops, endTarget, findingId: null } as AttackPathResult;
    }
    if (!confirmed) {
      // The validator ran but could not confirm this hop: the path is PARTIAL (it got this far),
      // never falsely confirmed.
      hops.push({ index: i, findingId: fid, target, hopType, testType: underlyingTestType, decision: "ALLOWED", outcome: "unconfirmed", reason });
      await audit("active-test.path.partial", { hopIndex: i, target, hopType, testType: underlyingTestType, reason, reachedHops });
      return { ran: true, status: "partial", reachedHops, totalHops: findingIds.length, hops, endTarget, findingId: null };
    }

    // Hop validated. Record it and advance.
    hops.push({ index: i, findingId: fid, target, hopType, testType: underlyingTestType, decision: "ALLOWED", outcome: "validated", reason });
    await audit("active-test.path.hop", { hopIndex: i, target, hopType, testType: underlyingTestType, decision: "ALLOWED", outcome: "validated", authorizationId: decision.authorizationId });
    reachedHops++;
    endTarget = target;
    endEntity = { entityType: insight.entityType, entityId: insight.entityId };
    derived.push(fid);
  }

  // Every hop validated: the path is genuinely traversable end to end. One grounded, critical
  // finding quantifies the proven reachability. No secret appears in the evidence.
  const endFinding = await prisma.insight.findFirst({ where: { id: findingIds[findingIds.length - 1]!, orgId }, select: { severity: true, title: true } });
  const severity: Severity = maxSev(endFinding?.severity ?? "high", "high");
  const title = `A confirmed attack path reaches ${endTarget} via ${reachedHops} validated hops`;
  const evidence: Prisma.InputJsonObject = {
    probeType: ATTACK_PATH_TEST_TYPE,
    status: "confirmed_traversable",
    reachedHops,
    totalHops: findingIds.length,
    endTarget,
    hops: hops.map((h) => ({ index: h.index, findingId: h.findingId, target: h.target, hopType: h.hopType, testType: h.testType, outcome: h.outcome })),
    confirmedAt: now.toISOString(),
    note: "every hop was individually gated and validated by its underlying Phase 2 or Phase 3 validator; no secret is stored here",
  };
  const findingId = await upsertPathFinding(orgId, endEntity!, {
    title,
    severity: maxSev(severity, "critical"),
    recommendation: "This multi-step attack path was actively confirmed traversable end to end on an authorized target. Break the cheapest link: remediate any one hop (restrict the reachable service, rotate the accepted credential, or enforce the bypassed access control) to collapse the whole path, then re-validate. Each hop traces to its own confirmed finding.",
    evidence,
    derivedFrom: derived,
  }, now);

  await audit("active-test.path.confirmed", { findingId, endTarget, reachedHops, totalHops: findingIds.length, hopFindingIds: derived });
  return { ran: true, status: "confirmed_traversable", reachedHops, totalHops: findingIds.length, hops, endTarget, findingId };
}

// ---- Argus proposer (reasons over CONFIRMED exposures, walks nothing) --------------------------

export type CandidatePath = { id: string; title: string; findingIds: string[]; hopReasons: string[]; endTitle: string; severity: Severity };

// The candidate attack paths Argus PROPOSES, built ONLY over already-CONFIRMED (confirmed_live)
// exposures, bounded in breadth. Argus reasons about why each hop plausibly chains; it walks
// nothing (no gate call, no probe, no status change). Only the gated engine validates a path.
export async function proposeAttackPaths(orgId: string, scope: ActiveScope, limit = MAX_PATHS_PROPOSED): Promise<CandidatePath[]> {
  let findings: { id: string; title: string; recommendation: string | null; severity: Severity; sourceAgent: string; entityType: string; validationStatus: string | null }[];
  if (scope.kind === "client") {
    const sites = await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } });
    const rows = await insightsForClient(orgId, scope.clientId, sites.map((s) => s.id));
    findings = rows.map((f) => ({ id: f.id, title: f.title, recommendation: f.recommendation, severity: f.severity, sourceAgent: f.sourceAgent, entityType: f.entityType, validationStatus: f.validationStatus }));
  } else {
    findings = await prisma.insight.findMany({ where: { orgId, status: { in: ["open", "acknowledged"] } }, select: { id: true, title: true, recommendation: true, severity: true, sourceAgent: true, entityType: true, validationStatus: true } });
  }
  // Only CONFIRMED exposures are real footholds to chain. The engine itself re-checks this.
  const confirmed = findings.filter((f) => isSecurityFinding(f) && f.validationStatus === "confirmed_live" && f.sourceAgent !== ATTACK_PATH_FINDING_SOURCE);
  const { paths } = correlateAttackPaths(confirmed);
  return paths.slice(0, Math.min(limit, MAX_PATHS_PROPOSED)).map((p) => {
    const ids = p.findingIds.slice(0, MAX_PATH_DEPTH);
    const endTitle = confirmed.find((f) => f.id === ids[ids.length - 1])?.title ?? "the end target";
    return {
      id: p.id,
      title: p.title,
      findingIds: ids,
      hopReasons: p.steps,
      endTitle,
      severity: p.severity,
    };
  });
}

// The recent attack-path validation runs (and their per-hop gate decisions) for the control
// surface. NEVER a secret: these rows carry hop target, type, decision and outcome only.
export async function pathRunsForOrg(orgId: string, limit = 30) {
  return prisma.auditEvent.findMany({
    where: { orgId, action: { in: ["active-test.path.hop", "active-test.path.confirmed", "active-test.path.partial", "active-test.path.blocked", "active-test.path.aborted", "active-test.path.skipped"] } },
    orderBy: { createdAt: "desc" },
    take: limit,
    select: { id: true, action: true, actorType: true, entityId: true, after: true, createdAt: true },
  });
}
