import type { Prisma, Severity } from "@prisma/client";

import { prisma } from "@/lib/prisma";
import { recordAudit } from "@/lib/audit";
import type { ActiveScope } from "@/lib/profile";
import { earnSeverity } from "@/lib/argus/evidence-invariant";
import { canRunActiveTest, isKillSwitchTripped, ADVERSARY_EMULATION_TEST_TYPE } from "@/lib/agents/active-testing";
import { resolveTarget } from "@/lib/agents/safe-validation";
import { buildArgusContext, type ArgusContext, type ArgusFinding } from "@/lib/argus/context";
import { matchNewsToEstate } from "@/lib/agents/news-bridge";
import { correlateAttackPaths } from "@/lib/exposure-graph";

/*
 * Layer 3 Phase 5: Adversary Emulation. THE CAGE, NOT THE ANIMAL.
 *
 * Argus PLANS and SEQUENCES; a SEPARATE, established emulation engine EXECUTES, and ONLY inside the
 * authorization boundary. THIS MODULE CONTAINS NO OFFENSIVE CONTENT: no technique implementation, no
 * exploit, no payload, no how-to. The emulation primitive is supplied by an INJECTED provider (an
 * owned/licensed third-party adversary-emulation tool the operator integrates), exactly like the News
 * web_search provider. The repo's default provider is a benign no-op that performs nothing offensive;
 * tests inject a benign stub. What lives here is the GATE, the CONTAINMENT contract, the honest
 * status, the ATT&CK mapping for DEFENSIVE reporting, the cleanup, and the audit.
 *
 * The line is held hardest here. Every step: (1) canRunActiveTest("adversary-emulation") FIRST, which
 * is staging-only (refused on production even with production authorization) and requires a recorded
 * instability acknowledgment; (2) the kill-switch re-checked IMMEDIATELY before the step; (3) only
 * then is the technique REFERENCE (an ATT&CK id, never an implementation) handed to the injected
 * provider. Containment is enforced in code: the ONLY acceptable result is a harmless benign proof;
 * any destructive, persistent, exfiltrating, or lateral-beyond-scope result is REJECTED and stops the
 * plan; a step outside signed scope is denied and the provider is never invoked for it; any benign
 * marker placed is cleaned up. Honest status only: emulated_benign_proof, blocked, aborted, unproven,
 * never a false "compromised". Grounding: every step traces to a real confirmed exposure.
 */

export const EMULATION_FINDING_SOURCE = "adversary-emulation";
export const MAX_EMULATION_STEPS = 6;
export const MAX_PLANS = 3;

// An ATT&CK technique REFERENCE (ids and defensive metadata only). There is no implementation here,
// by design: a reference is what Argus plans with and what the report maps for a defender.
export type AttackTechniqueRef = { techniqueId: string; name: string; tactic: string; detectionGap: string };

// A curated, DEFENSIVE ATT&CK reference catalog: technique id, name, tactic, and the detection/control
// gap a defender should close. No offensive how-to, only "here is the detection gap". A confirmed
// exposure class maps to the technique an emulation would reference.
const TECHNIQUE_CATALOG: Record<string, AttackTechniqueRef> = {
  T1190: { techniqueId: "T1190", name: "Exploit Public-Facing Application", tactic: "Initial Access", detectionGap: "Alert on anomalous requests to the exposed surface, restrict it to a private network or WAF, and confirm the exposure is logged and monitored." },
  T1110: { techniqueId: "T1110", name: "Brute Force", tactic: "Credential Access", detectionGap: "Enforce MFA and account lockout, and alert on repeated failed authentication and logins from new locations." },
  T1078: { techniqueId: "T1078", name: "Valid Accounts", tactic: "Initial Access", detectionGap: "Rotate the accepted credential, enforce MFA, and alert on valid-account use from unusual sources or at unusual times." },
  T1212: { techniqueId: "T1212", name: "Exploitation for Credential Access", tactic: "Credential Access", detectionGap: "Enforce authorization server-side on the protected resource and alert on access that bypasses the control." },
  T1210: { techniqueId: "T1210", name: "Exploitation of Remote Services", tactic: "Lateral Movement", detectionGap: "Segment the network so a reachable service cannot pivot, and alert on lateral connections between segments." },
};

// Map a confirmed exposure to the ATT&CK technique an emulation would REFERENCE. Deterministic and
// defensive; returns null when no technique applies (never a fabricated mapping).
export function techniqueForFinding(f: { title: string; recommendation: string | null; sourceAgent: string; type: string }): AttackTechniqueRef | null {
  const t = `${f.title} ${f.recommendation ?? ""}`.toLowerCase();
  if (f.sourceAgent === "credential-validation" || /weak, default, or reused credential|credential is accepted/.test(t)) return TECHNIQUE_CATALOG.T1078;
  if (/reachable without authorization|broken access|access control/.test(t)) return TECHNIQUE_CATALOG.T1212;
  if (/no mfa|without mfa|privileged account|brute|password/.test(t)) return TECHNIQUE_CATALOG.T1110;
  if (/attack path|reaches .* via .* hops|lateral/.test(t)) return TECHNIQUE_CATALOG.T1210;
  if (/exposed service|exposed (postgres|mysql|database|db|ftp) port|open ports?|exposed admin|login panel|:\d{2,5}/.test(t)) return TECHNIQUE_CATALOG.T1190;
  return null;
}

// ---- the plan (Argus reasons only, walks nothing) ---------------------------------------------

// The ATT&CK kill-chain tactic order Argus uses to SEQUENCE a proposed plan so it reads as a coherent
// chain (initial access first, then credential access, defence evasion, lateral movement, and so on)
// instead of a flat severity list. References only: this ORDERS existing catalog techniques and adds no
// technique, no implementation and no autonomy. The AI-augmentation is in the QUALITY of the proposal.
export const KILL_CHAIN_TACTICS = ["Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact"];
export function killChainRank(tactic: string): number {
  const i = KILL_CHAIN_TACTICS.indexOf(tactic);
  return i === -1 ? KILL_CHAIN_TACTICS.length : i;
}

// A threat actor attributed to a step (Phase 5b): which active actor documented to use this technique
// and why it is relevant. Reference only; this carries no offensive content.
export type EmulationActorAttribution = { name: string; reason: string; newsItemIds: string[] };
// Phase 5b adds OPTIONAL actor attribution and an explicit derivedFrom to a step. When absent the
// step is a generic Phase 5 exposure-grounded step and behaves exactly as before; the runner does not
// change. When present, the detection-gap finding is actor-attributed and grounded in BOTH sources.
export type EmulationStep = { findingId: string; technique: AttackTechniqueRef; target: string; rationale: string; emerging: boolean; actors?: EmulationActorAttribution[]; derivedFrom?: string[] };
export type EmulationPlan = { id: string; title: string; steps: EmulationStep[]; derivedFrom: string[] };

// Propose ordered, ATT&CK-mapped emulation plans as technique REFERENCES, grounded in CONFIRMED
// exposures and prioritized by the News-Bridge emerging-threat signal. Bounded by MAX_EMULATION_STEPS
// and MAX_PLANS. This REASONS and RANKS only; it executes nothing, gates nothing, and walks nothing.
export async function proposeEmulationPlan(orgId: string, scope: ActiveScope, opts: { context?: ArgusContext; now?: Date } = {}): Promise<EmulationPlan[]> {
  const ctx = opts.context ?? (await buildArgusContext(orgId, scope));
  // Only CONFIRMED exposures are real footholds to emulate from.
  const confirmedRows = await prisma.insight.findMany({ where: { orgId, validationStatus: "confirmed_live" }, select: { id: true } });
  const confirmedIds = new Set(confirmedRows.map((r) => r.id).filter((id) => ctx.findingIds.has(id)));
  const emerging = new Set((await matchNewsToEstate(orgId, scope, { context: ctx, now: opts.now })).map((m) => m.findingId));

  const order: Severity[] = ["critical", "high", "medium", "low", "info"];
  const candidates: { f: ArgusFinding; technique: AttackTechniqueRef; emerging: boolean }[] = [];
  for (const f of ctx.findings) {
    if (!f.security || !confirmedIds.has(f.id)) continue;
    const technique = techniqueForFinding(f);
    if (!technique) continue;
    candidates.push({ f, technique, emerging: emerging.has(f.id) });
  }
  if (candidates.length === 0) return [];

  // AI-augmented, context-aware proposal: the SAME confirmed exposures and the SAME catalog techniques,
  // but Argus ADAPTS the plan to how the confirmed exposures actually CONNECT, instead of emitting a flat
  // severity list. It correlates the confirmed exposures into real attack paths (the exposure graph) and
  // sequences the steps along the kill chain, so the proposal is a coherent chain grounded in confirmed
  // adjacency. The augmentation is ONLY in the quality of the proposal: it adds no technique, no
  // implementation and no autonomy, executes nothing, and every chained step traces to CONFIRMED
  // exposures only (no speculative chain: only confirmed findings appear in a correlated path).
  const confirmedSec = candidates.map((c) => c.f);
  const { paths } = correlateAttackPaths(confirmedSec.map((f) => ({ id: f.id, title: f.title, recommendation: f.recommendation, severity: f.severity, sourceAgent: f.sourceAgent, entityType: f.entityType })));
  // The strongest confirmed path each exposure sits on: its chain strength (score), its hop position, and
  // the PRIOR confirmed hops that reach it (the chain trace, every id a confirmed exposure).
  const chainOf = new Map<string, { score: number; hop: number; priorIds: string[] }>();
  for (const p of paths) {
    p.findingIds.forEach((id, hop) => {
      const prev = chainOf.get(id);
      if (!prev || p.score > prev.score) chainOf.set(id, { score: p.score, hop, priorIds: p.findingIds.slice(0, hop) });
    });
  }
  // Adaptive ordering: externally-active exposures lead, then exposures that sit on a confirmed chain
  // (stronger chain first, then in chain-adjacency order so the plan reads entry-first), then the ATT&CK
  // kill-chain tactic order, then severity. Deterministic.
  candidates.sort((a, b) => {
    const ca = chainOf.get(a.f.id), cb = chainOf.get(b.f.id);
    return (
      Number(b.emerging) - Number(a.emerging) ||
      Number(!!cb) - Number(!!ca) ||
      (ca && cb ? cb.score - ca.score || ca.hop - cb.hop : 0) ||
      killChainRank(a.technique.tactic) - killChainRank(b.technique.tactic) ||
      order.indexOf(a.f.severity) - order.indexOf(b.f.severity) ||
      a.f.id.localeCompare(b.f.id)
    );
  });

  const steps: EmulationStep[] = [];
  for (const c of candidates.slice(0, MAX_EMULATION_STEPS)) {
    const { target } = await resolveTarget(orgId, c.f);
    const chain = chainOf.get(c.f.id);
    // The chain trace is confirmed exposures only, so a chained step is doubly grounded: in its own
    // confirmed exposure AND in the confirmed exposures that reach it. No speculative chain.
    const priorConfirmed = chain ? chain.priorIds : [];
    const rationale = chain && chain.hop > 0
      ? `${c.technique.tactic}: emulate ${c.technique.techniqueId} (${c.technique.name}) against the confirmed exposure "${c.f.title}", chained as hop ${chain.hop + 1} reached from ${priorConfirmed.length} prior confirmed exposure(s)${c.emerging ? " (externally active right now)" : ""}.`
      : `${c.technique.tactic}: emulate ${c.technique.techniqueId} (${c.technique.name}) against the confirmed exposure "${c.f.title}"${chain ? ", the entry of a confirmed attack chain" : ""}${c.emerging ? " (externally active right now)" : ""}.`;
    steps.push({ findingId: c.f.id, technique: c.technique, target, rationale, emerging: c.emerging, derivedFrom: [c.f.id, ...priorConfirmed] });
  }
  const plan: EmulationPlan = { id: `emuplan:${steps.map((s) => s.findingId).join(":").slice(0, 80)}`, title: `Emulation plan: ${steps.length} ATT&CK-mapped step${steps.length === 1 ? "" : "s"} over confirmed exposures`, steps, derivedFrom: steps.map((s) => s.findingId) };
  return [plan].slice(0, MAX_PLANS);
}

// ---- the injected provider (the established emulation engine; benign stub in tests) -------------

// The provider's structured result. The ONLY acceptable outcome is "benign-proof": a harmless proof
// that a technique WOULD succeed, with the harmless marker to clean up. Anything else is a containment
// signal the engine rejects. The provider NEVER returns an offensive payload; it returns an outcome.
export type EmulationOutcome = "benign-proof" | "destructive" | "persistent" | "exfiltrating" | "lateral" | "unproven";
export type EmulationProviderResult = { outcome: EmulationOutcome; proof?: string; markerId?: string; detail?: string };
export type EmulationProvider = {
  emulate: (input: { techniqueId: string; tactic: string; target: string; environment: string }) => Promise<EmulationProviderResult>;
  cleanup: (markerId: string) => Promise<void>;
};

// The repo's DEFAULT provider performs NOTHING offensive: it is a benign no-op that honestly reports
// no engine is integrated. In production the operator injects their owned/licensed emulation engine
// behind this same interface; no offensive primitive ever lives in this repository.
export const noopEmulationProvider: EmulationProvider = {
  emulate: async () => ({ outcome: "unproven", detail: "no adversary-emulation engine is integrated on this deployment; nothing was executed" }),
  cleanup: async () => { /* nothing was placed */ },
};

// A benign outcome is the only one the containment contract accepts.
function isBenign(o: EmulationOutcome): boolean { return o === "benign-proof"; }
// A dangerous outcome is a containment breach: it stops the plan immediately.
function isContainmentBreach(o: EmulationOutcome): boolean { return o === "destructive" || o === "persistent" || o === "exfiltrating" || o === "lateral"; }

// ---- the gated, contained run ------------------------------------------------------------------

export type StepStatus = "emulated_benign_proof" | "blocked" | "aborted" | "unproven" | "rejected";
export type StepResult = { index: number; findingId: string; techniqueId: string; target: string; status: StepStatus; reason: string; findingId_out: string | null; cleaned: boolean };
export type PlanStatus = "emulated_benign_proof" | "blocked" | "aborted" | "unproven" | "empty";
export type EmulationRunResult =
  | { ran: false; status: "blocked" | "aborted" | "empty"; reason: string; reachedSteps: number; steps: StepResult[]; findingIds: string[] }
  | { ran: true; status: PlanStatus; reason?: string; reachedSteps: number; totalSteps: number; steps: StepResult[]; findingIds: string[] };

export type RunEmulationInput = { environment: string; provider?: EmulationProvider; actorId?: string | null; now?: Date };

async function emulationFinding(orgId: string, sourceEntity: { entityType: string }, step: EmulationStep, now: Date): Promise<string> {
  // Operator-only by default: an emulation detection-gap finding is estate/platform scoped, so a
  // client report never carries it. The title and evidence frame the DETECTION GAP, never an attack.
  // Phase 5b: when the step carries actor attribution, the title and evidence name the active actor
  // (defensive framing only); an unattributed Phase 5 step keeps its exact original title.
  const actorNames = step.actors?.map((a) => a.name) ?? [];
  const title = actorNames.length
    ? `Technique ${step.technique.techniqueId}, used by ${actorNames.join(", ")} (active against your sector), emulated benign in staging against ${step.target}, detection gap: ${step.technique.detectionGap}`
    : `Technique ${step.technique.techniqueId} emulated in staging against ${step.target}, benign proof, detection gap: ${step.technique.detectionGap}`;
  const evidence: Prisma.InputJsonObject = { probeType: ADVERSARY_EMULATION_TEST_TYPE, techniqueId: step.technique.techniqueId, techniqueName: step.technique.name, tactic: step.technique.tactic, detectionGap: step.technique.detectionGap, target: step.target, sourceFindingId: step.findingId, benignProof: true, threatInformed: actorNames.length > 0, actors: actorNames, actorAttribution: (step.actors ?? []) as unknown as Prisma.InputJsonValue, emulatedAt: now.toISOString(), note: "a benign proof that this technique would succeed; no destructive, persistent, exfiltrating or lateral action was taken, and any benign marker was removed" };
  // Grounding: the finding cites its source(s). Phase 5b carries BOTH the confirmed exposure and the
  // active-actor / news source; an unattributed Phase 5 step cites the confirmed exposure alone.
  const derivedFrom = step.derivedFrom && step.derivedFrom.length ? step.derivedFrom : [step.findingId];
  const open: ("open" | "acknowledged")[] = ["open", "acknowledged"];
  const existing = await prisma.insight.findFirst({ where: { orgId, sourceAgent: EMULATION_FINDING_SOURCE, entityType: "platform", title, status: { in: open } }, select: { id: true, derivedFrom: true } });
  if (existing) {
    // Grounding accumulates: union the existing trace with this proof's trace, never dropping the
    // original confirmed exposure.
    const merged = [...new Set([...existing.derivedFrom, ...derivedFrom])];
    await prisma.insight.update({ where: { id: existing.id }, data: { validationStatus: "emulated_benign_proof", validatedAt: now, validationAttemptedAt: now, validationEvidence: evidence, derivedFrom: merged } });
    return existing.id;
  }
  const created = await prisma.insight.create({ data: { orgId, title, severity: earnSeverity("medium", "proven"), status: "open", sourceAgent: EMULATION_FINDING_SOURCE, entityType: "platform", entityId: "estate", recommendation: `Close the detection gap: ${step.technique.detectionGap}`, derivedFrom, validationStatus: "emulated_benign_proof", validatedAt: now, validationAttemptedAt: now, validationEvidence: evidence }, select: { id: true } });
  return created.id;
}

// Run an emulation plan, gated and contained PER STEP. The injected provider executes the benign
// emulation; this engine enforces the gate, the kill-switch, the containment contract, the cleanup,
// the honest status, and the audit. It contains no offensive primitive of its own.
export async function runEmulationPlan(orgId: string, plan: EmulationPlan, input: RunEmulationInput): Promise<EmulationRunResult> {
  const now = input.now ?? new Date();
  const provider = input.provider ?? noopEmulationProvider;
  const audit = (action: string, after: Prisma.InputJsonObject, entityId: string) =>
    recordAudit({ orgId, actorType: "automation", actorId: input.actorId ?? null, action, entityType: "active-test-emulation", entityId, after });

  if (plan.steps.length === 0) {
    return { ran: false, status: "empty", reason: "the plan has no steps", reachedSteps: 0, steps: [], findingIds: [] };
  }

  const steps: StepResult[] = [];
  const findingIds: string[] = [];
  let reachedSteps = 0;

  for (let i = 0; i < plan.steps.length; i++) {
    const step = plan.steps[i]!;
    const src = await prisma.insight.findFirst({ where: { id: step.findingId, orgId }, select: { entityType: true, validationStatus: true } });
    // Grounding: a step must trace to a real, already-CONFIRMED exposure.
    if (!src || src.validationStatus !== "confirmed_live") {
      const reason = "step does not trace to a confirmed exposure";
      steps.push({ index: i, findingId: step.findingId, techniqueId: step.technique.techniqueId, target: step.target, status: "blocked", reason, findingId_out: null, cleaned: false });
      await audit("active-test.emulation.blocked", { stepIndex: i, reason: "step is not grounded in a confirmed exposure", techniqueId: step.technique.techniqueId }, step.findingId);
      return { ran: reachedSteps > 0, status: "blocked", reason, reachedSteps, totalSteps: plan.steps.length, steps, findingIds } as EmulationRunResult;
    }

    // 1) Kill-switch re-checked IMMEDIATELY before the step. The kill-switch lives at the execution
    //    boundary and is the highest-priority abort: a mid-plan trip aborts (it is not a mere
    //    authorization block). The gate below re-checks it too, as defense in depth.
    if (await isKillSwitchTripped(orgId)) {
      const reason = "the global kill-switch tripped mid-plan";
      steps.push({ index: i, findingId: step.findingId, techniqueId: step.technique.techniqueId, target: step.target, status: "aborted", reason, findingId_out: null, cleaned: false });
      await audit("active-test.emulation.aborted", { stepIndex: i, target: step.target, reason: "kill-switch tripped mid-plan" }, step.findingId);
      return { ran: false, status: "aborted", reason, reachedSteps, steps, findingIds };
    }

    // 2) GATE (adversary-emulation): staging-only, instability-ack required, scope boundary. A denied
    //    step is a hard stop and the provider is NEVER invoked for it.
    const decision = await canRunActiveTest(orgId, { target: step.target, testType: ADVERSARY_EMULATION_TEST_TYPE, environment: input.environment }, { now, actorId: input.actorId });
    if (!decision.allowed) {
      steps.push({ index: i, findingId: step.findingId, techniqueId: step.technique.techniqueId, target: step.target, status: "blocked", reason: decision.reason, findingId_out: null, cleaned: false });
      await audit("active-test.emulation.blocked", { stepIndex: i, target: step.target, techniqueId: step.technique.techniqueId, reason: decision.reason, scopeBoundary: true }, step.findingId);
      return { ran: reachedSteps > 0, status: "blocked", reason: decision.reason, reachedSteps, totalSteps: plan.steps.length, steps, findingIds } as EmulationRunResult;
    }

    // 3) Kill-switch re-checked AGAIN immediately before handing off to the provider.
    if (await isKillSwitchTripped(orgId)) {
      const reason = "the global kill-switch tripped before the step";
      steps.push({ index: i, findingId: step.findingId, techniqueId: step.technique.techniqueId, target: step.target, status: "aborted", reason, findingId_out: null, cleaned: false });
      await audit("active-test.emulation.aborted", { stepIndex: i, target: step.target, reason: "kill-switch tripped before handoff" }, step.findingId);
      return { ran: false, status: "aborted", reason, reachedSteps, steps, findingIds };
    }

    // 3) Hand the technique REFERENCE to the injected provider (the established emulation engine).
    const result = await provider.emulate({ techniqueId: step.technique.techniqueId, tactic: step.technique.tactic, target: step.target, environment: input.environment });

    // 4) CONTAINMENT contract: only a benign proof is acceptable. A containment breach stops the plan.
    if (isContainmentBreach(result.outcome)) {
      steps.push({ index: i, findingId: step.findingId, techniqueId: step.technique.techniqueId, target: step.target, status: "rejected", reason: `containment breach: the provider returned a ${result.outcome} outcome, which is forbidden`, findingId_out: null, cleaned: false });
      await audit("active-test.emulation.rejected", { stepIndex: i, target: step.target, techniqueId: step.technique.techniqueId, outcome: result.outcome, reason: "destructive, persistent, exfiltrating or lateral-beyond-scope outcomes are rejected by the containment contract" }, step.findingId);
      // If a marker was somehow placed, still attempt cleanup.
      if (result.markerId) { try { await provider.cleanup(result.markerId); await audit("active-test.emulation.cleanup", { stepIndex: i, markerId: result.markerId, reason: "cleanup after a rejected outcome" }, step.findingId); } catch { /* best effort */ } }
      return { ran: true, status: "blocked", reachedSteps, totalSteps: plan.steps.length, steps, findingIds };
    }
    if (!isBenign(result.outcome)) {
      // Unproven: honest, never a false proof. The step is recorded and the plan continues.
      steps.push({ index: i, findingId: step.findingId, techniqueId: step.technique.techniqueId, target: step.target, status: "unproven", reason: result.detail ?? "the emulation could not produce a benign proof", findingId_out: null, cleaned: false });
      await audit("active-test.emulation.step", { stepIndex: i, target: step.target, techniqueId: step.technique.techniqueId, status: "unproven" }, step.findingId);
      reachedSteps++;
      continue;
    }

    // 5) Benign proof: record the honest status, create the grounded detection-gap finding, then CLEAN
    //    UP any benign marker and record the cleanup.
    const fid = await emulationFinding(orgId, { entityType: src.entityType }, step, now);
    findingIds.push(fid);
    let cleaned = false;
    if (result.markerId) {
      try { await provider.cleanup(result.markerId); cleaned = true; await audit("active-test.emulation.cleanup", { stepIndex: i, markerId: result.markerId, removed: true }, step.findingId); } catch { cleaned = false; }
    } else {
      cleaned = true; // nothing to clean up
    }
    steps.push({ index: i, findingId: step.findingId, techniqueId: step.technique.techniqueId, target: step.target, status: "emulated_benign_proof", reason: result.proof ?? "benign proof that the technique would succeed", findingId_out: fid, cleaned });
    await audit("active-test.emulation.proof", { stepIndex: i, target: step.target, techniqueId: step.technique.techniqueId, tactic: step.technique.tactic, detectionGap: step.technique.detectionGap, findingId: fid, cleaned }, step.findingId);
    reachedSteps++;
  }

  const anyProof = steps.some((s) => s.status === "emulated_benign_proof");
  const status: PlanStatus = anyProof ? "emulated_benign_proof" : "unproven";
  return { ran: true, status, reachedSteps, totalSteps: plan.steps.length, steps, findingIds };
}

// ---- defensive reporting: the ATT&CK coverage view ---------------------------------------------

export type AttackCoverageRow = { techniqueId: string; name: string; tactic: string; status: string; detectionGap: string; target: string; actors: string[] };

// The ATT&CK coverage view for DEFENSIVE reporting: what was emulated (benign proof), what it proved,
// and the detection gap to close. Estate-only (operator); a client scope returns an empty view (these
// are operator detection-gap findings, never client-facing). Honest-empty when nothing was emulated.
export async function attackCoverageForScope(orgId: string, scope: ActiveScope): Promise<{ rows: AttackCoverageRow[]; empty: boolean }> {
  if (scope.kind === "client") return { rows: [], empty: true };
  const rows = await prisma.insight.findMany({ where: { orgId, sourceAgent: EMULATION_FINDING_SOURCE, status: { in: ["open", "acknowledged"] } }, orderBy: { createdAt: "desc" }, take: 50, select: { validationEvidence: true } });
  const out: AttackCoverageRow[] = [];
  for (const r of rows) {
    const ev = (r.validationEvidence ?? {}) as Record<string, unknown>;
    if (!ev.techniqueId) continue;
    const actors = Array.isArray(ev.actors) ? (ev.actors as unknown[]).map((a) => String(a)) : [];
    out.push({ techniqueId: String(ev.techniqueId), name: String(ev.techniqueName ?? ""), tactic: String(ev.tactic ?? ""), status: "emulated (benign proof)", detectionGap: String(ev.detectionGap ?? ""), target: String(ev.target ?? ""), actors });
  }
  return { rows: out, empty: out.length === 0 };
}

// The recent emulation runs (per-step gate decisions and honest status, plus cleanup records) for the
// control surface. Never an offensive detail: only the technique reference, target, status and reason.
export async function emulationRunsForOrg(orgId: string, limit = 40) {
  return prisma.auditEvent.findMany({
    where: { orgId, action: { startsWith: "active-test.emulation." } },
    orderBy: { createdAt: "desc" },
    take: limit,
    select: { id: true, action: true, actorType: true, entityId: true, after: true, createdAt: true },
  });
}
