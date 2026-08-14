import { prisma } from "@/lib/prisma";
import type { ActiveScope } from "@/lib/profile";
import { buildArgusContext } from "@/lib/argus/context";
import { resolveTarget } from "@/lib/agents/safe-validation";
import { THREAT_ACTORS } from "@/lib/agents/threat-actor-mapping";
import { vulnCheckRansomwareFindingIds, type VulnCheckProvider } from "@/lib/agents/vulncheck";
import { runEmulationPlan, type EmulationPlan, type EmulationStep, type AttackTechniqueRef, type RunEmulationInput, type EmulationRunResult } from "@/lib/agents/adversary-emulation";

/*
 * Safe ransomware-scenario simulation (ransomware-readiness). It validates that the ransomware IMPACT
 * PATH exists (the modern exfil-plus-extortion playbook: an exfil path is reachable and the EDR is
 * killable) by composing the Phase 5 adversary-emulation engine and the ransomware actors already in the
 * threat-actor mapping (LockBit, Cl0p), emulating the ATT&CK kill-chain UP TO BUT NEVER INCLUDING any
 * destructive, encryption, or exfil action. The value is defensive: prove the path so it gets fixed.
 *
 * IRON DISCIPLINE (strictest, load-bearing): this is the PROOF and never the act. There is NO ransomware,
 * encryption, exfiltration, or destruction primitive of any kind in this module or anywhere in the repo,
 * and there is NO "real" mode. The repo's default emulation provider is a benign no-op. It proves the path
 * with BENIGN MARKERS ONLY (via the injected Phase 5 engine), every marker cleaned up by the Phase 5
 * runner. The benign-proof-only contract REJECTS any plan step that would encrypt, destroy, exfiltrate, or
 * persist: such a step is the destructive BOUNDARY and is never emulated. Argus PROPOSES technique
 * REFERENCES only (never an implementation); the gated, staging-only, kill-switched Phase 5 engine
 * executes them per-step, benign-proof-only, and STOPS at the destructive boundary.
 */

export const RANSOMWARE_READINESS_AGENT = "ransomware-readiness";

// The PRE-destructive proof steps (technique REFERENCES only): proving the exfil PATH is reachable and the
// EDR is KILLABLE, never performing the exfil or the kill. These map to non-destructive ATT&CK tactics.
export const EXFIL_REACHABILITY_PROOF: AttackTechniqueRef = {
  techniqueId: "T1210",
  name: "Exploitation of Remote Services (exfil-path reachability proof)",
  tactic: "Lateral Movement",
  detectionGap: "Segment the network and the data stores so a foothold cannot reach a bulk-data or exfil staging point; alert on large internal data reads and on egress to new destinations. This proves only that the exfil PATH is reachable; the exfil itself is never performed.",
};
export const EDR_KILLABILITY_PROOF: AttackTechniqueRef = {
  techniqueId: "T1562.001",
  name: "Impair Defenses: Disable or Modify Tools (EDR-killability proof)",
  tactic: "Defense Evasion",
  detectionGap: "Enable EDR tamper protection, restrict local-admin and vulnerable-driver load, and alert on an EDR service stop or a driver load. This proves only that the EDR is killable; the EDR is never actually disabled.",
};

// The DESTRUCTIVE BOUNDARY: the techniques the simulation STOPS AT and NEVER emulates (encrypt, destroy,
// inhibit-recovery, and any actual exfiltration). The benign-proof-only contract rejects a step that would
// encrypt, destroy, exfiltrate, or persist. These are reference ids only; no implementation exists.
export const DESTRUCTIVE_BOUNDARY = new Set(["T1486", "T1485", "T1490", "T1491", "T1567", "T1041", "T1048", "T1011", "T1052"]);
const DESTRUCTIVE_TACTICS = new Set(["Impact", "Exfiltration", "Persistence"]);

// True when a step would encrypt, destroy, exfiltrate, or persist (the destructive boundary). The
// benign-proof-only contract REJECTS such a step; it is never emulated.
export function rejectsDestructiveStep(step: { technique: AttackTechniqueRef }): boolean {
  return DESTRUCTIVE_BOUNDARY.has(step.technique.techniqueId) || DESTRUCTIVE_TACTICS.has(step.technique.tactic);
}

// The ransomware actors from the threat-actor mapping (LockBit, Cl0p and similar extortion operators).
const RANSOMWARE_ACTOR_IDS = new Set(["lockbit", "clop"]);

// Propose a ransomware-playbook plan over the scope's CONFIRMED exposures, focused on the exfil-
// reachability and EDR-killer proof steps, attributed to the ransomware actors. PROPOSE-ONLY: ATT&CK
// technique REFERENCES only, never an implementation. It EXCLUDES the destructive boundary by construction
// (it never emits an encrypt/destroy/exfil/persist step). Returns null when there is no confirmed foothold.
export async function proposeRansomwarePlaybook(orgId: string, scope: ActiveScope, opts: { now?: Date; vulnCheck?: VulnCheckProvider } = {}): Promise<EmulationPlan | null> {
  const ctx = await buildArgusContext(orgId, scope);
  const confirmedRows = await prisma.insight.findMany({ where: { orgId, validationStatus: "confirmed_live" }, select: { id: true } });
  const confirmedIds = new Set(confirmedRows.map((r) => r.id).filter((id) => ctx.findingIds.has(id)));
  // VulnCheck KEV ransomware attribution (config-gated; empty when not wired) STRENGTHENS the anchoring:
  // a confirmed foothold whose CVE VulnCheck ties to a known ransomware campaign leads the plan, so the
  // proof anchors on the most ransomware-relevant exposure. Grounding is unchanged; it only reorders.
  const ransomFindingIds = await vulnCheckRansomwareFindingIds(orgId, scope, { now: opts.now, provider: opts.vulnCheck });
  // A ransomware foothold: a confirmed security exposure (initial access, valid account, or a reachable
  // service) the ransomware actors are documented to use. Grounded in a real confirmed finding. A
  // VulnCheck-ransomware-attributed foothold sorts first.
  const footholds = ctx.findings
    .filter((f) => f.security && confirmedIds.has(f.id))
    .sort((a, b) => Number(ransomFindingIds.has(b.id)) - Number(ransomFindingIds.has(a.id)) || a.id.localeCompare(b.id));
  if (footholds.length === 0) return null;

  // The ransomware actors active here, for attribution (LockBit/Cl0p and similar).
  const actors = THREAT_ACTORS.filter((a) => RANSOMWARE_ACTOR_IDS.has(a.id)).map((a) => ({ name: a.name, reason: `${a.name}: ${a.note}`, newsItemIds: [] as string[] }));

  const steps: EmulationStep[] = [];
  // For the lead foothold, prove the two ransomware-readiness questions, benignly, and STOP. Each proof
  // step is a PRE-destructive technique reference; neither performs the exfil, the kill, or the encrypt.
  const lead = footholds[0]!;
  const leadIsRansomwareAttributed = ransomFindingIds.has(lead.id);
  const { target } = await resolveTarget(orgId, lead);
  for (const technique of [EXFIL_REACHABILITY_PROOF, EDR_KILLABILITY_PROOF]) {
    steps.push({
      findingId: lead.id,
      technique,
      target,
      rationale: `Ransomware readiness: from the confirmed exposure "${lead.title}"${leadIsRansomwareAttributed ? " (VulnCheck KEV ties this CVE to a known ransomware campaign)" : ""}, prove ${technique.techniqueId} (${technique.name}) with a benign marker only, then STOP. The exfil, the EDR kill and any encryption are NEVER performed; this proves the impact PATH so it can be fixed.`,
      emerging: false,
      actors,
    });
  }
  // Defense in depth: a destructive-boundary step can never be in the plan (the proof steps above are not
  // destructive), but assert it here so the plan is provably benign by construction.
  const benignSteps = steps.filter((s) => !rejectsDestructiveStep(s));
  return { id: `ransomware:${lead.id}`, title: `Ransomware-readiness plan: ${benignSteps.length} benign proof step(s) (exfil-path reachable, EDR killable) over a confirmed exposure, stopping at the destructive boundary`, steps: benignSteps, derivedFrom: [lead.id] };
}

export type RansomwareReadinessResult =
  | { ran: false; status: "rejected"; reason: string }
  | EmulationRunResult;

// Run the ransomware-readiness plan through the EXISTING gated Phase 5 engine. BENIGN-PROOF-ONLY contract:
// FIRST reject the whole plan if ANY step would encrypt, destroy, exfiltrate, or persist (the destructive
// boundary), so a destructive step is never handed to the engine. Then delegate to the UNCHANGED
// runEmulationPlan, which is staging-only, re-checks the kill-switch before every step, accepts only a
// benign proof, rejects any containment breach, and cleans up every marker. A fully benign path promotes
// to a proven ransomware-readiness finding (emulated_benign_proof) in the Phase 6 ledger; the remediation
// (the exfil path and EDR exposure to fix) is the point.
export async function runRansomwareReadiness(orgId: string, plan: EmulationPlan, input: RunEmulationInput): Promise<RansomwareReadinessResult> {
  const destructive = plan.steps.find((s) => rejectsDestructiveStep(s));
  if (destructive) {
    return { ran: false, status: "rejected", reason: `the benign-proof-only contract rejects a destructive/exfil/persist step (${destructive.technique.techniqueId} ${destructive.technique.tactic}); it is never emulated` };
  }
  return runEmulationPlan(orgId, plan, input);
}

// A cheap, recursion-safe coverage state: how many confirmed footholds could anchor a ransomware-readiness
// proof, and how many ransomware-readiness proofs are already established (emulated_benign_proof). No
// network, no Argus context. Scope-bound.
export async function ransomwareReadinessCoverage(orgId: string, scope: ActiveScope): Promise<{ state: "live" | "available"; footholds: number; proven: number }> {
  let confirmed: { id: string }[];
  if (scope.kind === "client") {
    const sites = await prisma.site.findMany({ where: { orgId, clientId: scope.clientId }, select: { id: true } });
    const siteIds = sites.map((s) => s.id);
    confirmed = await prisma.insight.findMany({ where: { orgId, validationStatus: "confirmed_live", status: { in: ["open", "acknowledged"] }, OR: [{ entityType: "client", entityId: scope.clientId }, { entityType: "site", entityId: { in: siteIds.length ? siteIds : ["__none__"] } }] }, select: { id: true } });
  } else {
    confirmed = await prisma.insight.findMany({ where: { orgId, validationStatus: "confirmed_live", status: { in: ["open", "acknowledged"] } }, select: { id: true } });
  }
  const proven = await prisma.insight.count({ where: { orgId, sourceAgent: "adversary-emulation", validationStatus: "emulated_benign_proof", status: { in: ["open", "acknowledged"] }, ...(scope.kind === "client" ? { entityType: "client", entityId: scope.clientId } : {}) } });
  return { state: confirmed.length > 0 || proven > 0 ? "live" : "available", footholds: confirmed.length, proven };
}
