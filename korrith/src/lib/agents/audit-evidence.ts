import type { ActiveScope } from "@/lib/profile";
import { buildAssuranceLedger, type LedgerProofEntry } from "@/lib/agents/validated-exposure-assurance";
import { owaspAgenticForScope } from "@/lib/agents/agent-safety-posture";
import { aiAgentPostureForScope } from "@/lib/agents/ai-agent-posture";
import { toolSkillSupplyChainForScope } from "@/lib/agents/tool-skill-supply-chain";

/*
 * X3 -- CONTINUOUS AUDIT-EVIDENCE AUTOMATION. It maps each VALIDATED finding to the compliance control it
 * EVIDENCES, across frameworks, so the continuous validation Korrith already does auto-produces the technical
 * evidence an auditor needs. It DEEPENS the compliance-evidence capability (it composes the validated-exposure
 * ledger -- buildAssuranceLedger, which reads ONLY confirmed_live / emulated_benign_proof -- and re-implements
 * neither the validation nor the ledger). Read-only; zero migration; moves no posture score.
 *
 * THE LIABILITY LINE -- EVIDENCE, NOT CERTIFICATION (an auditor RELIES on this output):
 *   - Korrith can say a validated finding EVIDENCES a control (a factual claim about what the finding shows).
 *     It CANNOT say a control is "satisfied" / the client is "compliant" / "audit-passed" / "certified" --
 *     those are audit CONCLUSIONS only a qualified auditor makes. So those words are STRUCTURALLY ABSENT from
 *     the model: ControlEvidenceState is evidenced | partial | not-evidenced | out-of-scope, and no value
 *     expresses an audit conclusion. X3 provides evidence TOWARD controls; it does not certify compliance.
 *   - EVIDENCED REQUIRES A LINKED VALIDATED FINDING. The ControlEvidence union types "evidenced" and "partial"
 *     with a NON-EMPTY tuple of ControlEvidenceRef (each a linked reference to a real validated ledger finding
 *     -- findingId + proofHash). The sole constructor (assessControl) returns them ONLY when covered phases
 *     yield real refs. A detected-but-unvalidated finding never reaches the ledger, so it can never evidence a
 *     control. An "evidenced" with no linked validated finding is UNREPRESENTABLE.
 *
 * TWO KINDS OF NOT-EVIDENCED (boundary honesty, rendered as DISTINCT states):
 *   - not-evidenced = Korrith COULD evidence this control (it is in the technical-security slice) but no
 *     validated finding exists yet -- a real gap the client can close by validating the mapped exposure types.
 *   - out-of-scope = Korrith structurally does NOT assess this control type (policy / process / governance /
 *     training controls) -- NOT a gap, just not Korrith's lane. A client must never read an out-of-scope
 *     policy control as a technical failure.
 *
 * HONEST-SPARSE IS CORRECT: Korrith evidences a technical slice, so most controls read partial / not-evidenced
 * / out-of-scope. That is the truth ("what our findings genuinely evidence"), never a fabricated failure or a
 * padded pass.
 *
 * GRC-INTEGRATION SEAM, NOT A GRC PLATFORM: the output includes an exportable per-control EVIDENCE BUNDLE
 * (GrcEvidenceBundle) a GRC platform can ingest. Korrith PRODUCES and EXPORTS validated technical evidence; it
 * builds no policy management, control-ownership assignment or audit workflow.
 */

export const AUDIT_FRAMEWORKS = ["SOC 2", "ISO 27001", "ISO 42001", "PCI DSS 4.0", "EU AI Act", "DORA", "NIS2", "NIST AI RMF"] as const;
export type AuditFramework = (typeof AUDIT_FRAMEWORKS)[number];

// The evidence source. X3 grounds in the validated-exposure ledger (exploitability validations); X1d broadens
// the sources to the AGENT domain -- X1a agent-safety self-attestation (the operator's own agent) and the
// X1b/X1c AI-agent posture -- so AI-governance controls can be evidenced by a GROUNDED agent finding. It is
// never fabricated: an honest-unavailable agent dimension yields no ref, so it evidences nothing.
export type EvidenceSource = "validated-exposure-ledger" | "agent-self-attestation" | "agent-posture";

// X1d -- the agent-evidence keys an AI-governance control can be evidenced by. Each maps to a GROUNDED agent
// finding: agent-safety (X1a addressed ASI items, estate/operator-own), ai-attack-surface (X1b grounded dims),
// tool-supply-chain (X1c declared tools). An honest-unavailable dimension produces no ref for its key.
export type AgentEvidenceKey = "agent-safety" | "ai-attack-surface" | "tool-supply-chain";

// A linked reference to a REAL validated finding (composed from a ledger proof entry). This is the "linked, not
// asserted" reference: findingId + proofHash trace to a real validated exposure an auditor can check.
export type ControlEvidenceRef = { findingId: string; proofHash: string; phaseLabel: string; proven: string; validatedAt: Date | null; source: EvidenceSource };

// A non-empty reference list: at least one linked validated finding. This tuple type is the load-bearing guard
// -- an evidenced/partial control cannot be built without it.
export type NonEmptyRefs = [ControlEvidenceRef, ...ControlEvidenceRef[]];

// The four honest states. There is deliberately NO "satisfied" / "compliant" / "certified" / "audit-passed"
// state -- an audit conclusion is structurally unrepresentable.
export type ControlEvidenceState = "evidenced" | "partial" | "not-evidenced" | "out-of-scope";

// The per-control evidence. The union makes a FABRICATED "evidenced" UNREPRESENTABLE:
//   - "evidenced" REQUIRES a non-empty ControlEvidenceRef tuple (every mapped evidence angle is covered);
//   - "partial"   REQUIRES a non-empty tuple AND names the uncovered angles;
//   - "not-evidenced" (in scope, no validated finding yet) has NO evidence field -- only a reason;
//   - "out-of-scope" (Korrith does not assess this control type) has NO evidence field -- only a reason.
export type ControlEvidence =
  | { framework: AuditFramework; controlId: string; title: string; state: "evidenced"; evidence: NonEmptyRefs }
  | { framework: AuditFramework; controlId: string; title: string; state: "partial"; evidence: NonEmptyRefs; uncovered: string }
  | { framework: AuditFramework; controlId: string; title: string; state: "not-evidenced"; reason: string }
  | { framework: AuditFramework; controlId: string; title: string; state: "out-of-scope"; reason: string };

// The exportable, machine-readable evidence bundle a GRC platform ingests. Flat per-control state + linked
// validated-finding refs (proof hashes), plus the evidence-not-certification disclaimer. No workflow features.
export type GrcEvidenceBundle = {
  producer: "korrith";
  kind: "validated-technical-evidence";
  scope: "estate" | "client";
  scopeLabel: string;
  disclaimer: string;
  controls: { framework: AuditFramework; controlId: string; title: string; state: ControlEvidenceState; evidence: { findingId: string; proofHash: string; phaseLabel: string; proven: string; validatedAt: string | null; source: EvidenceSource }[] }[];
};

export type AuditFrameworkEvidence = {
  framework: AuditFramework;
  controls: ControlEvidence[];
  summary: { evidenced: number; partial: number; notEvidenced: number; outOfScope: number; total: number };
};

export type AuditEvidence = {
  scope: "estate" | "client";
  scopeLabel: string;
  frameworks: AuditFrameworkEvidence[];
  grcBundle: GrcEvidenceBundle;
  note: string;
};

// The evidence-not-certification disclaimer (the liability line). This is a legal/disclaiming block -- it will
// be EXCLUDED from the anti-overpromise framing scan in Stage 2 (like the reliance language), because it
// legitimately names the words it forbids elsewhere.
export const AUDIT_EVIDENCE_DISCLAIMER =
  "Korrith maps its VALIDATED technical findings to the referenced control frameworks as EVIDENCE toward those controls. It is not a certification, attestation, or audit of compliance, and it does not declare any control satisfied or the organization compliant -- those are audit conclusions only a qualified auditor makes. A control reads evidenced/partial only where a real validated finding backs it (linked by finding id and proof hash); not-evidenced is an honest gap; out-of-scope is a control type Korrith does not technically assess. Korrith is the evidence layer that feeds a GRC platform, it is not a GRC platform.";

// ---- the control catalog (the technical-security slice + the honest out-of-scope boundary) -----------------
// A control either maps to the validation phases that can EVIDENCE it (the technical slice), or is out-of-scope
// (a policy / process / governance control Korrith does not technically assess). Phase ids match the ledger's
// phaseOf: phase2 reachability, phase3 credential/access, phase4 attack-path, phase5 adversary-emulation
// (detection gap), phase5a exploit-validation of an outdated component.
type AuditControlDef =
  | { id: string; title: string; phases: string[] } // in the technical slice: evidence-able by these validation phases
  | { id: string; title: string; agentEvidence: AgentEvidenceKey } // X1d: evidence-able by a GROUNDED agent finding (X1a/X1b/X1c)
  | { id: string; title: string; outOfScope: string } // a policy/process control Korrith does not technically assess
  | { id: string; title: string; notEvidenced: string }; // in Korrith's technical scope but no ledger source yet (honest gap)

const ALL_TECHNICAL = ["phase2", "phase3", "phase4", "phase5", "phase5a"];

// Curated, conservative mappings. Only the technical-security controls carry phases; governance / policy /
// process controls are explicitly out-of-scope (NOT a gap). Deliberately sparse -- this is the honest slice.
const X3_FRAMEWORK_CONTROLS: Record<AuditFramework, AuditControlDef[]> = {
  "SOC 2": [
    { id: "CC7.1", title: "Detection and validation of security weaknesses", phases: ALL_TECHNICAL },
    { id: "CC4.1", title: "Ongoing monitoring / evaluation of controls", phases: ["phase2", "phase4", "phase5a"] },
    { id: "CC7.2", title: "Monitoring for anomalies and security events (detection coverage)", phases: ["phase5"] },
    { id: "CC6.1", title: "Logical access controls (access validated)", phases: ["phase3"] },
    { id: "CC1.x", title: "Control environment and governance", outOfScope: "an organizational-governance control; Korrith does not technically assess it" },
    { id: "CC2.x", title: "Communication and information", outOfScope: "a communication/process control outside Korrith's technical assessment" },
  ],
  "ISO 27001": [
    { id: "A.8.8", title: "Management of technical vulnerabilities (validated exploitability)", phases: ["phase2", "phase3", "phase4", "phase5a"] },
    { id: "A.8.29", title: "Security testing in development and acceptance", phases: ["phase2", "phase3", "phase5a"] },
    { id: "A.5.36", title: "Independent review of information security (adversary emulation)", phases: ["phase5"] },
    { id: "A.8.16", title: "Monitoring activities (detection of attack techniques)", phases: ["phase5"] },
    { id: "A.5.1", title: "Policies for information security", outOfScope: "a policy control; Korrith does not technically assess it" },
    { id: "A.6.x", title: "People controls (screening, awareness, training)", outOfScope: "an HR/people control outside Korrith's technical assessment" },
  ],
  "ISO 42001": [
    { id: "A.6.2.x", title: "Security of the AI system (technical robustness of the AI-serving infrastructure)", phases: ["phase2", "phase5a"] },
    { id: "A.6.2 (agent safety)", title: "Secure operation of the AI agent (agent-safety self-attestation, OWASP Agentic)", agentEvidence: "agent-safety" },
    { id: "A.6.2 (AI surface)", title: "AI system attack surface (exposed AI endpoints, prompt-injection, shadow AI)", agentEvidence: "ai-attack-surface" },
    { id: "A.6.2 (AI supply chain)", title: "AI tool/skill supply chain (declared tools/skills the agent can invoke)", agentEvidence: "tool-supply-chain" },
    { id: "A.5.x", title: "AI policy and governance", outOfScope: "an AI-governance control; Korrith does not technically assess it" },
    { id: "A.7.x", title: "AI system lifecycle and impact assessment", outOfScope: "an AI-lifecycle/process control outside Korrith's technical assessment" },
    { id: "A.9.x", title: "Data governance for AI", outOfScope: "a data-governance control outside Korrith's technical assessment" },
  ],
  "PCI DSS 4.0": [
    { id: "Req 11.3", title: "Internal and external penetration testing", phases: ["phase2", "phase3", "phase4", "phase5a"] },
    { id: "Req 11.4", title: "Penetration testing - exploitable vulnerabilities validated", phases: ALL_TECHNICAL },
    { id: "Req 6.3", title: "Identify and address security vulnerabilities", phases: ["phase5a"] },
    { id: "Req 11.5", title: "Detect and respond to intrusions (detection coverage)", phases: ["phase5"] },
    { id: "Req 7-8", title: "Access control and authentication (access validated)", phases: ["phase3"] },
    { id: "Req 3", title: "Protect stored account data (encryption at rest)", outOfScope: "a stored-data-protection control Korrith does not validate via exploitability" },
    { id: "Req 12", title: "Information security policy and programme", outOfScope: "a policy/programme control outside Korrith's technical assessment" },
  ],
  "EU AI Act": [
    { id: "Art 15 (cybersecurity)", title: "Accuracy, robustness and cybersecurity - the cybersecurity limb", phases: ["phase2", "phase5a"] },
    { id: "Art 15 (agent security)", title: "Cybersecurity of the AI agent (agent-safety self-attestation + AI attack surface)", agentEvidence: "agent-safety" },
    { id: "Art 9", title: "Risk management system", outOfScope: "a risk-management process control outside Korrith's technical assessment" },
    { id: "Art 10", title: "Data and data governance", outOfScope: "a data-governance control outside Korrith's technical assessment" },
    { id: "Art 13", title: "Transparency and provision of information", outOfScope: "a transparency/process control outside Korrith's technical assessment" },
    { id: "Art 14", title: "Human oversight", outOfScope: "a human-oversight process control outside Korrith's technical assessment" },
  ],
  "DORA": [
    { id: "Art 24-26", title: "Threat-led penetration testing and digital-resilience testing", phases: ALL_TECHNICAL },
    { id: "Art 9", title: "ICT protection and prevention (exploitable exposure validated)", phases: ["phase2", "phase5a"] },
    { id: "Art 11", title: "ICT backup, restoration and recovery", notEvidenced: "in Korrith's technical scope (validated-recovery can evidence it), but the audit-evidence ledger does not carry that source yet -- an honest gap, not a failing conclusion." },
    { id: "Art 5-6", title: "ICT risk-management governance framework", outOfScope: "an ICT-governance control outside Korrith's technical assessment" },
    { id: "Art 28", title: "ICT third-party risk management", outOfScope: "a third-party-risk process control outside Korrith's technical assessment" },
  ],
  "NIS2": [
    { id: "Art 21(2)(e)", title: "Vulnerability handling and disclosure", phases: ["phase2", "phase5a"] },
    { id: "Art 21(2)(f)", title: "Testing the effectiveness of security measures", phases: ALL_TECHNICAL },
    { id: "Art 21(2)(a)", title: "Risk-analysis and information-system security policies", outOfScope: "a policy control outside Korrith's technical assessment" },
    { id: "Art 21(2)(b)", title: "Incident handling", outOfScope: "an incident-handling process control outside Korrith's technical assessment" },
    { id: "Art 21(2)(c)", title: "Business continuity and backup", notEvidenced: "in Korrith's technical scope (validated-recovery can evidence it), but the audit-evidence ledger does not carry that source yet -- an honest gap, not a failing conclusion." },
    { id: "Art 23", title: "Reporting obligations", outOfScope: "a regulatory-reporting process control outside Korrith's technical assessment" },
  ],
  // X1d -- NIST AI RMF (Govern / Map / Measure / Manage). The Measure/Manage technical-security functions are
  // agent-evidenced; Govern/Map are process/governance -> out-of-scope. Mostly out-of-scope/not-evidenced.
  "NIST AI RMF": [
    { id: "MEASURE 2.7", title: "AI system security and resilience (agent-safety self-attestation + AI attack surface)", agentEvidence: "agent-safety" },
    { id: "MEASURE 2.x (surface)", title: "AI attack-surface assessment (exposed endpoints, prompt-injection, shadow AI)", agentEvidence: "ai-attack-surface" },
    { id: "MANAGE 2.x", title: "AI risk treatment - tool/skill supply chain", agentEvidence: "tool-supply-chain" },
    { id: "GOVERN 1.x", title: "Policies, roles and accountability for AI risk", outOfScope: "an AI-governance/process control; Korrith does not technically assess it" },
    { id: "MAP 1.x", title: "Context, categorization and impact of the AI system", outOfScope: "an AI-context/process control outside Korrith's technical assessment" },
    { id: "GOVERN 6.x", title: "Third-party / supply-chain AI risk governance", outOfScope: "an AI-supply-chain governance/process control outside Korrith's technical assessment" },
  ],
};

// The SOLE constructor of a ControlEvidence. It returns "evidenced"/"partial" ONLY when covered phases yield
// real linked refs, so a fabricated evidenced (no linked validated finding) is unreachable. An out-of-scope
// control never becomes evidenced; an in-scope control with no covered phase reads not-evidenced (a real gap).
function assessControl(framework: AuditFramework, def: AuditControlDef, refsByPhase: Map<string, ControlEvidenceRef[]>, refsByAgentKey: Map<AgentEvidenceKey, ControlEvidenceRef[]>): ControlEvidence {
  if ("outOfScope" in def) {
    return { framework, controlId: def.id, title: def.title, state: "out-of-scope", reason: `${def.outOfScope} (not a gap -- Korrith does not evidence this control type).` };
  }
  if ("notEvidenced" in def) {
    return { framework, controlId: def.id, title: def.title, state: "not-evidenced", reason: def.notEvidenced };
  }
  // X1d -- agent-evidenced control: evidenced ONLY by a GROUNDED agent finding. An honest-unavailable agent
  // dimension (X1b/X1c not wired, X1a not-addressed) yields NO ref for its key, so the control reads
  // not-evidenced -- an honest-unavailable dimension evidences nothing.
  if ("agentEvidence" in def) {
    const refs = refsByAgentKey.get(def.agentEvidence) ?? [];
    if (refs.length === 0) {
      return { framework, controlId: def.id, title: def.title, state: "not-evidenced", reason: "in Korrith's AI-agent-security scope, but no GROUNDED agent finding evidences it yet -- an honest-unavailable agent dimension evidences nothing (an honest gap, never a failing conclusion)." };
    }
    return { framework, controlId: def.id, title: def.title, state: "evidenced", evidence: refs as NonEmptyRefs };
  }
  const coveredPhases = def.phases.filter((p) => (refsByPhase.get(p)?.length ?? 0) > 0);
  const refs: ControlEvidenceRef[] = coveredPhases.flatMap((p) => refsByPhase.get(p) ?? []);
  if (refs.length === 0) {
    return { framework, controlId: def.id, title: def.title, state: "not-evidenced", reason: "in Korrith's technical-security scope, but no validated finding evidences it yet -- close it by validating the mapped exposure types (an honest gap, never a failing conclusion)." };
  }
  const nonEmpty = refs as NonEmptyRefs;
  if (coveredPhases.length === def.phases.length) {
    return { framework, controlId: def.id, title: def.title, state: "evidenced", evidence: nonEmpty };
  }
  const uncoveredPhases = def.phases.filter((p) => !coveredPhases.includes(p));
  return { framework, controlId: def.id, title: def.title, state: "partial", evidence: nonEmpty, uncovered: `${uncoveredPhases.length} of ${def.phases.length} evidence angle(s) not yet validated: ${uncoveredPhases.join(", ")}` };
}

// The continuous audit-evidence for a scope. Grounds ONLY in the validated-exposure ledger (confirmed_live /
// emulated_benign_proof); a detected-but-unvalidated finding never reaches the ledger, so it can never
// evidence a control. Estate + client (the ledger is scope-bound). Read-only; no score.
export async function auditEvidenceForScope(orgId: string, scope: ActiveScope): Promise<AuditEvidence> {
  const ledger = await buildAssuranceLedger(orgId, scope);

  // Index the validated ledger by phase, as linked evidence refs.
  const refsByPhase = new Map<string, ControlEvidenceRef[]>();
  for (const l of ledger) {
    const ref: ControlEvidenceRef = { findingId: l.findingId, proofHash: l.proofHash, phaseLabel: l.phaseLabel, proven: l.proven, validatedAt: l.validatedAt, source: "validated-exposure-ledger" };
    const arr = refsByPhase.get(l.phase) ?? [];
    arr.push(ref);
    refsByPhase.set(l.phase, arr);
  }

  // X1d -- gather GROUNDED agent evidence, keyed by AgentEvidenceKey. An honest-unavailable agent dimension
  // (X1b/X1c not wired, X1a not-addressed) produces NO ref -> the mapped control reads not-evidenced. X1a is
  // the OPERATOR's OWN agent self-attestation (estate), so it evidences an AI-governance control only on the
  // estate scope; a client's AI-governance is evidenced only by X1b/X1c (mostly honest-unavailable today).
  const refsByAgentKey = new Map<AgentEvidenceKey, ControlEvidenceRef[]>();
  const addAgentRef = (key: AgentEvidenceKey, ref: ControlEvidenceRef) => {
    const a = refsByAgentKey.get(key) ?? [];
    a.push(ref);
    refsByAgentKey.set(key, a);
  };
  if (scope.kind === "estate") {
    const asp = owaspAgenticForScope(scope);
    for (const c of asp.controls) {
      if (c.state === "addressed" || c.state === "partial") {
        const ev = c.evidence[0];
        addAgentRef("agent-safety", { findingId: `X1a-${c.id}`, proofHash: `${ev.artifact}${ev.test ? ` · ${ev.test}` : ""}`, phaseLabel: "agent-safety self-attestation (X1a)", proven: `${c.id} ${c.state} — ${c.title}`, validatedAt: null, source: "agent-self-attestation" });
      }
    }
  }
  const x1b = await aiAgentPostureForScope(orgId, scope);
  if (x1b.exposedAiEndpoints.state === "available") {
    addAgentRef("ai-attack-surface", { findingId: "X1b-ai-attack-surface", proofHash: `endpoints:${x1b.exposedAiEndpoints.count}`, phaseLabel: "AI-agent posture (X1b)", proven: "the AI attack surface is assessed (exposed endpoints / prompt-injection / shadow-AI grounded from the AI-BOM)", validatedAt: null, source: "agent-posture" });
  }
  const x1c = await toolSkillSupplyChainForScope(orgId, scope);
  if (x1c.declaredToolsAndSkills.state === "available") {
    addAgentRef("tool-supply-chain", { findingId: "X1c-tool-supply-chain", proofHash: `declared:${x1c.declaredToolsAndSkills.count}`, phaseLabel: "AI-agent posture (X1c)", proven: "the AI tool/skill supply chain is assessed (declared tools/skills grounded from the AI-BOM ML-BOM)", validatedAt: null, source: "agent-posture" });
  }

  const frameworks: AuditFrameworkEvidence[] = AUDIT_FRAMEWORKS.map((framework) => {
    const controls = X3_FRAMEWORK_CONTROLS[framework].map((def) => assessControl(framework, def, refsByPhase, refsByAgentKey));
    const summary = {
      evidenced: controls.filter((c) => c.state === "evidenced").length,
      partial: controls.filter((c) => c.state === "partial").length,
      notEvidenced: controls.filter((c) => c.state === "not-evidenced").length,
      outOfScope: controls.filter((c) => c.state === "out-of-scope").length,
      total: controls.length,
    };
    return { framework, controls, summary };
  });

  const scopeLabel = scope.kind === "client" ? scope.clientName : "estate";
  const grcBundle: GrcEvidenceBundle = {
    producer: "korrith",
    kind: "validated-technical-evidence",
    scope: scope.kind === "client" ? "client" : "estate",
    scopeLabel,
    disclaimer: AUDIT_EVIDENCE_DISCLAIMER,
    controls: frameworks.flatMap((f) =>
      f.controls.map((c) => ({
        framework: c.framework,
        controlId: c.controlId,
        title: c.title,
        state: c.state,
        evidence: c.state === "evidenced" || c.state === "partial"
          ? c.evidence.map((e) => ({ findingId: e.findingId, proofHash: e.proofHash, phaseLabel: e.phaseLabel, proven: e.proven, validatedAt: e.validatedAt ? e.validatedAt.toISOString() : null, source: e.source }))
          : [],
      })),
    ),
  };

  return {
    scope: scope.kind === "client" ? "client" : "estate",
    scopeLabel,
    frameworks,
    grcBundle,
    note: "Validated technical findings mapped to control frameworks as EVIDENCE toward those controls. Korrith does not certify or conclude compliance, and it does not declare a control met -- those are audit conclusions. Most controls read partial / not-evidenced / out-of-scope: Korrith evidences a technical slice, and that honest-sparse picture is the truth, not a failure.",
  };
}

// The scannable channel copy of the audit-evidence, for the anti-overpromise framing guard (mirrors the Trust
// Center's framingTextOf). This is the HIGHEST-stakes framing surface: an auditor relies on it, so it must
// never carry an audit-conclusion word ("satisfied" / "compliant" / "certified" / "audit-passed" / a
// compliance score). It joins the note + each control's title + its reason / uncovered copy. It deliberately
// EXCLUDES the AUDIT_EVIDENCE_DISCLAIMER, which -- like the reliance language -- legitimately names the words
// it forbids elsewhere and is excluded from the channel scan.
export function controlEvidenceFramingText(audit: AuditEvidence): string {
  const parts: string[] = [audit.note];
  for (const f of audit.frameworks) {
    for (const c of f.controls) {
      parts.push(c.title);
      if (c.state === "partial") parts.push(c.uncovered);
      else if (c.state === "not-evidenced" || c.state === "out-of-scope") parts.push(c.reason);
    }
  }
  return parts.join("\n");
}
