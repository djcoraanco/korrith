import type { ActiveScope } from "@/lib/profile";
import { aiAgentPostureForScope, type AgentDimension, type TrifectaAssessment, type AiRiskAsiTag } from "@/lib/agents/ai-agent-posture";
import type { AsiId } from "@/lib/agents/agent-safety-posture";

/*
 * X1c -- LETHAL-TRIFECTA DEEPENING + TOOL/SKILL SUPPLY-CHAIN. It COMPOSES X1b's AI-agent posture (the AI-BOM's
 * real view of declared AI/ML tools/skills + shadow-AI connections, and the N-of-3 lethal trifecta) into an
 * agentic-supply-chain assessment: what tools/skills an agent can invoke, and their provenance. It re-implements
 * no detection and reuses X1a/X1b's ASI vocabulary. Client-scoped; read-only; zero migration; no score.
 *
 * UNVETTED != MALICIOUS (the core guard, type-level): a tool/skill being PRESENT-AND-UNVETTED / of
 * unknown-provenance is an observable FACT (no evidence needed). A tool/skill being COMPROMISED / MALICIOUS is
 * a CLAIM that requires real evidence. The ToolProvenance union types the compromised/malicious states with a
 * MANDATORY non-empty evidence tuple, so a confirmed-malicious with no evidence reference is UNREPRESENTABLE.
 * On current data (no malware/attestation producer) provenance is always unknown-provenance -- never rounded
 * up to malicious.
 *
 * GROUNDED vs HONEST-UNAVAILABLE: the DECLARED tools/skills count is grounded from the AI-BOM's ML-BOM +
 * shadow-AI (what the agent can invoke). The deeper questions -- per-tool vetted/unvetted, whether a tool is
 * compromised or over-permissioned, what each tool can actually do -- need a tool-attestation / live agent-
 * introspection producer that is NOT wired, so they read honest-unavailable-by-construction (no fabricated
 * tool inventory, no fabricated compromise).
 *
 * TRIFECTA DEEPENING (guards PRESERVED): X1c COMPOSES X1b's trifecta UNCHANGED (assessTrifecta -- confirmed
 * requires all three grounded, partial never borrows confirmed severity). The tool/skill supply-chain is the
 * INVOCATION SURFACE for the trifecta legs; it adds provenance CONTEXT, never a fabricated fourth confirmed leg.
 */

// The provenance FACTS -- observable without evidence. (compromised/malicious are CLAIMS, typed apart below.)
export const PROVENANCE_STATES = ["vetted", "unvetted", "unknown-provenance"] as const;
export type ProvenanceState = (typeof PROVENANCE_STATES)[number];

// A linked reference to real evidence that a tool/skill is compromised/malicious (a finding). Required to
// assert a malicious/compromised state -- the type below makes an unevidenced claim impossible.
export type ToolSkillEvidenceRef = { findingId: string; detail: string };

// A tool/skill provenance assessment. The union makes a FABRICATED MALICIOUS CLAIM UNREPRESENTABLE:
//   - vetted | unvetted | unknown-provenance are observable FACTS -- no evidence field;
//   - "compromised" and "malicious" REQUIRE a non-empty evidence tuple (a linked finding).
// There is no path to a compromised/malicious state without a real evidence reference; unknown-provenance is
// the honest default, never rounded up to malicious.
export type ToolProvenance =
  | { state: ProvenanceState; declaredCount: number; detail: string }
  | { state: "compromised"; declaredCount: number; evidence: [ToolSkillEvidenceRef, ...ToolSkillEvidenceRef[]] }
  | { state: "malicious"; declaredCount: number; evidence: [ToolSkillEvidenceRef, ...ToolSkillEvidenceRef[]] };

export type ToolSkillSupplyChain = {
  scope: "estate" | "client";
  scopeLabel: string;
  // GROUNDED: the declared tools/skills/connections the AI-BOM sees (what the agent can invoke).
  declaredToolsAndSkills: AgentDimension;
  // The provenance of the declared tools. On current data: unknown-provenance (a fact), NEVER malicious.
  provenance: ToolProvenance;
  // HONEST-UNAVAILABLE by construction (needs a tool-attestation / live agent-introspection producer):
  perToolProvenance: AgentDimension; // vetted vs unvetted per tool
  compromiseDetection: AgentDimension; // whether any tool is compromised / over-permissioned
  toolPermissions: AgentDimension; // what each tool / skill can actually do (blast radius of a tool)
  // X1b's lethal trifecta, COMPOSED UNCHANGED (N-of-3 guard preserved); the tools are its invocation surface.
  trifecta: TrifectaAssessment;
  trifectaNote: string;
  // Reuse X1a/X1b's ASI vocabulary (ASI08 supply chain + ASI02 tool misuse). Never a divergent enum.
  asiTags: AiRiskAsiTag[];
  aiIdentitySeam: string;
};

const introspectionNotWired = (what: string): AgentDimension => ({ state: "unavailable", reason: `no tool-attestation / agent-introspection producer is wired; this assesses ${what} once connected (it lights up from the real producer, no rework)` });

// The scannable channel copy of the tool/skill supply-chain, for the anti-overpromise framing guard. The
// load-bearing rules (unvetted != malicious; a partial trifecta is never confirmed) are enforced structurally
// by the ToolProvenance / TrifectaAssessment types + the state-driven render; this copy must additionally
// never ASSERT a tool malicious/compromised without evidence ("presumed/assumed/likely malicious"). It joins
// the trifecta note, the grounded/provenance detail, the honest-unavailable reasons, and the ASI bases.
export function toolSkillFramingText(tsc: ToolSkillSupplyChain): string {
  const parts: string[] = [tsc.trifectaNote];
  if (tsc.declaredToolsAndSkills.state === "available") parts.push(tsc.declaredToolsAndSkills.detail);
  if ("detail" in tsc.provenance) parts.push(tsc.provenance.detail);
  for (const d of [tsc.perToolProvenance, tsc.compromiseDetection, tsc.toolPermissions]) if (d.state === "unavailable") parts.push(d.reason);
  for (const t of tsc.asiTags) parts.push(t.basis);
  return parts.join("\n");
}

// The tool/skill supply-chain assessment for a scope. Composes X1b's AI-agent posture: the declared tools/
// skills (ML-BOM + shadow-AI) are grounded on the estate; a client reads honest-unavailable (the AI-BOM
// producer is estate-scoped). Read-only; no score.
export async function toolSkillSupplyChainForScope(orgId: string, scope: ActiveScope): Promise<ToolSkillSupplyChain> {
  const posture = await aiAgentPostureForScope(orgId, scope);
  const ml = posture.mlBomComponents;
  const shadow = posture.shadowAiGrants;
  const scopeLabel = scope.kind === "client" ? scope.clientName : "estate";

  // GROUNDED declared tools/skills: the ML-BOM components (declared AI/ML dependencies the agent can invoke) +
  // the shadow-AI connections. Grounded when the ML-BOM dimension is available; else honest-unavailable.
  let declaredToolsAndSkills: AgentDimension;
  let declaredCount = 0;
  const grounded = ml.state === "available";
  if (ml.state === "available") {
    const shadowN = shadow.state === "available" ? shadow.count : 0;
    declaredCount = ml.count + shadowN;
    declaredToolsAndSkills = { state: "available", count: declaredCount, detail: `${ml.count} declared AI/ML dependency component(s)${shadow.state === "available" ? ` + ${shadowN} shadow-AI connection(s)` : ""} the agent can invoke (AI-BOM ML-BOM${shadow.state === "available" ? " + shadow-AI" : ""})` };
  } else {
    declaredToolsAndSkills = { state: "unavailable", reason: ml.reason };
  }

  // PROVENANCE. On current data (no attestation / malware producer) the declared tools are UNKNOWN-PROVENANCE:
  // an observable fact (present, unattested), NEVER rounded up to malicious. compromised/malicious are
  // structurally unreachable here -- they require a real evidence reference the type demands.
  const provenance: ToolProvenance = grounded
    ? { state: "unknown-provenance", declaredCount, detail: `${declaredCount} declared tool/skill(s) are present but UNATTESTED -- their provenance is unknown (an observable fact). This is never assumed vetted, and never asserted compromised or malicious (that would require a real evidence reference).` }
    : { state: "unknown-provenance", declaredCount: 0, detail: "no declared tools/skills are grounded for this scope yet (the AI-BOM producer is estate-scoped); provenance is honest-unavailable, never a fabricated clean or a fabricated malicious." };

  return {
    scope: scope.kind === "client" ? "client" : "estate",
    scopeLabel,
    declaredToolsAndSkills,
    provenance,
    // The introspection-dependent dimensions: honest-unavailable by construction (no producer flips them).
    perToolProvenance: introspectionNotWired("the vetted / unvetted provenance of each declared tool or skill"),
    compromiseDetection: introspectionNotWired("whether any tool / skill is compromised or over-permissioned (a claim that needs real evidence, never inferred from mere presence)"),
    toolPermissions: introspectionNotWired("what each tool / skill can actually do -- the blast radius of a compromised tool"),
    // X1b's trifecta, composed UNCHANGED (the N-of-3 + no-borrowed-severity guards are preserved).
    trifecta: posture.trifecta,
    trifectaNote: "The lethal-trifecta legs (private-data access, untrusted-content ingestion, external egress) are invoked THROUGH the declared tools/skills -- the supply chain is the invocation surface. The trifecta remains N-of-3 (a confirmed trifecta needs all three grounded); the tool/skill dimension adds provenance context, never a fabricated fourth confirmed leg.",
    // ASI vocabulary reuse: ASI08 (supply chain) + ASI02 (tool misuse), grounded where declared tools are observed.
    asiTags: [
      { id: "ASI08" as AsiId, state: grounded ? "grounded" : "unavailable", basis: grounded ? "declared AI/ML tools/skills + shadow-AI connections form the agent supply chain; provenance is unattested (unknown), never asserted malicious" : "the AI-BOM has not run for this scope; the agent supply chain is honest-unavailable (nothing observed)" },
      { id: "ASI02" as AsiId, state: grounded ? "grounded" : "unavailable", basis: grounded ? "unvetted tools/skills are the tool-misuse surface; whether any is over-permissioned or compromised needs live agent introspection (honest-unavailable)" : "the AI-BOM has not run for this scope; the tool-misuse surface is honest-unavailable" },
    ],
    aiIdentitySeam: posture.aiIdentitySeam,
  };
}
