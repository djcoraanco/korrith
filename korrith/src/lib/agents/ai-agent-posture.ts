import type { ActiveScope } from "@/lib/profile";
import { aiBomState, type AiBomStateInfo } from "@/lib/agents/ai-bom";
import { ASI_IDS, type AsiId } from "@/lib/agents/agent-safety-posture";

/*
 * X1b -- CLIENT AI-AGENT / MCP DISCOVERY + AGENT-RISK POSTURE. A per-client AI-risk lens that COMPOSES the
 * existing AI-BOM grounded signal (exposed model endpoints, leaked LLM keys, prompt-injection surface, shadow
 * AI, ML-BOM) + a PARTIAL lethal-trifecta observation + the honest-unavailable live-discovery scaffold. It
 * DEEPENS ai-bom (it re-implements no key/endpoint/shadow-AI/ML-BOM detection) and rebuilds none of C3's
 * non-AI machine-identity work. Read-only; zero migration; moves no posture score.
 *
 * HONEST SCAFFOLD (stated design, like C3): live discovery of a client's shadow agents / MCP servers / agent
 * identities needs an agent-discovery producer that is NOT wired, so those dimensions read honest-unavailable
 * today -- BY CONSTRUCTION (the Unavailable variant carries no value field, so a fabricated agent/MCP inventory
 * is unrepresentable). What is grounded today is what the AI-BOM already sees.
 *
 * SCOPE (the honest reality): the AI-BOM producer is ESTATE-scoped / host-internal -- so the grounded signal
 * is available on the ESTATE scope, and a CLIENT scope reads honest-unavailable until that client's host agent
 * is enrolled (the same client-host-agent gate ai-bom already uses). X1b is scope-aware: estate grounds the
 * partial trifecta from the real ai-bom scan; a client reads the honest scaffold. (X1a is Korrith's OWN
 * estate-scoped agent self-attestation; X1b is the assessed environment's AI ATTACK SURFACE. Different lenses.)
 *
 * THE LETHAL TRIFECTA AS "N OF 3", NEVER A FABRICATED CONFIRM (the key guard): the trifecta is three
 * components -- private-data access, untrusted-content ingestion, external egress -- each observed or honest-
 * unavailable. The TrifectaAssessment union types "confirmed" so it is ONLY constructible when ALL THREE are
 * genuinely observed; a 2-of-3 is a "partial" that is STRUCTURALLY INCAPABLE of rendering as confirmed.
 * Private-data access needs live agent introspection (which tool/IAM binding an endpoint actually has), so it
 * reads honest-unavailable today -- meaning a confirmed trifecta cannot be asserted from static signal at all.
 *
 * X1b / C3 / X1a SEAM (held): C3 = NON-AI machine identity (excludes AI-SaaS via the shared AI_SAAS_RE); X1b =
 * the AI lane (agents / MCP / AI-SaaS shadow-AI), counting what C3 excludes -- no overlap, no rebuild. X1b
 * reuses X1a's ASI01-ASI10 vocabulary (one consistent agentic-risk language), never a divergent enum.
 */

// A posture dimension (the C3 NhiDimension shape; no shared Unavailable<T> generic exists in the codebase).
// AVAILABLE carries a real observed count (0 = honest-empty: the producer ran, none found). UNAVAILABLE
// carries only a reason and NO value field -- so a not-wired dimension can NEVER emit a fabricated count or a
// fabricated inventory.
export type AgentDimension = { state: "available"; count: number; detail: string } | { state: "unavailable"; reason: string };

// ---- the lethal trifecta ----------------------------------------------------------------------

export const TRIFECTA_COMPONENTS = ["private-data-access", "untrusted-content-ingestion", "external-egress"] as const;
export type TrifectaComponent = (typeof TRIFECTA_COMPONENTS)[number];

// A single trifecta component: observed from real signal, or honest-unavailable (needs live agent
// introspection). basis states what grounds (or would ground) it -- never decorative.
export type ObservedState = "observed" | "unavailable";
export type TrifectaLeg = { component: TrifectaComponent; state: ObservedState; basis: string };

// The trifecta assessment. The union makes a FABRICATED CONFIRM UNREPRESENTABLE:
//   - "confirmed" REQUIRES a three-leg tuple AND componentsObserved literal 3 -- and the ONLY constructor
//     (assessTrifecta) returns it solely in the branch where all three legs are observed;
//   - "partial" carries componentsObserved 0 | 1 | 2 -- it has no way to assert "confirmed";
//   - "unavailable" is when the AI surface itself is not grounded (a client with no producer wired).
// There is no field on a partial/unavailable that can express a confirmed lethal trifecta.
export type TrifectaAssessment =
  | { state: "confirmed"; legs: [TrifectaLeg, TrifectaLeg, TrifectaLeg]; componentsObserved: 3; note: string }
  | { state: "partial"; legs: [TrifectaLeg, TrifectaLeg, TrifectaLeg]; componentsObserved: 0 | 1 | 2; note: string }
  | { state: "unavailable"; reason: string };

// The ONLY constructor. Computes the observed count from the legs; returns "confirmed" ONLY when all three are
// observed, else "partial" with the honest count. A confirmed trifecta is therefore unreachable unless every
// component is genuinely grounded -- there is no path that rounds a partial up.
export function assessTrifecta(legs: [TrifectaLeg, TrifectaLeg, TrifectaLeg]): TrifectaAssessment {
  const observed = legs.filter((l) => l.state === "observed").length;
  if (observed === 3) return { state: "confirmed", legs, componentsObserved: 3, note: "all three lethal-trifecta components are observed on this AI surface" };
  return { state: "partial", legs, componentsObserved: observed as 0 | 1 | 2, note: `${observed} of 3 lethal-trifecta components observed (a confirmed trifecta needs all three; private-data access needs live agent introspection)` };
}

// ---- the OWASP-Agentic client mapping (reuses X1a's ASI01-ASI10 vocabulary) --------------------

// An observed client AI-risk mapped to the SHARED ASI vocabulary. grounded = X1b observed a real risk that
// maps to this ASI item; unavailable = either no such risk was observed, or the item needs live agent
// introspection / governance visibility that no producer provides (ASI01/05/09/10). Never a fabricated pass.
export type AiRiskAsiTag = { id: AsiId; state: "grounded" | "unavailable"; basis: string };

// The ASI items X1b's static AI-surface signal cannot speak to at all -- they concern how an agent is
// GOVERNED / its control loop / multi-agent topology, which needs live agent introspection (that is X1a's
// self-attestation lane for our OWN agent, not observable in a client's surface). Honest-unavailable by
// construction, on every scope.
const ASI_NEEDS_INTROSPECTION: Record<string, string> = {
  ASI01: "an agent's authorization / control loop is not observable from the AI attack surface; it needs live agent introspection",
  ASI05: "multi-agent topology / cascade behaviour is not observable from static signal; it needs live agent-discovery",
  ASI09: "an agent's governance / traceability is not observable from the outside; it needs live agent introspection",
  ASI10: "an agent's human-in-the-loop controls are not observable from the outside; they need live agent introspection",
};

// ---- the posture ------------------------------------------------------------------------------

export type AiAgentPosture = {
  scope: "estate" | "client";
  scopeLabel: string;
  // GROUNDED today from the AI-BOM (estate-scoped producer). On a client scope these read honest-unavailable
  // until that client's host agent is enrolled.
  exposedAiEndpoints: AgentDimension;
  leakedLlmKeys: AgentDimension; // count only -- the FACT of a key, never its value (secret-never-read)
  overPrivilegedAiAccounts: AgentDimension;
  shadowAiGrants: AgentDimension; // the AI-SaaS lane (AI_SAAS_RE); honest-unavailable when the IdP is not wired
  mlBomComponents: AgentDimension;
  // The partial lethal-trifecta observation (grounded legs + honest-unavailable legs; never a fabricated confirm).
  trifecta: TrifectaAssessment;
  // HONEST-UNAVAILABLE by construction until an agent-discovery producer is wired (no fabricated inventory):
  liveAgentInventory: AgentDimension;
  mcpServerInventory: AgentDimension;
  agentIdentities: AgentDimension;
  agentPermissions: AgentDimension;
  agentBlastRadius: AgentDimension;
  // The client's observed agent risks mapped to the SHARED ASI01-ASI10 vocabulary (grounded where real).
  asiTags: AiRiskAsiTag[];
  // The seam, stated on the object so the boundary is legible.
  aiIdentitySeam: string;
};

const AI_SEAM = "The AI lane (AI agents, MCP servers, AI-SaaS shadow-AI) is X1b/ai-bom's; non-AI machine identity is C3's (nhi-posture, which excludes AI-SaaS via the shared AI_SAAS_RE). X1a is Korrith's OWN agent self-attestation (estate); X1b is the assessed environment's AI attack surface (per client).";
const producerNotWired = (what: string): AgentDimension => ({ state: "unavailable", reason: `no agent-discovery producer is wired; this dimension assesses ${what} once connected (it lights up live from the real producer, no rework)` });

// Map the AI-BOM-observed risks to the shared ASI vocabulary. grounded when the underlying risk is really
// observed; unavailable otherwise (either not observed on this surface, or -- for ASI01/05/09/10 -- not
// observable without live agent introspection). Reuses X1a's ASI_IDS, never a divergent enum.
function asiTagsFor(grounded: boolean, s: AiBomStateInfo | null): AiRiskAsiTag[] {
  const injection = grounded && !!s?.promptInjection;
  const endpoints = grounded && (s?.endpointCount ?? 0) > 0;
  const keys = grounded && (s?.keyCount ?? 0) > 0;
  const overPriv = grounded && (s?.overPrivilegedCount ?? 0) > 0;
  const shadow = grounded && (s?.shadowAiCount ?? 0) > 0;
  const supply = grounded && ((s?.shadowAiCount ?? 0) > 0 || (s?.componentCount ?? 0) > 0);
  const notObserved = "no risk mapping to this item was observed in the assessed AI surface (assessed, not a fabricated pass)";
  const groundedTag = (id: AsiId, on: boolean, basis: string): AiRiskAsiTag =>
    on ? { id, state: "grounded", basis } : { id, state: "unavailable", basis: grounded ? notObserved : "the AI-BOM has not run for this scope (client host agent not enrolled); nothing is observed" };

  return ASI_IDS.map((id): AiRiskAsiTag => {
    if (ASI_NEEDS_INTROSPECTION[id]) return { id, state: "unavailable", basis: ASI_NEEDS_INTROSPECTION[id] };
    switch (id) {
      case "ASI02": return groundedTag(id, injection && endpoints, "an injection-exposed, externally-reachable model endpoint is the tool-misuse path");
      case "ASI03": return groundedTag(id, overPriv, "an over-privileged AI service account is observed");
      case "ASI04": return groundedTag(id, endpoints, "an exposed model/inference endpoint can be abused for cost / compute abuse");
      case "ASI06": return groundedTag(id, keys, "a leaked LLM/provider key lets an attacker impersonate the AI identity");
      case "ASI07": return groundedTag(id, injection, "a prompt-injection-exposed endpoint accepts untrusted generation input");
      case "ASI08": return groundedTag(id, supply, "unsanctioned AI-SaaS (shadow AI) and/or ML-BOM components are observed");
      default: return { id, state: "unavailable", basis: notObserved };
    }
  });
}

// The client AI-agent risk posture for a scope. ESTATE grounds the real ai-bom signal + the partial trifecta;
// a CLIENT reads the honest scaffold (the ai-bom producer is estate-scoped; a client lights up when its host
// agent is enrolled). Discovery dimensions are honest-unavailable on both scopes (no producer). No score.
export async function aiAgentPostureForScope(orgId: string, scope: ActiveScope): Promise<AiAgentPosture> {
  const isEstate = scope.kind === "estate";
  const scopeLabel = isEstate ? "estate" : scope.clientName;

  // The AI-BOM producer is estate-scoped/host-internal. On a client scope it is honest-unavailable (nothing is
  // attributed to the client from the estate scan) until that client's host agent is enrolled.
  const state = isEstate ? await aiBomState(orgId) : null;
  const grounded = isEstate && state != null && state.status !== "unavailable";

  const clientGate = "the AI-BOM producer is estate-scoped (host-internal); this client's host agent is not enrolled, so its AI surface is honest-unavailable (never attributed from the estate scan)";
  const notScanned = "the AI-BOM has not run (or was unavailable); this reads honest-unavailable, never a fabricated clean";
  const groundedDim = (count: number, detail: string): AgentDimension => ({ state: "available", count, detail });
  const ungroundedReason = isEstate ? notScanned : clientGate;

  // Grounded dimensions from the AI-BOM state (estate). A present scan (found/clean/not-applicable) is a real
  // count (0 = honest-empty: the scanner ran, none found). shadow-AI needs the IdP wired, else unavailable.
  const exposedAiEndpoints: AgentDimension = grounded ? groundedDim(state!.endpointCount, "exposed model / inference endpoint(s) (AI-BOM)") : { state: "unavailable", reason: ungroundedReason };
  const leakedLlmKeys: AgentDimension = grounded ? groundedDim(state!.keyCount, "leaked LLM / provider key(s) (AI-BOM, masked -- the fact of a key, never its value)") : { state: "unavailable", reason: ungroundedReason };
  const overPrivilegedAiAccounts: AgentDimension = grounded ? groundedDim(state!.overPrivilegedCount, "over-privileged AI service account(s) (AI-BOM)") : { state: "unavailable", reason: ungroundedReason };
  const shadowAiGrants: AgentDimension = grounded
    ? (state!.shadowAvailable ? groundedDim(state!.shadowAiCount, "unsanctioned AI-SaaS OAuth grant(s) -- shadow AI (AI-BOM, AI_SAAS_RE lane)") : { state: "unavailable", reason: "the IdP OAuth producer is not wired; shadow-AI grants are honest-unavailable (never a fabricated clean)" })
    : { state: "unavailable", reason: ungroundedReason };
  const mlBomComponents: AgentDimension = grounded ? groundedDim(state!.componentCount, "AI/ML dependency component(s) in the CycloneDX ML-BOM (AI-BOM)") : { state: "unavailable", reason: ungroundedReason };

  // The partial lethal-trifecta. On a grounded (estate) surface: external egress + untrusted-content ingestion
  // are observed from the AI-BOM; private-data access is honest-unavailable (needs live agent introspection),
  // so the assessment can never be "confirmed" from static signal. On an ungrounded surface the whole trifecta
  // is unavailable (never a fabricated partial).
  let trifecta: TrifectaAssessment;
  if (!grounded) {
    trifecta = { state: "unavailable", reason: `${ungroundedReason}; the lethal-trifecta components cannot be observed without a grounded AI surface` };
  } else {
    const egress: TrifectaLeg = { component: "external-egress", state: state!.endpointCount > 0 ? "observed" : "unavailable", basis: state!.endpointCount > 0 ? "an externally-exposed model/inference endpoint is observed (AI-BOM)" : "no externally-exposed model endpoint observed on this surface" };
    const untrusted: TrifectaLeg = { component: "untrusted-content-ingestion", state: state!.promptInjection ? "observed" : "unavailable", basis: state!.promptInjection ? "a prompt-injection-exposed endpoint accepts untrusted generation input (AI-BOM)" : "no prompt-injection-exposed endpoint observed on this surface" };
    const privateData: TrifectaLeg = { component: "private-data-access", state: "unavailable", basis: "which tool / IAM binding an endpoint actually has is not observable from static signal; it needs live agent introspection (honest-unavailable)" };
    trifecta = assessTrifecta([privateData, untrusted, egress]);
  }

  return {
    scope: isEstate ? "estate" : "client",
    scopeLabel,
    exposedAiEndpoints,
    leakedLlmKeys,
    overPrivilegedAiAccounts,
    shadowAiGrants,
    mlBomComponents,
    trifecta,
    // The discovery scaffold: no producer -> honest-unavailable on every scope (no input can fabricate these).
    liveAgentInventory: producerNotWired("the live inventory of AI agents running in this environment"),
    mcpServerInventory: producerNotWired("the inventory of MCP servers and their exposed tools"),
    agentIdentities: producerNotWired("the identities each AI agent runs as"),
    agentPermissions: producerNotWired("the permissions / tool scopes each agent holds"),
    agentBlastRadius: producerNotWired("the blast radius of a compromised agent (what it can reach and act on)"),
    asiTags: asiTagsFor(grounded, state),
    aiIdentitySeam: AI_SEAM,
  };
}
