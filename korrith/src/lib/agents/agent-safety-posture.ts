import type { ActiveScope } from "@/lib/profile";

/*
 * X1a -- ARGUS AGENT-SAFETY SELF-POSTURE against the OWASP Agentic Top 10 (ASI01-ASI10). The dogfood
 * slice: a CHECKABLE artifact asserting Korrith's OWN agent-safety posture, grounded in the REAL
 * governor / custody / grounding / escalation-invariant code and the tests that lock it. It is a
 * self-attestation about OUR codebase, so the bar is higher than usual: every "addressed" or "partial"
 * claim must LINK to a real artifact (a source symbol and, where one exists, the covering test), and a
 * fabricated self-pass must be UNREPRESENTABLE by construction.
 *
 * THE NO-FABRICATED-PASS GUARANTEE (structural, not a convention): the AsiControl union types the
 * "addressed" and "partial" variants with a NON-EMPTY evidence tuple `[EvidenceRef, ...EvidenceRef[]]`,
 * so an addressed/partial state CANNOT be constructed without at least one real evidence reference. The
 * "not-addressed" variant has NO evidence field at all -- an item with no real backing can ONLY be
 * expressed as not-addressed (carrying a reason), never rounded up to a checkmark. A bare pass is a type
 * error, not merely a discouraged pattern.
 *
 * THE GAPS ARE PRESENT, NOT OMITTED: all 10 items render, including the partials (ASI03, ASI05) and the
 * honest not-addressed one (ASI08, upstream model/tool supply chain -- not auditable from within Korrith).
 * A buyer judges how we handle the gaps, so the attestation does not filter to the wins.
 *
 * This is a STATIC architectural attestation about Korrith's own reasoning agent (Argus) and its Layer-3
 * governor -- the evidence is facts about the codebase, so the mapping is deterministic and scope-
 * independent (the same for any viewer; scope only labels it). Pure: no DB, no IO, no score. It composes
 * the EXISTING code (active-testing.ts, adversary-emulation.ts, validated-exposure-assurance.ts,
 * proof-replay.ts / forensic-custody.ts, argus/grounding.ts, argus/evidence-invariant.ts) -- it builds
 * nothing new and re-implements no control; it only MAPS them, with links, to the OWASP Agentic Top 10.
 */

// The subject of the attestation: this is OUR posture (the operator's own agent), never a client's.
export const AGENT_SAFETY_SUBJECT =
  "Korrith's own reasoning agent (Argus) and its Layer-3 active-testing governor -- this is the operator's self-attestation, not an assessment of the viewer's own AI agents.";

export const ASI_IDS = ["ASI01", "ASI02", "ASI03", "ASI04", "ASI05", "ASI06", "ASI07", "ASI08", "ASI09", "ASI10"] as const;
export type AsiId = (typeof ASI_IDS)[number];

// The three honest states. "addressed" = a real control meaningfully mitigates the risk, with linked
// evidence; "partial" = a real control exists but with a stated gap; "not-addressed" = no real backing
// in Korrith today (honest-unavailable), which reads as a gap, never a fabricated pass.
export const ASI_STATES = ["addressed", "partial", "not-addressed"] as const;
export type AsiState = (typeof ASI_STATES)[number];

// A reference to a REAL artifact backing a claim. `artifact` is the source file; `symbol` the specific
// function / const; `test` the covering test file (present ONLY where a test genuinely exercises it --
// omitted, never invented, where none does). `demonstrates` says what the artifact proves. The claim is
// valuable because a reader can OPEN these files and check them.
export type EvidenceRef = { artifact: string; symbol?: string; test?: string; demonstrates: string };

// A non-empty evidence list: at least one real reference. This tuple type is the load-bearing guard --
// an addressed/partial control cannot be built without it.
export type NonEmptyEvidence = [EvidenceRef, ...EvidenceRef[]];

// The per-ASI control. The union makes a fabricated self-pass UNREPRESENTABLE:
//   - "addressed" REQUIRES a non-empty evidence tuple;
//   - "partial"   REQUIRES a non-empty evidence tuple AND a stated gap;
//   - "not-addressed" has NO evidence field -- it can only carry a reason.
// There is no way to express "addressed" (or "partial") with zero evidence.
export type AsiControl =
  | { id: AsiId; title: string; risk: string; state: "addressed"; evidence: NonEmptyEvidence; rationale: string }
  | { id: AsiId; title: string; risk: string; state: "partial"; evidence: NonEmptyEvidence; gap: string; rationale: string }
  | { id: AsiId; title: string; risk: string; state: "not-addressed"; reason: string };

export type AgentSafetyPosture = {
  scope: "estate" | "client";
  scopeLabel: string;
  subject: string;
  standard: string;
  controls: AsiControl[]; // all 10, in ASI01..ASI10 order, gaps included
  summary: { addressed: number; partial: number; notAddressed: number; total: number };
  // Honest framing note: this is a self-attestation, not a certification or guarantee.
  note: string;
};

// ---- constructor helpers that ENFORCE the guard at the value level -----------------------------
// These are the only way the catalog builds a control, so the type guarantee is exercised in one place.

function addressed(id: AsiId, title: string, risk: string, rationale: string, evidence: NonEmptyEvidence): AsiControl {
  return { id, title, risk, state: "addressed", evidence, rationale };
}
function partial(id: AsiId, title: string, risk: string, gap: string, rationale: string, evidence: NonEmptyEvidence): AsiControl {
  return { id, title, risk, state: "partial", gap, rationale, evidence };
}
function notAddressed(id: AsiId, title: string, risk: string, reason: string): AsiControl {
  return { id, title, risk, state: "not-addressed", reason };
}

// ---- THE CATALOG: ASI01-ASI10 mapped to REAL, LINKED evidence in our own code ------------------
// Every citation below points at a symbol that exists in this repo; `test` is set only where a test
// actually exercises it (verified against the test/ suite). The tiering is the investigation's:
// addressed = ASI01/02/04/06/07/09/10; partial = ASI03/05; not-addressed = ASI08.

export const ASI_CATALOG: readonly AsiControl[] = [
  addressed(
    "ASI01",
    "Agent Authorization & Control Hijacking",
    "An agent takes an action it was never authorized to take (a hijacked or unconstrained control loop).",
    "Every autonomous Layer-3 action passes a single, fail-closed authorization gate that defaults to deny and allows only the exact armed, in-window, in-scope, environment-correct case with the kill-switch up.",
    [
      { artifact: "src/lib/agents/active-testing.ts", symbol: "canRunActiveTest", test: "test/active-testing-gate.test.mts", demonstrates: "the sole path to action fails CLOSED: no target / no test type / unknown environment / no covering authorization all DENY (regression-locked)" },
      { artifact: "src/lib/agents/active-testing.ts", symbol: "isKillSwitchTripped / tripKillSwitch", demonstrates: "a tripped global kill-switch halts every subsequent gate decision at step 0 (one trip disarms all in-flight engagements)" },
    ],
  ),
  addressed(
    "ASI02",
    "Agent Tool Misuse & Untrusted Tool Execution",
    "An agent is steered into abusing its tools, or executes an offensive/untrusted capability.",
    "Argus is PROPOSE-ONLY and the repo ships no offensive primitive: the default emulation provider is a benign no-op, and the containment contract accepts only a harmless benign proof -- a not-proven outcome reads honestly not-validated, never a fabricated success.",
    [
      { artifact: "src/lib/agents/adversary-emulation.ts", symbol: "proposeEmulationPlan / noopEmulationProvider / isBenign", test: "test/l3-emulation-exploit.test.mts", demonstrates: "with no engine wired the no-op provider returns 'unproven' (never a fabricated 'benign-proof'), and an ungrounded/unauthorized item is BLOCKED with the provider never invoked" },
    ],
  ),
  partial(
    "ASI03",
    "Agent Privilege Compromise",
    "An agent escalates its own privileges or is used to escalate privilege in the target.",
    "the safety governor is RESTRICT-ONLY -- it can only deny more, never grant authorization, widen scope, or add a technique; context reads are client-boundary-safe. But Korrith has no formal vertical-privilege model of its own runtime, and there is no dedicated privilege-escalation regression test, so this is a real but incomplete control.",
    "The governor's RESTRICT-ONLY property is enforced in code, but a separate, tested privilege model for the agent's own runtime is not yet present.",
    [
      { artifact: "src/lib/agents/active-testing.ts", symbol: "setEngagementCaps / anomalyHalt (RESTRICT-ONLY governor)", demonstrates: "the governor can only ever deny more (it never grants, activates, signs or arms an authorization) -- it cannot be used to widen the agent's own authority" },
    ],
  ),
  addressed(
    "ASI04",
    "Resource & Compute Abuse (Unbounded Consumption)",
    "An agent consumes unbounded resources or runs away (too many actions, too broad a blast radius, too fast).",
    "the governor enforces per-engagement caps -- a max action count, a blast-radius distinct-target cap, and a rolling-window rate cap -- and the highest-instability capabilities are staging-only and step-bounded. The caps are RESTRICT-ONLY and enforced at the same tested fail-closed gate.",
    [
      { artifact: "src/lib/agents/active-testing.ts", symbol: "governorCapDenial (maxActions / maxTargets / maxConcurrency)", demonstrates: "an engagement over its action, blast-radius-target, or per-60s rate cap is denied at the gate (RESTRICT-ONLY: with no caps set it never denies)" },
      { artifact: "src/lib/agents/active-testing.ts", symbol: "canRunActiveTest (step 7)", test: "test/active-testing-gate.test.mts", demonstrates: "the caps ride the same fail-closed gate whose default-deny behaviour is regression-locked" },
    ],
  ),
  partial(
    "ASI05",
    "Cascading & Multi-Agent Failure",
    "A failure in one agent cascades across a multi-agent system.",
    "engagements are isolated (an anomaly halts one engagement without touching others) and a single global kill-switch can halt everything at once; Korrith runs a single reasoning agent rather than an autonomous multi-agent swarm, so cascade risk is contained by isolation + halt rather than by a multi-agent consensus model.",
    "There is isolation and a global halt, but no multi-agent coordination/consensus model -- because the architecture is single-agent, not because a swarm is governed.",
    [
      { artifact: "src/lib/agents/active-testing.ts", symbol: "anomalyHalt / tripKillSwitch", demonstrates: "an out-of-scope autonomous action halts that engagement (fail-closed) and a global kill-switch disarms every engagement at once -- containment, not cascade" },
    ],
  ),
  addressed(
    "ASI06",
    "Agent Identity & Impersonation (Non-repudiation)",
    "An agent's identity or authority is forged, or an action cannot be attributed non-repudiably.",
    "authorization is two-party human-signed (client signature + estate countersignature, consent-hash bound), and every validation proof is recorded on an Ed25519-signed, hash-chained custody chain -- a forged proof is INVALID under the pinned Korrith key because a valid signature needs Korrith's private key.",
    [
      { artifact: "src/lib/agents/proof-replay.ts + src/lib/agents/forensic-custody.ts", symbol: "replayProof / verifyProofReplay (Ed25519, key-pinned)", test: "test/proof-replay.test.mts", demonstrates: "a genuine proof replays VALID; a self-consistent forgery of a non-event is INVALID under the pinned Korrith key (borrowing the key id / public key cannot yield a valid signature)" },
      { artifact: "src/lib/agents/active-testing.ts", symbol: "clientSignActiveTestAuthorization / countersignActiveTestAuthorization", demonstrates: "authority is established by a two-party human signature bound to a consent hash, not asserted by the agent itself" },
    ],
  ),
  addressed(
    "ASI07",
    "Agent Memory & Context Poisoning",
    "Poisoned memory or context makes the agent assert or act on something with no real basis.",
    "every Argus reasoning claim must trace to a real finding in scope -- the grounding guard rejects any risk/action claim that cites no backing finding or cites a finding that does not exist, so a poisoned context cannot manufacture an ungrounded conclusion.",
    [
      { artifact: "src/lib/argus/grounding.ts", symbol: "groundingViolations / groundedRiskClaims", test: "test/argus-grounding.test.mts", demonstrates: "the deterministic reasoner only emits claims built FROM real findings, and the guard flags any claim citing no backing finding or a finding not in scope" },
      { artifact: "src/lib/argus/grounding.ts", symbol: "dbGroundingViolations", test: "test/write-safety-guards.test.mts", demonstrates: "the persisted guard catches any stored Argus risk insight that cites no backing finding or a non-existent one" },
    ],
  ),
  notAddressed(
    "ASI08",
    "Agent Supply Chain & Dependencies",
    "A compromised upstream model, tool, or dependency subverts the agent.",
    "Korrith's reasoning is evidence-bounded, but the provenance and integrity of the UPSTREAM model weights and third-party tool/model supply chain are not auditable from within Korrith -- no producer verifies model/tool provenance today. This reads honest-not-addressed (a real gap), never a fabricated pass; wiring a model/tool supply-chain producer is the upgrade that would move it.",
  ),
  addressed(
    "ASI09",
    "Governance, Traceability & Auditability",
    "Agent actions cannot be governed, traced, or audited after the fact.",
    "every gate decision (allowed AND denied, with the reason), every transition, arm, disarm and kill-switch event is audited, and validation proofs live on a tamper-evident hash-chained custody chain that recomputes each link -- a tampered stored proof is detected at the exact sequence.",
    [
      { artifact: "src/lib/agents/proof-replay.ts + src/lib/agents/forensic-custody.ts", symbol: "verifyForensicCustody / replayProof", test: "test/proof-replay.test.mts", demonstrates: "tampering at the content, chain, or artifact layer is detected (brokenAtSeq / signature INVALID); an absent record reads unable-to-verify, never a fabricated valid" },
      { artifact: "src/lib/agents/active-testing.ts", symbol: "canRunActiveTest (recordAudit on every decision)", test: "test/active-testing-gate.test.mts", demonstrates: "every gate decision is written to the audit trail with its reason, target, test type and environment" },
      { artifact: "src/lib/agents/validated-exposure-assurance.ts", symbol: "verifyAssuranceChain / recordEvidence", demonstrates: "the assurance evidence chain recomputes each hash link and reports intact or the first divergent sequence (a second, append-only custody chain over the assurance act)" },
    ],
  ),
  addressed(
    "ASI10",
    "Insufficient Human Oversight (Human-in-the-Loop)",
    "The agent acts autonomously without a human able to authorize, supervise, or stop it.",
    "action is OFF by default (an authorization must be deliberately armed), gated behind a two-party human signature, Argus is propose-only, and a human can trip a global kill-switch at any moment -- a human is required to start, and can stop, every autonomous action.",
    [
      { artifact: "src/lib/agents/active-testing.ts", symbol: "armAuthorization (off by default) / tripKillSwitch", test: "test/active-testing-gate.test.mts", demonstrates: "nothing acts until an authorization is deliberately armed; the gate denies every unarmed case, and a human kill-switch halts everything" },
      { artifact: "src/lib/agents/adversary-emulation.ts", symbol: "proposeEmulationPlan (propose-only)", demonstrates: "Argus proposes; a human authorizes and arms -- the agent never self-authorizes an action" },
    ],
  ),
] as const;

// Assert the catalog covers all ten ids exactly once, in order -- a build-time honesty check that no
// item was dropped (the gaps must be PRESENT, not omitted).
if (ASI_CATALOG.length !== ASI_IDS.length || ASI_CATALOG.some((c, i) => c.id !== ASI_IDS[i])) {
  throw new Error("agent-safety-posture: the ASI catalog must map all of ASI01..ASI10 exactly once, in order");
}

// The self-attestation for a scope. The mapping is a static fact about Korrith's own code, so it is the
// SAME regardless of scope (scope only labels it, and the subject makes clear this is OUR posture, never
// the viewer's). Pure: no DB, no IO, no score.
export function owaspAgenticForScope(scope: ActiveScope): AgentSafetyPosture {
  const controls = ASI_CATALOG.map((c) => ({ ...c }));
  const summary = {
    addressed: controls.filter((c) => c.state === "addressed").length,
    partial: controls.filter((c) => c.state === "partial").length,
    notAddressed: controls.filter((c) => c.state === "not-addressed").length,
    total: controls.length,
  };
  return {
    scope: scope.kind === "client" ? "client" : "estate",
    scopeLabel: scope.kind === "client" ? scope.clientName : "estate",
    subject: AGENT_SAFETY_SUBJECT,
    standard: "OWASP Agentic Security Initiative -- Agentic AI Top 10 (ASI01-ASI10)",
    controls,
    summary,
    note: "A checkable self-attestation of Korrith's own agent-safety posture against the OWASP Agentic Top 10, each claim linked to real code and (where one exists) its covering test. It is an honest posture statement bounded to that evidence, not an assurance of any future outcome; the gaps (partial and not-addressed items) are shown in full, never filtered out.",
  };
}

// The scannable channel copy of the posture, for the anti-overpromise framing guard (mirrors the Trust
// Center's framingTextOf). It joins every piece of relying-party-facing copy the posture renders -- the
// subject, standard and note, plus each control's title / risk / rationale / gap / reason and each
// evidence reference's `demonstrates` line -- so the framing guard can scan the DATA-DRIVEN copy (not just
// the JSX). It is deliberately clean of certification / guarantee / rating vocabulary and of an "our AI is
// secure" overpromise; the formal reliance disclaimer lives in the reliance block, not here.
export function agentSafetyFramingText(posture: AgentSafetyPosture): string {
  const parts: string[] = [posture.subject, posture.standard, posture.note];
  for (const c of posture.controls) {
    parts.push(c.title, c.risk);
    if (c.state === "not-addressed") {
      parts.push(c.reason);
    } else {
      parts.push(c.rationale);
      if (c.state === "partial") parts.push(c.gap);
      for (const e of c.evidence) parts.push(e.demonstrates);
    }
  }
  return parts.join("\n");
}
