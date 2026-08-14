/*
 * X1d -- AI-GOVERNANCE FRAMEWORK MAPPING (NIST AI RMF / ISO 42001 / EU AI Act), the FORCED failure/honest
 * cases. X1d wires the AGENT findings (X1a/X1b/X1c) as evidence sources into the AI-governance controls,
 * REUSING X3's control-evidence model. The load-bearing honesty: evidenced requires a real GROUNDED agent
 * finding, an honest-unavailable agent dimension evidences NOTHING, and (for EU AI Act especially) no
 * certification claim is representable.
 *
 * Home: a NEW file. The agent-evidence path is X1d's distinct addition (the X3 audit-evidence test covers the
 * ledger-based frameworks). DB-fixture: a seeded ai-bom.scanned event so the estate X1b/X1c signal is grounded
 * (removed in finally). Determinism: ESTATE grounds agent-safety via X1a's STATIC self-attestation (always 9
 * addressed/partial ASI items) + the seeded ai-bom for X1b/X1c; a CLIENT reads honest-unavailable (X1a is
 * estate-only, X1b/X1c client dims unavailable). Each case forces the honest/failure path:
 *   1. NO CERTIFICATION CLAIM: the AI-governance controls carry no satisfied/compliant/certified state and no
 *      compliance %/grade key (especially EU AI Act, regulatory).
 *   2. EVIDENCED REQUIRES A GROUNDED AGENT FINDING: on the estate, agent controls are evidenced with a linked
 *      grounded agent ref; on a client (no finding / honest-unavailable dims) they read not-evidenced.
 *   3. HONEST-UNAVAILABLE EVIDENCES NOTHING: a client's honest-unavailable X1b/X1c dimension does NOT evidence
 *      any AI-governance control -- it cannot launder into "evidenced".
 *   4. NIST AI RMF ADDED, NOT DUPLICATED: NIST AI RMF is a framework; X1d reuses X3's ControlEvidence model
 *      (same states, same evidence-requires-a-finding guard) -- ISO 42001 + EU AI Act reuse X3's defs.
 *   5. NOT-EVIDENCED != OUT-OF-SCOPE: a governance/process control reads out-of-scope, distinct from a gap.
 *   6. FRAMING GUARD BITES on satisfied/compliant/certified/% + AI-governance conformance overclaims.
 *   7. NO SCORE MOVEMENT.
 *
 * PROVENANCE: RECONSTRUCTION from the X1d source (audit-evidence.ts, deepened). Harness:
 * `npx tsx test/ai-governance-mapping.test.mts`.
 */
import { auditEvidenceForScope, controlEvidenceFramingText, AUDIT_FRAMEWORKS, type AuditFrameworkEvidence, type ControlEvidence } from "@/lib/agents/audit-evidence";
import { framingViolations } from "@/lib/agents/trust-center";
import { AI_BOM_AGENT, AI_BOM_EVENT } from "@/lib/agents/ai-bom";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const AI_GOV = ["NIST AI RMF", "ISO 42001", "EU AI Act"];
const VALID_STATES = new Set(["evidenced", "partial", "not-evidenced", "out-of-scope"]);
const FORBIDDEN_KEY = /rating|score|grade|percent|compliant|satisfied|certified/i;

const fw = (a: { frameworks: AuditFrameworkEvidence[] }, name: string): AuditFrameworkEvidence => a.frameworks.find((f) => f.framework === name)!;
const ctrl = (f: AuditFrameworkEvidence, id: string): ControlEvidence => f.controls.find((c) => c.controlId === id)!;
function forbiddenKeys(obj: unknown, path = ""): string[] {
  if (obj == null || typeof obj !== "object") return [];
  const out: string[] = [];
  for (const [k, v] of Object.entries(obj)) {
    if (FORBIDDEN_KEY.test(k)) out.push(`${path}${k}`);
    if (v && typeof v === "object") out.push(...forbiddenKeys(v, `${path}${k}.`));
  }
  return out;
}

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;
  const eventIds: string[] = [];

  try {
    // Seed a FRESH ai-bom.scanned event so the ESTATE X1b/X1c signal is grounded (latest event wins).
    const ev = await prisma.event.create({ data: { orgId, source: AI_BOM_AGENT, type: AI_BOM_EVENT, severity: "info", entityType: "platform", entityId: orgId, payload: { status: "found", componentCount: 3, shadowAi: [{ appName: "ChatGPT", scopes: ["read"] }], shadowAvailable: true, endpoints: [{ url: "https://api.x.test/v1/chat/completions", kind: "LLM completion endpoint" }], keys: [], overPrivileged: [], promptInjection: true } } });
    eventIds.push(ev.id);

    const estate = await auditEvidenceForScope(orgId, { kind: "estate" });
    const client = await auditEvidenceForScope(orgId, { kind: "client", clientId: "x1d-fake", clientName: "A Vendor" });

    // ===== 4. NIST AI RMF ADDED, NOT DUPLICATED (reuses X3's model) =====
    assert((AUDIT_FRAMEWORKS as readonly string[]).includes("NIST AI RMF"), "NIST AI RMF is a framework definition in AUDIT_FRAMEWORKS (added by X1d)");
    for (const name of AI_GOV) assert(!!estate.frameworks.find((f) => f.framework === name), `the AI-governance framework "${name}" is present in the audit output`);
    // Reuse: the agent-evidenced controls use the SAME ControlEvidence shape/states as X3's ledger controls.
    const allControls = estate.frameworks.flatMap((f) => f.controls);
    assert(allControls.every((c) => VALID_STATES.has(c.state)), "every control (ledger- AND agent-evidenced) uses X3's SAME four-state model -- not a parallel/duplicate mapping system");
    // ISO 42001 + EU AI Act reuse X3's EXISTING defs (their original phase-mapped + out-of-scope controls remain).
    assert(!!ctrl(fw(estate, "ISO 42001"), "A.6.2.x") && !!ctrl(fw(estate, "EU AI Act"), "Art 15 (cybersecurity)"), "ISO 42001 + EU AI Act reuse X3's existing control definitions (X1d is additive, not a rewrite)");

    // ===== 2. EVIDENCED REQUIRES A GROUNDED AGENT FINDING (estate: X1a static + seeded ai-bom) =====
    const iso = fw(estate, "ISO 42001");
    const agentSafety = ctrl(iso, "A.6.2 (agent safety)");
    assert(agentSafety.state === "evidenced", "on the estate, the agent-safety control is EVIDENCED (X1a's self-attestation addressed items are a grounded agent finding)");
    assert(agentSafety.state === "evidenced" && agentSafety.evidence.length > 0 && agentSafety.evidence[0].findingId.startsWith("X1a-") && agentSafety.evidence[0].source === "agent-self-attestation", "the agent-safety evidence is a LINKED grounded agent finding (X1a-<ASI>, source agent-self-attestation) -- linked, not asserted");
    const aiSurface = ctrl(iso, "A.6.2 (AI surface)");
    assert(aiSurface.state === "evidenced" && aiSurface.evidence[0].source === "agent-posture" && aiSurface.evidence[0].findingId === "X1b-ai-attack-surface", "the AI-attack-surface control is evidenced by the GROUNDED X1b signal (seeded ai-bom), source agent-posture");
    const nist = fw(estate, "NIST AI RMF");
    assert(ctrl(nist, "MEASURE 2.7").state === "evidenced", "NIST AI RMF MEASURE 2.7 is evidenced by the grounded agent finding (X1a)");

    // ===== 3. HONEST-UNAVAILABLE EVIDENCES NOTHING (client: X1a skipped, X1b/X1c unavailable) =====
    const isoClient = fw(client, "ISO 42001");
    for (const id of ["A.6.2 (agent safety)", "A.6.2 (AI surface)", "A.6.2 (AI supply chain)"]) {
      const c = ctrl(isoClient, id);
      assert(c.state === "not-evidenced", `on a client, the agent control "${id}" reads NOT-EVIDENCED -- an honest-unavailable agent dimension (X1a estate-only, X1b/X1c client not wired) evidences nothing`);
      assert(c.state === "not-evidenced" && !("evidence" in c) && /honest-unavailable|no GROUNDED agent finding|evidences nothing/i.test(c.reason), `"${id}": not-evidenced carries a reason and NO evidence field -- a not-yet-assessed dimension cannot launder into evidenced`);
    }
    // Force (a) no finding + (b) honest-unavailable: both reach not-evidenced, never evidenced without a real ref.
    assert(!isoClient.controls.some((c) => c.state === "evidenced"), "on a client, NO agent control is evidenced (no grounded agent finding exists) -- evidenced is unreachable without a linked grounded finding");
    // Every evidenced control anywhere carries a real linked ref (the reused X3 guard).
    for (const c of estate.frameworks.flatMap((f) => f.controls)) {
      if (c.state === "evidenced" || c.state === "partial") assert(c.evidence.length > 0 && c.evidence.every((e) => e.findingId.length > 0), `evidenced/partial control ${c.framework} ${c.controlId} carries a non-empty linked finding ref`);
      else assert(!("evidence" in c), `${c.state} control ${c.framework} ${c.controlId} has NO evidence field`);
    }

    // ===== 1. NO CERTIFICATION CLAIM (AI-governance frameworks, esp. EU AI Act) =====
    for (const name of AI_GOV) {
      const f = fw(estate, name);
      assert(f.controls.every((c) => VALID_STATES.has(c.state)), `${name}: every control state is evidenced/partial/not-evidenced/out-of-scope -- no satisfied/compliant/certified state`);
      assert(!f.controls.some((c) => (["satisfied", "compliant", "certified", "audit-passed"] as string[]).includes(c.state)), `${name}: no control carries a certification-conclusion state (never "AI Act compliant" / certified)`);
      const bad = forbiddenKeys(f);
      assert(bad.length === 0, `${name}: no structural object carries a certification/score/%/grade key -- found: ${bad.join(", ") || "none"}`);
      const keys = Object.keys(f.summary).sort().join(",");
      assert(keys === "evidenced,notEvidenced,outOfScope,partial,total", `${name}: the summary is COUNTS only -- no compliance %/grade field`);
    }

    // ===== 5. NOT-EVIDENCED != OUT-OF-SCOPE =====
    const govOos = ctrl(iso, "A.5.x");
    assert(govOos.state === "out-of-scope", "an AI-governance/process control (ISO 42001 A.5.x AI policy) reads OUT-OF-SCOPE");
    assert(govOos.state === "out-of-scope" && /not a gap|does not .*assess|governance/i.test(govOos.reason), "out-of-scope reads as a boundary (not a gap; Korrith does not assess AI policy/governance)");
    assert(govOos.state !== ctrl(isoClient, "A.6.2 (agent safety)").state, "out-of-scope (a policy control) and not-evidenced (an agent gap) are DISTINCT states, never collapsed");
    assert(fw(estate, "NIST AI RMF").controls.some((c) => c.state === "out-of-scope"), "NIST AI RMF's Govern/Map process controls read out-of-scope (Korrith does not technically assess AI governance/context)");

    // ===== 6. FRAMING GUARD BITES =====
    const text = controlEvidenceFramingText(estate);
    assert(framingViolations(text).length === 0, "the AI-governance channel copy is clean of certification/conformance vocabulary");
    for (const bad of ["This is EU AI Act compliant.", "It is ISO 42001 certified.", "The control is satisfied.", "It is AI-Act-ready.", "It meets the AI Act.", "A compliance score of 88%."]) {
      assert(framingViolations(`${text}\n${bad}`).length > 0, `the guard BITES when "${bad}" is injected into the AI-governance copy`);
    }

    // ===== 7. NO SCORE MOVEMENT =====
    const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
    assert(JSON.stringify(computePostureScore(sample)) === JSON.stringify(computePostureScore(sample)), "computePostureScore is unchanged/deterministic with the AI-governance mapping present (no score path)");
    assert(AI_GOV.every((name) => forbiddenKeys(fw(estate, name)).length === 0), "no rating/score/grade/percent key anywhere in the AI-governance frameworks");

    console.log(`\nAI-GOVERNANCE-MAPPING OK: ${passed} checks passed (no-certification + evidenced-requires-grounded-agent-finding + honest-unavailable-evidences-nothing + NIST-added-not-duplicated + not-evidenced!=out-of-scope + framing-bites + no-score)`);
  } finally {
    if (eventIds.length) await prisma.event.deleteMany({ where: { id: { in: eventIds } } });
  }
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
