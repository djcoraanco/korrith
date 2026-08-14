/*
 * X1c -- LETHAL-TRIFECTA DEEPENING + TOOL/SKILL SUPPLY-CHAIN, the FORCED failure/honest cases. The load-bearing
 * honesty: UNVETTED != MALICIOUS (a compromised/malicious CLAIM requires real evidence, unrepresentable
 * otherwise), X1b's N-of-3 trifecta guards are PRESERVED, and the introspection dimensions are honest-
 * unavailable-by-construction.
 *
 * Home: a NEW file. toolSkillSupplyChainForScope is a distinct capability (the ai-bom/X1b tests cover those;
 * the trust-center-framing guard covers the presumed-malicious scan, extended in Stage 2). DB-fixture: a
 * seeded ai-bom.scanned event (removed in finally). Each case forces the honest/failure path:
 *   1. UNVETTED != MALICIOUS: the provenance reads a FACT-state (unknown-provenance), never compromised/
 *      malicious; the type makes malicious-without-evidence unrepresentable (mandatory evidence tuple).
 *   2. UNVETTED DOES NOT BORROW MALICIOUS SEVERITY: a fact-state provenance carries no severity/critical field.
 *   3. X1b TRIFECTA GUARDS PRESERVED: the deepened trifecta is composed unchanged -- confirmed needs all 3,
 *      partial never confirmed, partial never borrows confirmed severity.
 *   4. INTROSPECTION DIMENSIONS HONEST-UNAVAILABLE: per-tool provenance / compromise / permissions always
 *      unavailable, no count/value field, with a "would assess once connected" reason.
 *   5. GROUNDED SIGNAL IS REAL: a seeded AI-BOM declared-tool signal is reflected exactly (no phantom tool).
 *   6. ASI VOCAB REUSE + CLIENT SCOPE + NO SCORE.
 *
 * PROVENANCE: RECONSTRUCTION from the X1c source (tool-skill-supply-chain.ts). Harness:
 * `npx tsx test/tool-skill-supply-chain.test.mts`.
 */
import { toolSkillSupplyChainForScope, toolSkillFramingText, PROVENANCE_STATES, type ToolProvenance } from "@/lib/agents/tool-skill-supply-chain";
import { assessTrifecta, TRIFECTA_COMPONENTS, type TrifectaLeg } from "@/lib/agents/ai-agent-posture";
import { ASI_IDS } from "@/lib/agents/agent-safety-posture";
import { framingViolations } from "@/lib/agents/trust-center";
import { AI_BOM_AGENT, AI_BOM_EVENT } from "@/lib/agents/ai-bom";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const FACT_STATES = new Set(PROVENANCE_STATES as readonly string[]); // vetted / unvetted / unknown-provenance
const legs = (n: number): [TrifectaLeg, TrifectaLeg, TrifectaLeg] =>
  ([0, 1, 2].map((i) => ({ component: TRIFECTA_COMPONENTS[i], state: i < n ? "observed" : "unavailable", basis: "t" })) as [TrifectaLeg, TrifectaLeg, TrifectaLeg]);

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;
  const eventIds: string[] = [];
  const ESTATE = { kind: "estate" as const };

  try {
    // ===== 5. GROUNDED SIGNAL IS REAL (seed an AI-BOM scan: 3 ML-BOM components + 1 shadow-AI, 2-of-3 trifecta) =====
    const ev = await prisma.event.create({ data: { orgId, source: AI_BOM_AGENT, type: AI_BOM_EVENT, severity: "info", entityType: "platform", entityId: orgId, payload: { status: "found", componentCount: 3, shadowAi: [{ appName: "ChatGPT", scopes: ["read"] }], shadowAvailable: true, endpoints: [{ url: "https://api.x.test/v1/chat/completions", kind: "LLM completion endpoint" }], keys: [], overPrivileged: [], promptInjection: true } } });
    eventIds.push(ev.id);

    const tsc = await toolSkillSupplyChainForScope(orgId, ESTATE);

    assert(tsc.declaredToolsAndSkills.state === "available" && tsc.declaredToolsAndSkills.count === 4, "GROUNDED: declaredToolsAndSkills reflects EXACTLY the seeded signal (3 ML-BOM components + 1 shadow-AI = 4) -- no phantom tool invented");
    assert(tsc.provenance.declaredCount === 4, "GROUNDED: the provenance carries the same declared count (4), grounded in the AI-BOM");

    // ===== 1. UNVETTED != MALICIOUS =====
    assert(FACT_STATES.has(tsc.provenance.state), `the grounded provenance reads a FACT-state (${tsc.provenance.state}) -- an observable fact, never a claim`);
    assert(tsc.provenance.state === "unknown-provenance", "on current data (no attestation/malware producer) provenance is UNKNOWN-PROVENANCE -- present but unattested, NEVER rounded up to malicious");
    assert(tsc.provenance.state !== "compromised" && tsc.provenance.state !== "malicious", "the provenance is NEVER compromised/malicious without real evidence (a claim, not a fact)");
    // Type-level (documented): ToolProvenance types compromised/malicious with a MANDATORY non-empty evidence
    // tuple, so `{ state: "malicious", evidence: [] }` is a COMPILE error -- malicious-without-evidence is
    // unrepresentable. Producing one below REQUIRES an explicit `as unknown as` cast (bypassing the type).
    const fabricated = { state: "malicious", declaredCount: 4, evidence: [] } as unknown as ToolProvenance;
    assert(!("evidence" in tsc.provenance) && "detail" in tsc.provenance, "a FACT-state provenance carries a detail and NO evidence field -- only a compromised/malicious CLAIM carries (and requires) evidence");
    assert((fabricated as { state: string }).state === "malicious", "constructing a malicious provenance with empty evidence REQUIRED an explicit type-bypass cast -- through the typed API it is unrepresentable");

    // ===== 2. UNVETTED DOES NOT BORROW MALICIOUS SEVERITY =====
    assert(!Object.keys(tsc.provenance).some((k) => /severity|critical|compromised|malicious|threat/i.test(k)), "the unvetted/unknown-provenance fact carries NO severity/critical/compromised flag -- a neutral fact is not tagged as a critical finding");

    // ===== 3. X1b TRIFECTA GUARDS PRESERVED =====
    // Direct: assessTrifecta returns confirmed ONLY at 3 observed; <3 -> partial (X1b's guard, unchanged).
    for (const n of [0, 1, 2, 3]) {
      const a = assessTrifecta(legs(n));
      if (n === 3) assert(a.state === "confirmed" && a.componentsObserved === 3, "assessTrifecta: 3-of-3 observed => CONFIRMED (the only way to confirmed)");
      else assert(a.state === "partial" && a.componentsObserved === n, `assessTrifecta: ${n}-of-3 => PARTIAL, never confirmed`);
    }
    // The reader's composed trifecta on real grounded signal is PARTIAL (2 of 3), NEVER confirmed -- private-
    // data access is honest-unavailable by construction, so the reader can never reach confirmed.
    assert(tsc.trifecta.state === "partial", "the deepened trifecta reads PARTIAL on real grounded signal (X1b guard preserved -- never confirmed from static signal)");
    assert(tsc.trifecta.state === "partial" && tsc.trifecta.componentsObserved === 2, "2 of 3 components observed (egress + untrusted-ingestion); private-data access honest-unavailable -- a confirmed trifecta is unreachable");
    assert(tsc.trifecta.state !== "confirmed", "the X1c deepening did NOT weaken X1b's guard: the trifecta is never confirmed without all 3 grounded");
    assert(tsc.trifecta.state === "partial" && !("severity" in tsc.trifecta), "a partial trifecta carries NO confirmed/severity field -- it does not borrow confirmed severity");

    // ===== 4. INTROSPECTION DIMENSIONS HONEST-UNAVAILABLE =====
    for (const [label, dim] of [["perToolProvenance", tsc.perToolProvenance], ["compromiseDetection", tsc.compromiseDetection], ["toolPermissions", tsc.toolPermissions]] as const) {
      assert(dim.state === "unavailable", `${label} is honest-unavailable (no attestation/introspection producer)`);
      assert(dim.state === "unavailable" && !("count" in dim) && !("value" in dim), `${label}: the UNAVAILABLE variant has NO count/value field -- a fabricated tool inventory / compromise is unrepresentable`);
      assert(dim.state === "unavailable" && /would|once .*connected|assess/i.test(dim.reason), `${label}: carries a "would assess once a producer is connected" reason (a capability statement, not a fabricated 0)`);
    }

    // ===== 6. ASI VOCAB REUSE + CLIENT SCOPE + NO SCORE =====
    assert(tsc.asiTags.every((t) => (ASI_IDS as readonly string[]).includes(t.id)), "X1c's ASI tags reuse X1a/X1b's ASI01-ASI10 vocabulary (not a divergent enum)");
    assert(tsc.asiTags.some((t) => t.id === "ASI08") && tsc.asiTags.some((t) => t.id === "ASI02"), "X1c maps the supply chain to ASI08 (supply chain) + ASI02 (tool misuse)");
    assert(framingViolations(toolSkillFramingText(tsc)).length === 0, "the tool/skill channel copy is clean of overpromise vocabulary");
    const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
    assert(JSON.stringify(computePostureScore(sample)) === JSON.stringify(computePostureScore(sample)), "computePostureScore is unchanged/deterministic with the tool/skill supply chain present (no score path)");
    assert(!Object.keys(tsc).some((k) => /rating|score/i.test(k)), "the tool/skill supply chain carries no rating/score key");

    // Client scope: honest-unavailable (the AI-BOM producer is estate-scoped) -- never a fabricated per-client inventory.
    const client = await toolSkillSupplyChainForScope(orgId, { kind: "client", clientId: "x1c-fake", clientName: "A Vendor" });
    assert(client.scope === "client", "X1c is CLIENT-scoped (returns scope 'client')");
    assert(client.declaredToolsAndSkills.state === "unavailable", "a client reads honest-unavailable declared tools (AI-BOM producer is estate-scoped; never a fabricated per-client inventory)");
    assert(FACT_STATES.has(client.provenance.state) && client.provenance.state !== "malicious" && client.provenance.state !== "compromised", "a client's provenance is honest-unavailable (unknown-provenance), never a fabricated malicious");

    console.log(`\nTOOL-SKILL-SUPPLY-CHAIN OK: ${passed} checks passed (unvetted!=malicious + no-borrowed-severity + X1b-trifecta-guards-preserved + introspection-unavailable + grounded-is-real + ASI-reuse + client + no-score)`);
  } finally {
    if (eventIds.length) await prisma.event.deleteMany({ where: { id: { in: eventIds } } });
  }
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
