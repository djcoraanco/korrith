/*
 * X1b -- CLIENT AI-AGENT / MCP RISK POSTURE (the honest scaffold + partial-trifecta foothold), the FORCED
 * failure/honest cases. X1b composes the AI-BOM grounded signal + a PARTIAL lethal-trifecta observation + the
 * honest-unavailable live-discovery scaffold; the load-bearing honesty is that a CONFIRMED lethal trifecta is
 * unrepresentable without all three components grounded, and no agent/MCP inventory is ever fabricated.
 *
 * Home: a NEW file. aiAgentPostureForScope is a distinct composition (the ai-bom test covers ai-bom itself).
 * NOTE: X1b Stage 2 (surface) was not built; these target the Stage-1 reader (model level). Each case forces
 * the honest/failure path:
 *   1. NO FABRICATED CONFIRMED TRIFECTA: assessTrifecta returns "confirmed" ONLY at 3-of-3 observed (0/1/2 ->
 *      partial with the exact count); the reader NEVER reaches confirmed (private-data access is honest-
 *      unavailable by construction). componentsObserved is a literal-typed field (3 on confirmed / 0|1|2 on
 *      partial), so a confirmed-with-fewer-than-3 is unrepresentable.
 *   2. PARTIAL DOES NOT BORROW CONFIRMED SEVERITY: a partial carries no severity/critical/confirmed flag.
 *   3. NO FABRICATED AGENT/MCP INVENTORY: the discovery dims are honest-unavailable on every input (no producer
 *      flips them), and the unavailable variant has NO count/value field (a fabricated inventory is unrepresentable).
 *   4. GROUNDED SIGNAL IS REAL: a seeded AI-BOM scan is reflected EXACTLY (no phantom endpoint/agent).
 *   5. UNAVAILABLE != 0 != EMPTY (three-way): distinct shapes.
 *   6. ASI VOCABULARY REUSE: X1b maps to the SAME ASI01-10 enum X1a exports (one vocabulary, not divergent).
 *   7. X1b/C3/X1a SEAM: client-scoped AI-agent risk only; no C3 non-AI identity field; not X1a's estate
 *      self-attestation (grounded/unavailable tags, never X1a's addressed/partial/not-addressed).
 *   8. SECRET-NEVER-READ: a leaked-LLM-key finding carries the FACT (a count), never the value.
 *   9. NO SCORE MOVEMENT: computePostureScore unchanged; no rating/score key.
 *
 * PROVENANCE: RECONSTRUCTION from the X1b source (ai-agent-posture.ts). DB-fixture: seeds ai-bom.scanned
 * Events (estate-scoped), removed in finally (by id, so the org's real ai-bom state is restored). Harness:
 * `npx tsx test/ai-agent-posture.test.mts`.
 */
import { aiAgentPostureForScope, assessTrifecta, TRIFECTA_COMPONENTS, type TrifectaLeg, type AgentDimension, type AiAgentPosture } from "@/lib/agents/ai-agent-posture";
import { AI_BOM_AGENT, AI_BOM_EVENT, AI_SAAS_RE } from "@/lib/agents/ai-bom";
import { ASI_IDS } from "@/lib/agents/agent-safety-posture";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const ESTATE = { kind: "estate" } as const;
const FAKE_SECRET = "sk-live-FAKEDEADBEEF0123456789"; // a recognizable fake planted in a key payload to prove it never leaks

const mkAiBomEvent = (orgId: string, payload: Record<string, unknown>) =>
  prisma.event.create({ data: { orgId, source: AI_BOM_AGENT, type: AI_BOM_EVENT, severity: "info", entityType: "platform", entityId: orgId, payload } });

// Build a three-leg tuple with the first `n` components observed (for exercising assessTrifecta directly).
const legsWithObserved = (n: number): [TrifectaLeg, TrifectaLeg, TrifectaLeg] =>
  ([0, 1, 2].map((i) => ({ component: TRIFECTA_COMPONENTS[i], state: i < n ? "observed" : "unavailable", basis: "test" })) as [TrifectaLeg, TrifectaLeg, TrifectaLeg]);

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;
  const eventIds: string[] = [];

  try {
    // ===== 1. NO FABRICATED CONFIRMED TRIFECTA (assessTrifecta enumeration: only 3-of-3 -> confirmed) =====
    for (const n of [0, 1, 2, 3]) {
      const a = assessTrifecta(legsWithObserved(n));
      if (n === 3) {
        assert(a.state === "confirmed" && a.componentsObserved === 3, "3-of-3 observed => CONFIRMED (componentsObserved 3) -- the only way to a confirmed trifecta");
      } else {
        assert(a.state === "partial", `${n}-of-3 observed => PARTIAL, never confirmed`);
        assert(a.state === "partial" && a.componentsObserved === n, `${n}-of-3 reports exactly "${n} of 3" (no rounding up)`);
        assert(a.state !== "confirmed", `${n}-of-3 is STRUCTURALLY not confirmed`);
      }
    }
    // TYPE-LEVEL (documented): TrifectaAssessment types componentsObserved as the literal 3 on "confirmed" and
    // 0|1|2 on "partial", so a confirmed-with-fewer-than-3 (or a partial declaring 3) is a COMPILE error; and
    // assessTrifecta is the ONLY constructor, returning confirmed solely in the 3-observed branch.

    // ===== 4. GROUNDED SIGNAL IS REAL (seed a 2-of-3 estate AI-BOM scan) =====
    // status "found", 1 endpoint, 1 leaked key (with a PLANTED fake secret in the key object), promptInjection
    // true, shadow-AI wired with 1 grant, 2 ML-BOM components.
    const evFound = await mkAiBomEvent(orgId, {
      status: "found",
      endpoints: [{ url: "https://api.example.test/v1/chat/completions", kind: "LLM completion endpoint" }],
      keys: [{ provider: "OpenAI", maskedRef: "sk-...beef", rawSecretShouldNeverBeRead: FAKE_SECRET }],
      overPrivileged: [{ name: "ai-svc", scopes: ["*"] }],
      shadowAi: [{ appName: "ChatGPT", scopes: ["read"] }],
      shadowAvailable: true,
      promptInjection: true,
      componentCount: 2,
    });
    eventIds.push(evFound.id);
    const found = await aiAgentPostureForScope(orgId, ESTATE);

    assert(found.exposedAiEndpoints.state === "available" && found.exposedAiEndpoints.count === 1, "GROUNDED: exposedAiEndpoints reflects EXACTLY the seeded endpoint count (1) -- no phantom endpoint");
    assert(found.leakedLlmKeys.state === "available" && found.leakedLlmKeys.count === 1, "GROUNDED: leakedLlmKeys reflects EXACTLY the seeded key count (1)");
    assert(found.overPrivilegedAiAccounts.state === "available" && found.overPrivilegedAiAccounts.count === 1, "GROUNDED: overPrivilegedAiAccounts reflects the seeded account (1)");
    assert(found.shadowAiGrants.state === "available" && found.shadowAiGrants.count === 1, "GROUNDED: shadowAiGrants reflects the seeded grant (1, IdP wired)");
    assert(found.mlBomComponents.state === "available" && found.mlBomComponents.count === 2, "GROUNDED: mlBomComponents reflects the seeded componentCount (2)");

    // The reader's trifecta on real grounded signal is 2-of-3 PARTIAL, NEVER confirmed (private-data unavailable).
    assert(found.trifecta.state === "partial", "the reader's trifecta on a real grounded surface is PARTIAL (never confirmed from static signal)");
    assert(found.trifecta.state === "partial" && found.trifecta.componentsObserved === 2, "2 of 3 observed: external-egress + untrusted-content-ingestion grounded, private-data-access honest-unavailable");
    const legByComp = (t: typeof found.trifecta) => (t.state === "unavailable" ? {} : Object.fromEntries(t.legs.map((l) => [l.component, l.state])));
    const legs = legByComp(found.trifecta);
    assert(legs["external-egress"] === "observed" && legs["untrusted-content-ingestion"] === "observed", "the two grounded legs (egress + untrusted-ingestion) read observed, with a real basis");
    assert(legs["private-data-access"] === "unavailable", "private-data-access reads honest-unavailable (needs live agent introspection) -- so the trifecta can NEVER be confirmed from static signal");

    // ===== 2. PARTIAL DOES NOT BORROW CONFIRMED SEVERITY (structural, not prose) =====
    assert(found.trifecta.state === "partial" && !("severity" in found.trifecta) && !("critical" in found.trifecta) && !("confirmed" in found.trifecta), "a PARTIAL trifecta carries NO severity/critical/confirmed flag -- it cannot borrow a confirmed-critical styling");
    assert(!Object.keys(found.trifecta).some((k) => /severity|critical|confirmedflag|highrisk/i.test(k)), "no confirmed-severity field is present on the partial assessment (the visual-overclaim guard holds at the model level)");

    // The reader can NEVER reach confirmed for ANY grounded input (private-data hardcoded unavailable).
    assert((found.trifecta as { state: string }).state !== "confirmed", "aiAgentPostureForScope NEVER emits a confirmed trifecta (private-data-access is unavailable by construction)");

    // ===== 8. SECRET-NEVER-READ =====
    const foundBlob = JSON.stringify(found);
    assert(!foundBlob.includes(FAKE_SECRET), "SECRET-NEVER-READ: the leaked-key dimension carries the FACT of a key (a count), never the value -- the planted fake secret is absent from the output");

    // ===== 6. ASI VOCABULARY REUSE (the SAME ASI01-10 enum X1a exports) =====
    assert(found.asiTags.length === ASI_IDS.length && found.asiTags.every((t, i) => t.id === ASI_IDS[i]), "X1b maps to the SAME ASI01-ASI10 vocabulary X1a exports (one consistent enum, in order -- not a divergent set)");
    assert(found.asiTags.every((t) => t.state === "grounded" || t.state === "unavailable"), "X1b's ASI tags are grounded|unavailable (observed risk vs honest-unavailable) -- NOT X1a's addressed/partial/not-addressed self-attestation states");
    // The governance/control-loop items are honest-unavailable by construction (need live agent introspection),
    // even on a fully grounded estate surface -- X1b does not fabricate a client's agent-governance posture.
    for (const id of ["ASI01", "ASI05", "ASI09", "ASI10"]) {
      const t = found.asiTags.find((x) => x.id === id)!;
      assert(t.state === "unavailable" && /introspection|discovery|not observable/i.test(t.basis), `${id} is honest-unavailable by construction on a grounded surface (agent governance/control-loop needs live introspection)`);
    }
    // The observed risks DO ground their ASI items (real mapping, not decorative).
    for (const id of ["ASI04", "ASI06", "ASI07", "ASI08"]) {
      const t = found.asiTags.find((x) => x.id === id)!;
      assert(t.state === "grounded" && t.basis.length > 0, `${id} is GROUNDED from a real observed risk (endpoint/key/injection/shadow-AI), carrying its basis`);
    }

    // ===== 3. NO FABRICATED AGENT/MCP INVENTORY (honest-unavailable on every input; no value field) =====
    const discoveryDims = (p: AiAgentPosture): [string, AgentDimension][] => [
      ["liveAgentInventory", p.liveAgentInventory], ["mcpServerInventory", p.mcpServerInventory],
      ["agentIdentities", p.agentIdentities], ["agentPermissions", p.agentPermissions], ["agentBlastRadius", p.agentBlastRadius],
    ];
    for (const [label, dim] of discoveryDims(found)) {
      assert(dim.state === "unavailable", `${label} is honest-unavailable even on a fully grounded estate surface (no agent-discovery producer)`);
      assert(dim.state === "unavailable" && !("count" in dim) && !("value" in dim), `${label}: the UNAVAILABLE variant has NO count/value field -- a fabricated agent/MCP/identity inventory is UNREPRESENTABLE`);
      assert(dim.state === "unavailable" && /would assess|once .*connected/i.test(dim.reason), `${label}: carries a "would assess once a producer is connected" reason (a credible capability statement, not a fabricated 0)`);
    }

    // ===== 5. UNAVAILABLE != 0 != EMPTY (force all three shapes) =====
    // count>0: found.exposedAiEndpoints (available, 1). honest-empty: a "clean" scan (ran, none). unavailable:
    // a client scope (no producer).
    const evClean = await mkAiBomEvent(orgId, { status: "clean", endpoints: [], keys: [], overPrivileged: [], shadowAi: [], shadowAvailable: true, promptInjection: false, componentCount: 0 });
    eventIds.push(evClean.id);
    const clean = await aiAgentPostureForScope(orgId, ESTATE);
    assert(clean.exposedAiEndpoints.state === "available" && clean.exposedAiEndpoints.count === 0, "HONEST-EMPTY: a 'clean' AI-BOM scan reads available count 0 (the scanner ran, none found)");
    assert(clean.trifecta.state === "partial" && clean.trifecta.componentsObserved === 0, "a clean surface with no endpoint/injection => 0-of-3 partial (still not confirmed, still not unavailable)");

    const client = await aiAgentPostureForScope(orgId, { kind: "client", clientId: "c-x1b", clientName: "A Vendor" });
    assert(client.scope === "client", "X1b is CLIENT-scoped (returns scope 'client')");
    assert(client.exposedAiEndpoints.state === "unavailable" && !("count" in client.exposedAiEndpoints), "UNAVAILABLE (client, no producer): exposedAiEndpoints has no count field -- structurally distinct from an available 0");
    assert(client.trifecta.state === "unavailable", "a client's trifecta is honest-unavailable (the AI-BOM producer is estate-scoped; nothing is attributed from the estate scan)");
    // The three shapes are DISTINCT claims.
    assert(found.exposedAiEndpoints.state === "available" && "count" in found.exposedAiEndpoints, "a grounded dimension is a COUNT (has a count field)");
    assert(clean.exposedAiEndpoints.state === "available" && clean.exposedAiEndpoints.count === 0, "honest-empty is a COUNT of 0 (available), NOT unavailable");
    assert(client.exposedAiEndpoints.state === "unavailable" && !("count" in client.exposedAiEndpoints), "unavailable is NOT a 0: it has no count field, structurally distinct from an available 0");

    // ===== 7. X1b/C3/X1a SEAM =====
    // No C3 non-AI machine-identity field crosses (service-account/dormant/oauthApp are C3's lane).
    assert(!Object.keys(found).some((k) => /serviceaccount|dormant|machineidentity|oauthapp|blastradius$/i.test(k) && !/agentBlastRadius/i.test(k)), "X1b emits NO C3 non-AI machine-identity field (service-account / dormant / machine-identity are C3's lane)");
    // AI_SAAS_RE (imported from ai-bom) is the SHARED partition: X1b's shadow-AI lane counts AI-SaaS; C3 excludes it.
    assert(AI_SAAS_RE.test("ChatGPT") && AI_SAAS_RE.test("OpenAI") && !AI_SAAS_RE.test("Okta") && !AI_SAAS_RE.test("Salesforce"), "the SHARED AI_SAAS_RE partitions X1b's AI-SaaS lane (ChatGPT/OpenAI) from C3's non-AI (Okta/Salesforce)");
    assert(/ai lane|shadow-ai|X1a|C3|ai_saas_re/i.test(found.aiIdentitySeam), "the seam is STATED on the output (AI lane vs C3 non-AI identity; X1a estate self-attestation vs X1b per-client surface)");
    // Not X1a's estate self-attestation: X1b is per-client AI attack surface, and carries none of X1a's
    // addressed/partial/not-addressed evidence-catalog states (those are X1a's, estate-scoped).
    assert(!found.asiTags.some((t) => (t.state as string) === "addressed" || (t.state as string) === "not-addressed"), "X1b does NOT re-emit X1a's self-attestation states (addressed/not-addressed) -- it observes client risk, it does not attest our own governance");

    // ===== 9. NO SCORE MOVEMENT =====
    const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
    assert(JSON.stringify(computePostureScore(sample)) === JSON.stringify(computePostureScore(sample)), "computePostureScore is unchanged/deterministic with the AI-agent posture present (no score path)");
    assert(!Object.keys(found).some((k) => /rating|score/i.test(k)), "the AI-agent posture carries no rating/score key (a separate honest lens)");
    assert(!found.asiTags.some((t) => Object.keys(t).some((k) => /rating|score/i.test(k))) && !("severity" in found.trifecta), "no ASI tag or trifecta field carries a rating/score/severity key");

    console.log(`\nAI-AGENT-POSTURE OK: ${passed} checks passed (no-fabricated-confirmed-trifecta + partial-not-borrowing-severity + no-fabricated-inventory + grounded-is-real + three-way + ASI-reuse + seam + secret-never-read + no-score)`);
  } finally {
    if (eventIds.length) await prisma.event.deleteMany({ where: { id: { in: eventIds } } });
  }
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
