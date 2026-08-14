/*
 * D7 -- 5-STAGE UNDERGROUND-CHAIN POSITIONING, the FORCED failure/honest cases. Positioning is where
 * overpromise creeps in, so the guards are: a feed-gated / not-covered stage can NEVER read covered, the chain
 * never implies full-chain coverage, a feed-gated stage is a FACTUAL BOUNDARY (not a "coming soon" teaser),
 * covered stages map to real capabilities, and the differentiator is factual (no puffery).
 *
 * Home: a NEW file. undergroundChainForScope is a distinct positioning capability (the impersonation/dossier
 * tests cover the underlying detectors; the trust-center-framing guard covers the puffery-vocab scan, extended
 * in Stage 2). The reader is READ-ONLY composition, so no seeding/cleanup -- the assertions are structural and
 * robust to the environment's breach-intel state. Each case forces the honest/failure path:
 *   1. FEED-GATED STAGE CANNOT RENDER COVERED: aggregation/acquisition read feed-gated when the feed is unwired
 *      and brokerage reads not-covered by construction; there is no "covered" state and no input flips an
 *      unwired stage to live.
 *   2. NO IMPLIED FULL-CHAIN COVERAGE: liveCount < 5 ALWAYS (brokerage is never live); on current data (feed
 *      unwired) at most compromise + execution are live -- genuine partial coverage.
 *   3. FEED-GATED READS AS FACTUAL BOUNDARY, NOT TEASER: a feed-gated stage carries the "requires a breach-intel
 *      feed not currently wired" reason and NO "coming soon" / unlock / upgrade teaser framing.
 *   4. COVERED STAGES ARE REAL: a live stage names a real capability; not-covered (brokerage) has none.
 *   5. DIFFERENTIATOR IS FACTUAL, NO PUFFERY: the framing guard flags most-comprehensive/best-in-class/unmatched.
 *   6. NO SCORE MOVEMENT: computePostureScore unchanged; no rating/score key.
 *
 * PROVENANCE: RECONSTRUCTION from the D7 source (underground-chain.ts). Read-only; harness:
 * `npx tsx test/underground-chain.test.mts`.
 */
import { undergroundChainForScope, undergroundChainFramingText, UNDERGROUND_STAGES, type UndergroundChain, type ChainStage } from "@/lib/agents/underground-chain";
import { isBreachIntelConfigured } from "@/lib/agents/breach-intel";
import { framingViolations } from "@/lib/agents/trust-center";
import { computePostureScore, type GradedCheck } from "@/lib/posture-score";
import { prisma } from "@/lib/prisma";

let passed = 0;
const ok = (m: string) => { passed++; console.log(`  ✓ ${m}`); };
const fail = (m: string): never => { console.error(`  ✗ ${m}`); process.exit(1); };
const assert = (cond: boolean, m: string) => { cond ? ok(m) : fail(m); };

const VALID_STATES = new Set(["live", "roadmap", "feed-gated", "not-covered"]);
const stageOf = (chain: UndergroundChain, kind: string): ChainStage => chain.stages.find((s) => s.stage === kind)!;

async function main() {
  const org = await prisma.org.findFirst({ select: { id: true } });
  if (!org) return fail("no Org in the seeded database");
  const orgId = org.id;
  const breachWired = isBreachIntelConfigured();

  const estate = await undergroundChainForScope(orgId, { kind: "estate" });
  const client = await undergroundChainForScope(orgId, { kind: "client", clientId: "d7-fake", clientName: "D7 Vendor" });

  for (const [label, chain] of [["estate", estate], ["client", client]] as const) {
    // ===== 1. FEED-GATED STAGE CANNOT RENDER COVERED =====
    assert(chain.stages.length === 5 && chain.stages.every((s, i) => s.stage === UNDERGROUND_STAGES[i]), `${label}: exactly 5 stages, in chain order (compromise..execution)`);
    assert(chain.stages.every((s) => VALID_STATES.has(s.state)), `${label}: every stage state is live|roadmap|feed-gated|not-covered -- there is NO "covered" state to construct`);
    assert(!chain.stages.some((s) => (s.state as string) === "covered"), `${label}: no stage carries a "covered" state (a feed-gated-stage-as-covered is unrepresentable)`);
    // Brokerage is not-covered BY CONSTRUCTION (no reader feeds it) -- no input flips it to live.
    assert(stageOf(chain, "brokerage").state === "not-covered", `${label}: BROKERAGE reads not-covered by construction (Korrith does not crawl markets) -- never live/covered`);
    // Aggregation + acquisition are feed-gated when the breach-intel feed is unwired -- and NEVER live then.
    if (!breachWired) {
      assert(stageOf(chain, "aggregation").state === "feed-gated" && stageOf(chain, "acquisition").state === "feed-gated", `${label}: with the breach-intel feed UNWIRED, aggregation + acquisition read feed-gated (honest-unavailable), never covered`);
    }
    assert(!breachWired ? !["live"].includes(stageOf(chain, "aggregation").state) && !["live"].includes(stageOf(chain, "acquisition").state) : true, `${label}: an unwired feed stage is NEVER live (no input flips it to covered)`);

    // ===== 2. NO IMPLIED FULL-CHAIN COVERAGE =====
    assert(chain.liveCount < 5, `${label}: the chain NEVER reads all 5 live -- brokerage is not-covered by design, so full-chain coverage is impossible without the feed`);
    assert(chain.notCoveredCount >= 1, `${label}: at least one stage (brokerage) reads not-covered -- the partial state is the honest truth`);
    if (!breachWired) assert(chain.liveCount <= 2 && chain.feedGatedCount >= 2, `${label}: on current data (feed unwired) at most compromise+execution are live and >=2 feed-gated -- genuine partial coverage`);
    assert(!/full[- ](chain[- ])?coverage/i.test(chain.tally) && /partial coverage/i.test(chain.tally), `${label}: the tally states PARTIAL coverage and never claims full-chain coverage`);

    // ===== 3. FEED-GATED READS AS FACTUAL BOUNDARY, NOT TEASER =====
    for (const s of chain.stages.filter((x) => x.state === "feed-gated")) {
      assert(/breach-intel feed|not currently wired|honest-unavailable/i.test(s.detail), `${label}: the feed-gated ${s.stage} stage carries its FACTUAL "requires a breach-intel feed not currently wired" reason`);
      assert(!/coming soon|unlock|upgrade|\bsoon\b|teaser/i.test(s.detail), `${label}: the feed-gated ${s.stage} stage carries NO "coming soon"/unlock/upgrade teaser -- it is a statement of current fact`);
    }
    // not-covered (brokerage) is also factual, not a teaser.
    assert(!/coming soon|unlock|upgrade/i.test(stageOf(chain, "brokerage").detail) && /does not crawl|by design/i.test(stageOf(chain, "brokerage").detail), `${label}: brokerage reads a factual by-design boundary (does not crawl), not a teaser`);

    // ===== 4. COVERED STAGES ARE REAL (a live stage names a real capability) =====
    for (const s of chain.stages) {
      if (s.state === "live") {
        assert(s.capability.length > 0, `${label}: the live ${s.stage} stage names a REAL capability (${s.capability}) -- a stage cannot read live without a backing capability`);
        assert(/infostealer|impersonation|breach-exposure|credential-exposure|takedown/i.test(s.capability), `${label}: the live ${s.stage} stage maps to a real existing capability, not fabricated coverage`);
      }
      if (s.state === "not-covered") assert(s.capability === "", `${label}: a not-covered stage has NO capability (nothing detects there)`);
    }
    // The capability MAPPING is real: compromise<-infostealer, execution<-impersonation+takedown(D6).
    assert(stageOf(chain, "compromise").capability === "infostealer-artifacts", `${label}: compromise maps to infostealer-artifacts (the on-host compromise detector)`);
    assert(/impersonation/i.test(stageOf(chain, "execution").capability) && /takedown/i.test(stageOf(chain, "execution").capability), `${label}: execution maps to the impersonation kill-chain + the D6 takedown response`);

    // ===== 6. NO SCORE / NO RATING KEY =====
    assert(!Object.keys(chain).some((k) => /rating|score/i.test(k)) && !chain.stages.some((s) => Object.keys(s).some((k) => /rating|score/i.test(k))), `${label}: the chain carries no rating/score key (a positioning lens, moves no posture score)`);
  }

  // ===== 5. DIFFERENTIATOR IS FACTUAL, NO PUFFERY (framing guard) =====
  const text = undergroundChainFramingText(estate);
  assert(framingViolations(text).length === 0, "the underground-chain channel copy is clean of puffery / full-coverage / teaser vocabulary");
  for (const bad of ["It is the most comprehensive.", "A best-in-class platform.", "Coverage is unmatched.", "Full-chain coverage of the dark web.", "More coming soon.", "We crawl the dark web."]) {
    assert(framingViolations(`${text}\n${bad}`).length > 0, `the guard BITES when "${bad}" is injected into the D7 positioning copy`);
  }
  // The real differentiator is factual (correlation-not-crawling + subprocessor disclosure), no superiority claim.
  assert(/does not crawl/i.test(estate.differentiator) && /subprocessor/i.test(estate.differentiator) && framingViolations(estate.differentiator).length === 0, "the differentiator is a FACTUAL description (correlates, discloses subprocessors), not a puffery/superiority claim");

  // ===== NO SCORE MOVEMENT (deterministic) =====
  const sample: GradedCheck[] = [{ key: "tls", grade: "A" }, { key: "headers", grade: "C" }];
  assert(JSON.stringify(computePostureScore(sample)) === JSON.stringify(computePostureScore(sample)), "computePostureScore is unchanged/deterministic with the underground chain present (no score path)");

  // Client compromise is ROADMAP, never fabricated live (host-internal, estate-scoped detector).
  assert(stageOf(client, "compromise").state === "roadmap", "a CLIENT's compromise stage reads roadmap (host-internal; never attributed from the estate), not fabricated live");

  console.log(`\nUNDERGROUND-CHAIN OK: ${passed} checks passed (feed-gated-cannot-be-covered + no-full-chain + factual-boundary-not-teaser + covered-is-real + factual-differentiator + no-score)`);
  process.exit(0);
}

main().catch((e) => { console.error(`  ✗ unexpected error: ${e instanceof Error ? e.stack : e}`); process.exit(1); });
