import type { ActiveScope } from "@/lib/profile";
import { infostealerState } from "@/lib/agents/infostealer-artifacts";
import { breachExposureForScope } from "@/lib/agents/breach-exposure";
import { credentialExposureLifecycleForScope } from "@/lib/agents/breach-data-validation";
import { impersonationKillChainForScope } from "@/lib/agents/brand-impersonation-scan";

/*
 * D7 -- 5-STAGE UNDERGROUND-CHAIN POSITIONING. A PURE positioning/composition lens (no new signal, zero
 * migration, no score) that maps Korrith's existing dark-web / threat capabilities onto the underground chain
 * compromise -> aggregation -> brokerage -> acquisition -> execution, with HONEST per-stage coverage.
 *
 * THE HONESTY CRUX: each stage's state is DERIVED from a real reader, so a stage with no backing can NEVER
 * read "covered". Today the coverage is genuinely PARTIAL, and the model shows that truthfully:
 *   - live      = a real reader detects at this stage NOW (compromise on the estate; execution via the
 *                 impersonation kill-chain + credential-exposure + the D6 takedown response);
 *   - roadmap   = the capability exists but this scope's producer is not enrolled (compromise on a client,
 *                 which is host-internal, until its host agent connects);
 *   - feed-gated = detection here requires the breach-intel feed (a disclosed subprocessor), not currently
 *                 wired -> honest-unavailable (aggregation, acquisition). A FACTUAL BOUNDARY, never "coming soon";
 *   - not-covered = no detection capability exists at all (brokerage). Korrith CORRELATES reputable, disclosed
 *                 sources and does NOT crawl dark-web markets, so brokerage is not covered BY DESIGN (not a gap
 *                 to hide) -- this is the honest differentiator, not a deficiency.
 * The tally always states the real split; it never implies full 5-stage coverage.
 */

export const UNDERGROUND_STAGES = ["compromise", "aggregation", "brokerage", "acquisition", "execution"] as const;
export type UndergroundStageKind = (typeof UNDERGROUND_STAGES)[number];

// The honest per-stage coverage states. There is deliberately no "covered" boolean -- a stage is only "live"
// when its real reader detects, and "not-covered" is a distinct, by-design boundary (no crawl).
export type StageDetectionState = "live" | "roadmap" | "feed-gated" | "not-covered";

export type ChainStage = {
  stage: UndergroundStageKind;
  label: string;
  capability: string; // the detecting capability name; "" for a not-covered (by-design) stage
  state: StageDetectionState;
  detail: string; // honest description of what detects here, or why it is a factual boundary
  findings: number | null; // a real count when live; null otherwise (never a fabricated 0-as-covered)
};

export type UndergroundChain = {
  scope: "estate" | "client";
  scopeLabel: string;
  stages: ChainStage[]; // exactly 5, in chain order
  liveCount: number;
  roadmapCount: number;
  feedGatedCount: number;
  notCoveredCount: number;
  tally: string; // the honest split -- never "full 5-stage coverage"
  differentiator: string; // correlation-not-crawling + truthful subprocessor disclosure (factual, no puffery)
};

// The honest differentiator, stated factually (no "best / most comprehensive / unmatched" puffery): how
// Korrith works vs vendors reselling opaque feeds.
export const CORRELATION_NOT_CRAWLING =
  "Korrith correlates your inventory against reputable, disclosed sources and does not crawl dark-web markets (so brokerage reads not-covered). When a breach-intel feed is wired, its subprocessor is disclosed in your DPA and subprocessor list — unlike vendors reselling opaque feeds with undisclosed sourcing.";

const STAGE_LABEL: Record<UndergroundStageKind, string> = {
  compromise: "Compromise (initial infection / credential theft)",
  aggregation: "Aggregation (credentials collected into a corpus)",
  brokerage: "Brokerage (sold / traded on a market)",
  acquisition: "Acquisition (a buyer obtains the credentials)",
  execution: "Execution (impersonation / account takeover)",
};

// The 5-stage underground chain for a scope, composed READ-ONLY from the existing capabilities. Each stage's
// state is derived from its real reader; brokerage is not-covered by construction. No score, zero migration.
export async function undergroundChainForScope(orgId: string, scope: ActiveScope): Promise<UndergroundChain> {
  const isEstate = scope.kind === "estate";
  const scopeLabel = isEstate ? "estate" : scope.clientName;

  // COMPROMISE -- infostealer artifacts. Estate: live if the host deep-check ran; else roadmap (evidence not
  // wired). Client: roadmap (infostealer findings are estate/host-internal; a client lights up once its host
  // agent is enrolled) -- never fabricated live for a client.
  let compromise: ChainStage;
  if (!isEstate) {
    compromise = { stage: "compromise", label: STAGE_LABEL.compromise, capability: "infostealer-artifacts", state: "roadmap", detail: "host-internal detection; it lights up for this client once its host agent is enrolled (never attributed from the estate).", findings: null };
  } else {
    const info = await infostealerState(orgId);
    compromise = info && info.status !== "unavailable"
      ? { stage: "compromise", label: STAGE_LABEL.compromise, capability: "infostealer-artifacts", state: "live", detail: "active infostealer artifacts on the host are detected now (confirmed signature / drop-path / browser-credential access).", findings: info.confirmedCount }
      : { stage: "compromise", label: STAGE_LABEL.compromise, capability: "infostealer-artifacts", state: "roadmap", detail: "the host deep-check evidence is not wired yet; it lights up when the host agent provides it.", findings: null };
  }

  // AGGREGATION + ACQUISITION -- gated on the breach-intel feed (a disclosed subprocessor). Wired => live; else
  // a FACTUAL BOUNDARY (feed-gated), honest-unavailable, never "covered" and never "coming soon".
  const breach = await breachExposureForScope(orgId, scope);
  const feedWired = breach.configured && breach.state === "live";

  const aggregation: ChainStage = feedWired
    ? { stage: "aggregation", label: STAGE_LABEL.aggregation, capability: "breach-exposure", state: "live", detail: "your assets are correlated against the wired breach corpus.", findings: breach.exposureCount }
    : { stage: "aggregation", label: STAGE_LABEL.aggregation, capability: "breach-exposure", state: "feed-gated", detail: "detection here requires a breach-intel feed (a disclosed subprocessor) that is not currently wired — honest-unavailable, not covered.", findings: null };

  // BROKERAGE -- NOT COVERED by design: no dark-web market crawl exists. This is the honest differentiator.
  const brokerage: ChainStage = { stage: "brokerage", label: STAGE_LABEL.brokerage, capability: "", state: "not-covered", detail: "Korrith correlates reputable, disclosed sources; it does not crawl dark-web markets, so brokerage is not covered by design (a factual boundary, not a gap to hide).", findings: null };

  let acquisition: ChainStage;
  if (feedWired) {
    const cred = await credentialExposureLifecycleForScope(orgId, scope);
    acquisition = { stage: "acquisition", label: STAGE_LABEL.acquisition, capability: "breach-exposure + credential-exposure", state: "live", detail: "a corpus hit means a buyer can access the credential; a gated re-check proves whether it is still accepted (proven-live).", findings: cred.counts.provenLive };
  } else {
    acquisition = { stage: "acquisition", label: STAGE_LABEL.acquisition, capability: "breach-exposure + credential-exposure", state: "feed-gated", detail: "detection here requires the breach-intel feed and the validation cage, not currently wired — honest-unavailable, not covered.", findings: null };
  }

  // EXECUTION -- LIVE: the impersonation kill-chain (public DNS / CT / RDAP, observation-only) confirms
  // lookalikes now, and the D6 takedown workflow is the response. A real, wired capability.
  const kc = await impersonationKillChainForScope(orgId, scope);
  const execution: ChainStage = { stage: "execution", label: STAGE_LABEL.execution, capability: "impersonation kill-chain + credential-exposure + takedown (D6)", state: "live", detail: `${kc.armedCount} armed lookalike${kc.armedCount === 1 ? "" : "s"} confirmed at the execution stage; a takedown request (D6) is the human-authorized response.`, findings: kc.armedCount };

  const stages: ChainStage[] = [compromise, aggregation, brokerage, acquisition, execution];
  const liveCount = stages.filter((s) => s.state === "live").length;
  const roadmapCount = stages.filter((s) => s.state === "roadmap").length;
  const feedGatedCount = stages.filter((s) => s.state === "feed-gated").length;
  const notCoveredCount = stages.filter((s) => s.state === "not-covered").length;

  const tally = `${liveCount} of 5 stages detecting now${roadmapCount ? `, ${roadmapCount} roadmap` : ""}; ${feedGatedCount} feed-gated (breach-intel not wired); ${notCoveredCount} not covered by design (no market crawl). This is genuine partial coverage, not a claim of covering every stage.`;

  return { scope: isEstate ? "estate" : "client", scopeLabel, stages, liveCount, roadmapCount, feedGatedCount, notCoveredCount, tally, differentiator: CORRELATION_NOT_CRAWLING };
}

// The scannable channel copy of the chain, for the anti-overpromise framing guard. Positioning is where
// overpromise creeps in: this must never imply full-chain coverage, never puff ("best / most comprehensive"),
// and never render a feed-gated stage as "coming soon". It joins the tally + differentiator + each stage's
// label + detail (all of which are factual boundaries).
export function undergroundChainFramingText(chain: UndergroundChain): string {
  const parts: string[] = [chain.tally, chain.differentiator];
  for (const s of chain.stages) parts.push(s.label, s.detail);
  return parts.join("\n");
}
