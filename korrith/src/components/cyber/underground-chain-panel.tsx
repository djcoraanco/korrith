import { GitBranch } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import type { UndergroundChain, ChainStage } from "@/lib/agents/underground-chain";

/*
 * D7 -- the 5-stage underground-chain panel. It shows HONEST PARTIAL coverage: each stage renders visually +
 * semantically distinct by its real coverage, so a viewer sees exactly where Korrith detects and where it does
 * not. It NEVER implies coverage of every stage.
 *   - live (green): a real reader detects now -- shows the detecting capability + count.
 *   - roadmap (amber): the capability exists but this scope's producer isn't enrolled yet.
 *   - feed-gated (amber, dashed): a FACTUAL BOUNDARY -- detection here needs the breach-intel feed (a disclosed
 *     subprocessor), not wired. It is a factual boundary, not a promise or a locked teaser, and not styled as covered.
 *   - not-covered (faint, dashed): brokerage -- Korrith correlates, it does not crawl markets (by design).
 * The differentiator is stated factually (no best/most-comprehensive puffery). Moves no posture score.
 */

const mono = "font-mono";

const STATE_TONE: Record<ChainStage["state"], string> = {
  live: "var(--k-green)",
  roadmap: "var(--k-amber)",
  "feed-gated": "var(--k-amber)",
  "not-covered": "var(--k-faint)",
};
const STATE_LABEL: Record<ChainStage["state"], string> = {
  live: "detecting now",
  roadmap: "roadmap — not yet wired for this scope",
  "feed-gated": "feed-gated — honest-unavailable (not covered)",
  "not-covered": "not covered by design",
};

function StageRow({ s, index }: { s: ChainStage; index: number }) {
  const tone = STATE_TONE[s.state];
  const dashed = s.state === "feed-gated" || s.state === "not-covered";
  const mark = s.state === "live" ? "✓" : s.state === "roadmap" ? "○" : "—";
  return (
    <div data-chain-stage data-stage={s.stage} data-stage-state={s.state} className={`${mono} px-5 py-3`} style={{ borderTop: "1px solid var(--k-line)", borderLeft: `3px ${dashed ? "dashed" : "solid"} ${tone}`, display: "flex", flexDirection: "column", gap: 4 }}>
      <div className="flex flex-wrap items-baseline gap-3">
        <span style={{ fontSize: 10.5, color: "var(--k-faint)", minWidth: 18 }}>{index + 1}</span>
        <span style={{ fontSize: 12, color: s.state === "not-covered" ? "var(--k-faint)" : "var(--k-text)", flex: "1 1 260px" }}>{s.label}</span>
        <span data-stage-label style={{ fontSize: 10.5, color: tone, fontStyle: dashed ? "italic" : "normal" }}>{mark} {STATE_LABEL[s.state]}{s.state === "live" && s.findings != null ? ` · ${s.findings}` : ""}</span>
      </div>
      <div style={{ fontSize: 10, color: "var(--k-faint)", lineHeight: 1.6 }}>
        {s.capability ? <span style={{ color: "var(--k-sub)" }}>{s.capability}</span> : null}{s.capability ? " — " : ""}{s.detail}
      </div>
    </div>
  );
}

export function UndergroundChainPanel({ chain }: { chain: UndergroundChain }) {
  return (
    <Panel
      icon={GitBranch}
      title={`Underground chain — 5-stage coverage${chain.scope === "client" ? ` · ${chain.scopeLabel}` : ""}`}
      right={<span data-chain-tally className={mono} style={{ fontSize: 11, color: "var(--k-faint)" }}>{chain.liveCount}/5 detecting · {chain.feedGatedCount} feed-gated · {chain.notCoveredCount} by design</span>}
    >
      <div className={`${mono} px-5 py-3`} data-underground-chain data-scope={chain.scope} style={{ fontSize: 11, color: "var(--k-faint)", lineHeight: 1.7 }}>
        The underground chain — compromise → aggregation → brokerage → acquisition → execution — with HONEST per-stage coverage. {chain.tally} Each stage reads
        <span style={{ color: "var(--k-green)" }}> detecting now</span>,
        <span style={{ color: "var(--k-amber)" }}> roadmap</span>,
        <span style={{ color: "var(--k-amber)" }}> feed-gated</span> (a factual boundary — detection needs a breach-intel feed not wired), or
        <span style={{ color: "var(--k-faint)" }}> not covered by design</span>. It moves no posture score.
      </div>

      {chain.stages.map((s, i) => <StageRow key={s.stage} s={s} index={i} />)}

      {/* The differentiator, stated factually (no puffery). */}
      <div className={`${mono} px-5 py-2`} data-chain-differentiator style={{ fontSize: 9.5, color: "var(--k-faint)", borderTop: "1px solid var(--k-line)", lineHeight: 1.6 }}>
        {chain.differentiator}
      </div>
    </Panel>
  );
}
