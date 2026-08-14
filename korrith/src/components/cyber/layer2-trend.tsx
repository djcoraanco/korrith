import { Layers, ArrowUp, ArrowDown, Minus } from "lucide-react";

import { Panel } from "@/components/instrument/instrument";
import { relativeTime } from "@/lib/utils";
import { MIN_L2_TREND_POINTS, type Layer2Trend, type Layer2Snapshot } from "@/lib/layer2-posture";

/*
 * Layer 2 posture trend panel, shared by BOTH profiles. The sibling of the Layer 1
 * posture-trend panel: it plots only real per-sweep Layer 2 snapshots, the count of
 * capabilities a scan actually ran for (covered) and the open Layer 2 finding count
 * over time. Below the minimum number of snapshots it shows an honest "not enough
 * history yet" state instead of a misleading single point. The caller passes the
 * scope-correct trend and snapshot, so a client never sees estate or other-client data.
 * Nothing here is a clean bill from a scan that did not run: a capability whose scan
 * could not run reads unavailable, and a host-gated capability reads roadmap.
 */

const W = 320;
const H = 48;
const PAD = 4;

function line(values: number[], min: number, max: number, h: number): string {
  const n = values.length;
  if (n === 0) return "";
  const span = Math.max(1, max - min);
  return values
    .map((v, i) => {
      const x = n === 1 ? W / 2 : PAD + (i * (W - 2 * PAD)) / (n - 1);
      const y = PAD + (1 - (v - min) / span) * (h - 2 * PAD);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
}

const stateColor = (s: string): string =>
  s === "found" ? "var(--k-red)" : s === "clean" ? "var(--k-green)" : s === "unavailable" ? "var(--k-amber)" : "var(--k-faint)";
const stateWord = (s: string): string =>
  s === "found" ? "findings" : s === "clean" ? "clean" : s === "unavailable" ? "unavailable" : "roadmap";

export function Layer2TrendPanel({ trend, snapshot, title = "Layer 2 posture trend" }: { trend: Layer2Trend; snapshot: Layer2Snapshot; title?: string }) {
  if (!trend.enough) {
    return (
      <Panel icon={Layers} title={title}>
        <div className="px-5 py-8 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
          Not enough history yet. At least {MIN_L2_TREND_POINTS} sweeps are needed to plot a Layer 2 trend.
          {trend.points.length === 1 ? " One sweep is on record so far." : ""}
        </div>
      </Panel>
    );
  }

  const covered = trend.points.map((p) => p.covered);
  const opens = trend.points.map((p) => p.openFindings);
  const maxCovered = Math.max(1, ...covered);
  const maxOpen = Math.max(1, ...opens);
  const dOpen = trend.latest && trend.previous ? trend.latest.openFindings - trend.previous.openFindings : 0;
  const DIcon = dOpen < 0 ? ArrowDown : dOpen > 0 ? ArrowUp : Minus;
  // Fewer open findings is an improvement, so a drop is green.
  const dColor = dOpen < 0 ? "var(--k-green)" : dOpen > 0 ? "var(--k-red)" : "var(--k-faint)";
  const dLabel = dOpen === 0 ? "no change since last sweep" : `${dOpen > 0 ? "+" : ""}${dOpen} open since last sweep`;

  return (
    <Panel
      icon={Layers}
      title={title}
      right={
        <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>
          {snapshot.covered} covered · {snapshot.openFindings} open
        </span>
      }
    >
      <div className="px-5 py-4" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
        {/* Explicit window label, so the trend is never read as a 24h figure. */}
        <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", lineHeight: 1.5 }} data-trend-window>
          Window: the recorded sweep history (one point per sweep), compared across sweeps, not the last 24h.
        </div>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span className="font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", textTransform: "uppercase", letterSpacing: ".08em" }}>
            capabilities covered over time
          </span>
          <span className="font-mono" style={{ display: "inline-flex", alignItems: "center", gap: 4, fontSize: 11, color: dColor }}>
            <DIcon size={12} /> {dLabel}
          </span>
        </div>
        <svg viewBox={`0 0 ${W} ${H}`} width="100%" height={H} preserveAspectRatio="none" role="img" aria-label="Layer 2 capabilities covered over time">
          <polyline points={line(covered, 0, maxCovered, H)} fill="none" stroke="var(--k-green)" strokeWidth="1.75" strokeLinejoin="round" strokeLinecap="round" />
        </svg>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: 2 }}>
          <span className="font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", textTransform: "uppercase", letterSpacing: ".08em" }}>
            open Layer 2 findings over time
          </span>
          <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>
            {opens[opens.length - 1]} open now
          </span>
        </div>
        <svg viewBox={`0 0 ${W} 30`} width="100%" height={30} preserveAspectRatio="none" role="img" aria-label="Open Layer 2 findings over time">
          <polyline
            points={opens
              .map((v, i) => {
                const x = opens.length === 1 ? W / 2 : PAD + (i * (W - 2 * PAD)) / (opens.length - 1);
                const y = 3 + (1 - v / maxOpen) * 24;
                return `${x.toFixed(1)},${y.toFixed(1)}`;
              })
              .join(" ")}
            fill="none"
            stroke="var(--k-sub)"
            strokeWidth="1.25"
            strokeLinejoin="round"
          />
        </svg>
        <div className="flex flex-wrap gap-x-4 gap-y-1" style={{ marginTop: 4 }}>
          {snapshot.capabilities.map((c) => (
            <span key={c.id} className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)" }}>
              {c.label}: <span style={{ color: stateColor(c.state) }}>{stateWord(c.state)}{c.state === "found" ? ` (${c.openFindings})` : ""}</span>
            </span>
          ))}
        </div>
        <div className="font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", marginTop: 2 }}>
          {trend.points.length} sweep{trend.points.length === 1 ? "" : "s"} on record
          {trend.points[0] ? ` · oldest ${relativeTime(trend.points[0].at)}` : ""}
          {trend.latest ? ` · last ${relativeTime(trend.latest.at)}` : ""}. covered means a scan actually ran; unavailable means it could not, never a clean bill.
        </div>
      </div>
    </Panel>
  );
}
