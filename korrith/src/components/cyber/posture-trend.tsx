import { TrendingUp, ArrowUp, ArrowDown, Minus } from "lucide-react";

import { Panel, toneColor } from "@/components/instrument/instrument";
import { scoreBand } from "@/lib/posture-score";
import { relativeTime } from "@/lib/utils";
import { MIN_TREND_POINTS, type PostureTrend, type TrendPoint } from "@/lib/posture-trend";

/*
 * Posture trend panel, shared by the estate and client dashboards and cyber
 * pages. It plots only real snapshots from the sweep history: the posture score
 * over time and the open-finding count over time. Below the minimum number of
 * scored sweeps it shows an honest "not enough history yet" state instead of a
 * misleading single point. Same component, both profiles; the caller passes the
 * scope-correct trend so a client never sees estate or other-client data.
 */

const W = 320;
const H = 64;
const PAD = 4;

function linePoints(values: (number | null)[], min: number, max: number): string {
  const n = values.length;
  if (n === 0) return "";
  const span = Math.max(1, max - min);
  return values
    .map((v, i) => {
      if (v == null) return null;
      const x = n === 1 ? W / 2 : PAD + (i * (W - 2 * PAD)) / (n - 1);
      const y = PAD + (1 - (v - min) / span) * (H - 2 * PAD);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .filter(Boolean)
    .join(" ");
}

function deltaChip(latest: TrendPoint | null, previous: TrendPoint | null) {
  if (!latest || latest.score == null || !previous || previous.score == null) return null;
  const d = latest.score - previous.score;
  const Icon = d > 0 ? ArrowUp : d < 0 ? ArrowDown : Minus;
  const color = d > 0 ? "var(--k-green)" : d < 0 ? "var(--k-red)" : "var(--k-faint)";
  const label = d === 0 ? "no change since last sweep" : `${d > 0 ? "+" : ""}${d} pts since last sweep`;
  return (
    <span className="font-mono" style={{ display: "inline-flex", alignItems: "center", gap: 4, fontSize: 11, color }}>
      <Icon size={12} /> {label}
    </span>
  );
}

export function PostureTrendPanel({ trend, title = "Posture trend" }: { trend: PostureTrend; title?: string }) {
  const scored = trend.points.filter((p) => p.score != null);

  if (!trend.enough) {
    return (
      <Panel icon={TrendingUp} title={title}>
        <div className="px-5 py-8 text-center font-mono" style={{ fontSize: 12, color: "var(--k-faint)" }}>
          Not enough history yet. At least {MIN_TREND_POINTS} sweeps are needed to plot a trend.
          {scored.length === 1 ? " One sweep is on record so far." : ""}
        </div>
      </Panel>
    );
  }

  const scores = trend.points.map((p) => p.score);
  const opens = trend.points.map((p) => p.open);
  const maxOpen = Math.max(1, ...opens);
  const latest = trend.latest;
  const band = latest && latest.score != null ? scoreBand(latest.score) : "amber";
  const scoreColor = toneColor(band);

  return (
    <Panel
      icon={TrendingUp}
      title={title}
      right={
        latest && latest.score != null ? (
          <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>
            {latest.score}
            {latest.grade ? ` · ${latest.grade}` : ""}
          </span>
        ) : null
      }
    >
      <div className="px-5 py-4" style={{ display: "flex", flexDirection: "column", gap: 8 }}>
        {/* Explicit window label, so the trend is never read as a 24h figure: each
            point is one recorded sweep and the comparison is across sweeps. */}
        <div className="font-mono" style={{ fontSize: 10, color: "var(--k-faint)", lineHeight: 1.5 }} data-trend-window>
          Window: the recorded sweep history (one point per sweep), compared across sweeps, not the last 24h.
        </div>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
          <span className="font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", textTransform: "uppercase", letterSpacing: ".08em" }}>
            score over time
          </span>
          {deltaChip(trend.latest, trend.previous)}
        </div>
        <svg viewBox={`0 0 ${W} ${H}`} width="100%" height={H} preserveAspectRatio="none" role="img" aria-label="Posture score over time">
          {/* baseline at score 50 (the amber threshold), for reference */}
          <line x1={PAD} y1={PAD + (1 - 50 / 100) * (H - 2 * PAD)} x2={W - PAD} y2={PAD + (1 - 50 / 100) * (H - 2 * PAD)} stroke="var(--k-line)" strokeWidth="1" strokeDasharray="2 3" />
          <polyline points={linePoints(scores, 0, 100)} fill="none" stroke={scoreColor} strokeWidth="1.75" strokeLinejoin="round" strokeLinecap="round" />
          {scores.map((v, i) =>
            v == null ? null : (
              <circle
                key={i}
                cx={trend.points.length === 1 ? W / 2 : PAD + (i * (W - 2 * PAD)) / (trend.points.length - 1)}
                cy={PAD + (1 - v / 100) * (H - 2 * PAD)}
                r={i === scores.length - 1 ? 2.6 : 1.5}
                fill={scoreColor}
              />
            )
          )}
        </svg>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: 2 }}>
          <span className="font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", textTransform: "uppercase", letterSpacing: ".08em" }}>
            open findings over time
          </span>
          <span className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>
            {opens[opens.length - 1]} open now
          </span>
        </div>
        <svg viewBox={`0 0 ${W} 30`} width="100%" height={30} preserveAspectRatio="none" role="img" aria-label="Open findings over time">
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
        <div className="font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", marginTop: 2 }}>
          {trend.points.length} sweep{trend.points.length === 1 ? "" : "s"} on record
          {trend.points[0] ? ` · oldest ${relativeTime(trend.points[0].at)}` : ""}
          {latest ? ` · last ${relativeTime(latest.at)}` : ""}
        </div>
      </div>
    </Panel>
  );
}
