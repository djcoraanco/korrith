import { toneColor } from "@/components/instrument/instrument";
import type { PostureScore, DomainScore } from "@/lib/posture-score";

/*
 * The "how this is scored" breakdown for the Security posture score. Native
 * <details> so it needs no client JS and prints cleanly. Shows each assessed
 * check, its grade, its fixed weight, and the points it contributes, once per
 * unique domain (no fractional split across duplicate site rows), so the 0-100
 * score (higher is better) is fully reconstructable. With more than one domain it
 * also lists the per-domain scores and the documented aggregate. Shared by both
 * profiles.
 */
export function ScoreBreakdown({ posture, scope, perDomain = [] }: { posture: PostureScore; scope: "client" | "estate"; perDomain?: DomainScore[] }) {
  if (posture.score == null || posture.breakdown.length === 0) return null;
  const multiHost = new Set(posture.breakdown.map((b) => b.host)).size > 1;
  const aggNote =
    perDomain.length > 1
      ? `aggregate is the weighted average across each of the ${perDomain.length} unique domains' graded checks; per-domain scores below.`
      : scope === "estate"
        ? "weighted average across every graded check in the estate, counted once per unique domain."
        : "weighted average of the in-scope domain's graded Layer 1 checks.";
  return (
    <details className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>
      <summary style={{ cursor: "pointer", color: "var(--k-blue)", padding: "2px 0" }}>how this is scored</summary>
      <div style={{ marginTop: 8, lineHeight: 1.6 }}>
        <div style={{ color: "var(--k-faint)", marginBottom: 6 }}>
          {aggNote} grade to sub-score: A 100, B 85, C 70, D 55, F 20. unassessed layers are excluded, not penalised.
        </div>
        {perDomain.length > 1 ? (
          <div style={{ color: "var(--k-sub)", marginBottom: 6 }}>
            per domain: {perDomain.map((d) => `${d.domain} ${d.score == null ? "n/a" : d.score}`).join(" · ")}
          </div>
        ) : null}
        {/* Defined column widths and a real column gap so cells never overlap when a
            check name wraps: the check column is the flexible one (the host column is a
            second, smaller flexible track in the multi-host case), and grade/weight/adds
            are fixed and single-line. Cells are TOP-aligned so a two-line check name stays
            beside its own grade rather than centring the grade against its second line. */}
        <div style={{ display: "grid", gridTemplateColumns: multiHost ? "0.9fr 1.8fr 44px 54px 56px" : "1fr 44px 54px 56px", gap: "6px 12px", alignItems: "start" }}>
          {multiHost ? <span style={{ color: "var(--k-faint)" }}>host</span> : null}
          <span style={{ color: "var(--k-faint)" }}>check</span>
          <span style={{ color: "var(--k-faint)", whiteSpace: "nowrap" }}>grade</span>
          <span style={{ color: "var(--k-faint)", whiteSpace: "nowrap" }}>weight</span>
          <span style={{ color: "var(--k-faint)", whiteSpace: "nowrap" }}>adds</span>
          {posture.breakdown.map((b, i) => (
            <Row key={`${b.host ?? ""}-${b.key}-${i}`} multiHost={multiHost} host={b.host} label={b.label} grade={b.grade} weight={b.weight} adds={b.contribution} />
          ))}
        </div>
        <div style={{ marginTop: 8, color: "var(--k-text)" }}>
          score = sum of contributions = <b style={{ color: toneColor(posture.band ?? "amber") }}>{posture.score}</b> / 100 · higher is better
        </div>
      </div>
    </details>
  );
}

function Row({ multiHost, host, label, grade, weight, adds }: { multiHost: boolean; host?: string; label: string; grade: string; weight: number; adds: number }) {
  return (
    <>
      {multiHost ? <span style={{ color: "var(--k-faint)", minWidth: 0, overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{host}</span> : null}
      {/* The check name wraps WITHIN its own track (minWidth:0 + break-word), never
          bleeding into the grade column. */}
      <span style={{ color: "var(--k-sub)", minWidth: 0, overflowWrap: "break-word" }}>{label}</span>
      <span style={{ color: "var(--k-text)", whiteSpace: "nowrap" }}>{grade}</span>
      <span style={{ color: "var(--k-faint)", whiteSpace: "nowrap" }}>{weight}%</span>
      <span style={{ color: "var(--k-text)", whiteSpace: "nowrap" }}>+{adds.toFixed(1)}</span>
    </>
  );
}
