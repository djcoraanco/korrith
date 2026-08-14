import * as React from "react";
import type { LucideIcon } from "lucide-react";

/*
 * Instrument framing primitives, ported from design/dashboard-reference.jsx.
 * Pure presentational server components. Every color resolves to a --k-* token,
 * so they recolor across light and dark with no hardcoded hex. Sizing stays as
 * inline styles to match the reference exactly.
 */

export type Tone = "red" | "amber" | "blue" | "green" | "sub" | "faint";

export function toneColor(t: Tone | string): string {
  return `var(--k-${t})`;
}

// Corner brackets that frame each panel.
export function Corners() {
  const s: React.CSSProperties = {
    position: "absolute",
    width: 9,
    height: 9,
    pointerEvents: "none",
  };
  const b = "1px solid var(--k-bracket)";
  return (
    <>
      <span style={{ ...s, top: -1, left: -1, borderTop: b, borderLeft: b }} />
      <span style={{ ...s, top: -1, right: -1, borderTop: b, borderRight: b }} />
      <span style={{ ...s, bottom: -1, left: -1, borderBottom: b, borderLeft: b }} />
      <span style={{ ...s, bottom: -1, right: -1, borderBottom: b, borderRight: b }} />
    </>
  );
}

export function Panel({
  title,
  icon: Icon,
  right,
  children,
  style,
}: {
  title?: string;
  icon?: LucideIcon;
  right?: React.ReactNode;
  children?: React.ReactNode;
  style?: React.CSSProperties;
}) {
  return (
    <div
      className="relative"
      style={{ background: "var(--k-panel)", border: "1px solid var(--k-line)", ...style }}
    >
      <Corners />
      {title && (
        <div
          className="flex items-center justify-between px-4"
          style={{ height: 40, borderBottom: "1px solid var(--k-line)" }}
        >
          <div className="flex items-center gap-2">
            {Icon && <Icon size={15} color="var(--k-blue)" />}
            <span style={{ fontSize: 13, fontWeight: 500, color: "var(--k-text)" }}>
              {title}
            </span>
          </div>
          {right}
        </div>
      )}
      {children}
    </div>
  );
}

export function Bar({ p, c }: { p: number; c?: string }) {
  return (
    <div style={{ height: 4, background: "var(--k-line)", position: "relative" }}>
      <div
        style={{
          position: "absolute",
          left: 0,
          top: 0,
          bottom: 0,
          width: `${Math.max(0, Math.min(100, p))}%`,
          background: c || "var(--k-blue)",
        }}
      />
    </div>
  );
}

// A bordered status cell: icon, label, status dot, and two mono detail lines.
export function Cell({
  icon: Icon,
  label,
  status,
  sc,
  l1,
  l2,
  borderLeft = true,
}: {
  icon: LucideIcon;
  label: string;
  status: string;
  sc: string;
  l1: string;
  l2: string;
  borderLeft?: boolean;
}) {
  return (
    <div
      className="px-4 py-3"
      style={{ borderLeft: borderLeft ? "1px solid var(--k-line)" : "none" }}
    >
      <div className="flex items-center gap-2" style={{ marginBottom: 7 }}>
        <Icon size={15} color={sc} />
        <span style={{ fontSize: 13, color: "var(--k-text)", flex: 1 }}>{label}</span>
        <span
          className="flex items-center gap-1.5 font-mono"
          style={{ fontSize: 10, color: sc }}
        >
          <span style={{ width: 6, height: 6, borderRadius: 9, background: sc }} />
          {status}
        </span>
      </div>
      <div className="font-mono" style={{ fontSize: 11, color: "var(--k-sub)" }}>
        {l1}
      </div>
      <div
        className="font-mono"
        style={{ fontSize: 11, color: "var(--k-faint)", marginTop: 2 }}
      >
        {l2}
      </div>
    </div>
  );
}

export function StatusDot({ color, size = 6 }: { color: string; size?: number }) {
  return (
    <span
      style={{ width: size, height: size, borderRadius: 9, background: color, display: "inline-block" }}
    />
  );
}

type RadarNode = { a: number; r: number; c: Tone; flag?: boolean };

// Argus watchfloor: rings, rotating sweep, flagged node pings, pulsing eye.
// Animations are CSS and respect prefers-reduced-motion (see globals/markup).
export function Radar({ nodes }: { nodes?: RadarNode[] }) {
  const cx = 130;
  const cy = 130;
  const rings = [40, 72, 104, 124];
  const data: RadarNode[] =
    nodes ?? [
      { a: 25, r: 60, c: "green" },
      { a: 82, r: 98, c: "blue" },
      { a: 138, r: 48, c: "green" },
      { a: 176, r: 112, c: "amber", flag: true },
      { a: 228, r: 82, c: "green" },
      { a: 300, r: 106, c: "red", flag: true },
      { a: 334, r: 64, c: "blue" },
    ];
  const pt = (a: number, r: number): [number, number] => [
    cx + r * Math.cos((a * Math.PI) / 180),
    cy + r * Math.sin((a * Math.PI) / 180),
  ];
  const w1 = pt(-22, 124);
  const w2 = pt(22, 124);
  return (
    <svg
      viewBox="0 0 260 260"
      style={{ width: "100%", maxWidth: 250, height: "auto" }}
      aria-label="Argus watchfloor"
    >
      <defs>
        <radialGradient id="argus-sweep" cx="0.5" cy="0.5" r="0.5">
          <stop offset="0%" stopColor="var(--k-blue)" stopOpacity="0.22" />
          <stop offset="100%" stopColor="var(--k-blue)" stopOpacity="0" />
        </radialGradient>
      </defs>
      <line x1={cx} y1={6} x2={cx} y2={254} stroke="var(--k-line)" strokeWidth="1" />
      <line x1={6} y1={cy} x2={254} y2={cy} stroke="var(--k-line)" strokeWidth="1" />
      {rings.map((r, i) => (
        <circle
          key={i}
          cx={cx}
          cy={cy}
          r={r}
          fill="none"
          stroke={i === rings.length - 1 ? "var(--k-line-hi)" : "var(--k-line)"}
          strokeWidth="1"
        />
      ))}
      {[0, 90, 180, 270].map((a) => {
        const [x1, y1] = pt(a, 118);
        const [x2, y2] = pt(a, 124);
        return (
          <line key={a} x1={x1} y1={y1} x2={x2} y2={y2} stroke="var(--k-line-hi)" strokeWidth="1.5" />
        );
      })}
      <g className="sweep">
        <path
          d={`M${cx} ${cy} L${w1[0]} ${w1[1]} A124 124 0 0 1 ${w2[0]} ${w2[1]} Z`}
          fill="url(#argus-sweep)"
        />
        <line
          x1={cx}
          y1={cy}
          x2={pt(0, 124)[0]}
          y2={pt(0, 124)[1]}
          stroke="var(--k-blue)"
          strokeWidth="1"
          opacity="0.55"
        />
      </g>
      {data.map((n, i) => {
        const [x, y] = pt(n.a, n.r);
        return (
          <g key={i}>
            {n.flag && (
              <circle
                cx={x}
                cy={y}
                r="7"
                fill="none"
                stroke={toneColor(n.c)}
                strokeWidth="1"
                className="ping"
              />
            )}
            <circle cx={x} cy={y} r="3" fill={toneColor(n.c)} />
          </g>
        );
      })}
      <circle cx={cx} cy={cy} r="16" fill="var(--k-blue)" opacity="0.12" />
      <circle cx={cx} cy={cy} r="7" fill="none" stroke="var(--k-blue)" strokeWidth="1.5" />
      <circle cx={cx} cy={cy} r="2.5" fill="var(--k-blue)" className="core" />
    </svg>
  );
}

// Keyframes for the radar. Rendered once on the dashboard. Reduced motion safe.
export function RadarStyles() {
  return (
    <style>{`
      .sweep{transform-origin:130px 130px;animation:k-sw 7s linear infinite}
      .core{animation:k-cp 2.6s ease-in-out infinite}
      .ping{animation:k-pg 2.6s ease-out infinite}
      @keyframes k-sw{to{transform:rotate(360deg)}}
      @keyframes k-cp{0%,100%{opacity:.45}50%{opacity:1}}
      @keyframes k-pg{0%{opacity:.6}100%{opacity:0}}
      @media (prefers-reduced-motion: reduce){.sweep,.core,.ping{animation:none}}
    `}</style>
  );
}
