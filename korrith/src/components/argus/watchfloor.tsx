"use client";

import * as React from "react";

import { radarSeed, radarEnergy, sweepOrder, stepBeam, initialRadarState, type RadarBlip, type RadarState, type RadarMode } from "@/lib/argus/radar-motion";

/*
 * Argus cognitive watchfloor, ported from design/argus-reference.jsx.
 *
 * Every color resolves to a --k-* token; translucency uses color-mix so nothing
 * hardcodes hex. Cyan is reserved for cognition. The per-theme opacity
 * multipliers (sweep, glow, synapse, node, ingest) come from next-themes; colors
 * switch automatically through CSS. All motion respects prefers-reduced-motion.
 *
 * Targets are real: they come from findings and watched clients passed in by the
 * server. When there are none the scope stays quiet (no fabricated targets, a
 * calm low cyan trace, low bpm, monitoring state). The neural substrate, ingest
 * lanes, attention beam, processing ring and thought-waves are presentation that
 * conveys how Argus works until the real engine (ROADMAP.md) is bound to them.
 */

export type TargetColor = "red" | "amber" | "blue" | "green";
export type Target = {
  bearing: number;
  r: number;
  c: TargetColor;
  label: string;
  flag?: boolean;
};

const IDLE_T = 6; // calm sweep / scan period, seconds
const ACTIVE_T = 2.4; // faster sweep while argus-core is actively working
const SIZE = 400;
const R = SIZE / 2;
const usable = R * 0.9;
const ringFracs = [0.3, 0.52, 0.74, 0.96];

const TOKEN: Record<TargetColor | "cyan", string> = {
  red: "var(--k-red)",
  amber: "var(--k-amber)",
  blue: "var(--k-blue)",
  green: "var(--k-green)",
  cyan: "var(--k-cyan)",
};

// Apply alpha to any token without knowing its channels.
const a = (token: string, alpha: number) =>
  `color-mix(in srgb, ${token} ${Math.max(0, Math.min(100, Math.round(alpha * 100)))}%, transparent)`;

const pos = (b: number, rf: number) => {
  const rad = (b * Math.PI) / 180;
  return { x: R + usable * rf * Math.sin(rad), y: R - usable * rf * Math.cos(rad) };
};

const brainSpec: [number, number][] = [
  [20, 0.86], [55, 0.5], [95, 0.8], [130, 0.4], [160, 0.72], [200, 0.9],
  [225, 0.55], [255, 0.82], [290, 0.46], [315, 0.74], [340, 0.56],
  [10, 0.34], [115, 0.62], [245, 0.3],
];

const ingest = [{ b: 48 }, { b: 100 }, { b: 205 }, { b: 262 }, { b: 318 }];

const stateFor = (c: TargetColor | "cyan") =>
  c === "red"
    ? "scoring risk"
    : c === "amber"
      ? "ranking insight"
      : c === "blue"
        ? "correlating signals"
        : c === "green"
          ? "verifying nominal"
          : "monitoring";

function wavePoints() {
  const pts: [number, number][] = [];
  const mid = 17;
  const P = 80;
  const beat = (t: number) =>
    -2 * Math.exp(-((t - 12) ** 2) / 8) +
    2 * Math.exp(-((t - 34) ** 2) / 2) +
    -13 * Math.exp(-((t - 38) ** 2) / 2) +
    4 * Math.exp(-((t - 42) ** 2) / 3) +
    -3 * Math.exp(-((t - 58) ** 2) / 30);
  for (let x = 0; x <= SIZE; x += 2) pts.push([x, +(mid + beat(x % P)).toFixed(1)]);
  return pts
    .concat(pts.map(([x, y]) => [x + SIZE, y] as [number, number]))
    .map((p) => p.join(","))
    .join(" ");
}

// The severity weight (0..1) a target colour contributes to the dwell field: a red sector pulls the beam
// hardest, green least. Grounded in the real finding severity behind each blip.
const SEV_WEIGHT: Record<TargetColor, number> = { red: 1, amber: 0.66, blue: 0.4, green: 0.2 };
// A representative posture-style score from the worst blip colour, so a calm/empty scope reads high (calm)
// and a red scope reads low (agitated). Grounded in the real worst finding, not fabricated.
const SCORE_FOR: Record<TargetColor, number> = { red: 28, amber: 52, blue: 72, green: 86 };

export function ArgusWatchfloor({
  targets,
  scanOrder,
  agents,
  insights,
  seedKey = "estate",
}: {
  targets: Target[];
  scanOrder: number[];
  agents: number;
  insights: number;
  // The per-profile identity (the estate, or a client id) that seeds this radar's unique, non-repeating
  // motion, so the estate and every client visibly differ even with similar data.
  seedKey?: string;
}) {
  // Theme drives only the opacity multipliers; colors switch through CSS tokens.
  const [theme, setTheme] = React.useState<"dark" | "light">("dark");
  React.useEffect(() => {
    const read = () =>
      setTheme(
        document.documentElement.classList.contains("dark") ? "dark" : "light"
      );
    read();
    const obs = new MutationObserver(read);
    obs.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
    return () => obs.disconnect();
  }, []);
  const dark = theme === "dark";
  const M = dark
    ? { sweepA: 0.05, sweepB: 0.2, sweepC: 0.4, glowMul: 1, synA: 0.16, nodeA: 0.55, ingA: 0.5 }
    : { sweepA: 0.04, sweepB: 0.12, sweepC: 0.22, glowMul: 0.5, synA: 0.14, nodeA: 0.5, ingA: 0.45 };

  const quiet = targets.length === 0;

  // Live argus-core activity, polled from the server. During an active sweep or
  // a scoped analysis the radar speeds up and the header narrates the real stage
  // the engine is in; when idle it reads a calm "listening". Polling pauses when
  // the tab is hidden.
  const [activity, setActivity] = React.useState<{ active: boolean; stage: string }>({
    active: false,
    stage: "listening",
  });
  React.useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout>;
    const tick = async () => {
      if (!document.hidden) {
        try {
          const res = await fetch("/api/argus/active", { cache: "no-store" });
          if (res.ok && alive) {
            const a = await res.json();
            setActivity({ active: Boolean(a.active), stage: String(a.stage || "listening") });
          }
        } catch {
          // Transient: keep the last state and try again on the next tick.
        }
      }
      if (alive) timer = setTimeout(tick, 1500);
    };
    tick();
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, []);
  const T = activity.active ? ACTIVE_T : IDLE_T;

  const [fi, setFi] = React.useState(0);
  React.useEffect(() => {
    if (quiet || scanOrder.length === 0) return;
    setFi(0);
    const id = setInterval(() => setFi((i) => (i + 1) % scanOrder.length), 2400);
    return () => clearInterval(id);
  }, [quiet, scanOrder.length]);

  const { nodes, edges, pulses } = React.useMemo(() => {
    const ns = brainSpec.map(([b, rf]) => pos(b, rf)) as Array<{
      x: number;
      y: number;
      core?: boolean;
    }>;
    ns.push({ x: R, y: R, core: true });
    const set = new Set<string>();
    const es: [number, number][] = [];
    ns.forEach((n, i) => {
      const d = ns
        .map((m, j) => ({ j, dist: Math.hypot(n.x - m.x, n.y - m.y) }))
        .filter((o) => o.j !== i)
        .sort((x, y) => x.dist - y.dist);
      d.slice(0, 2).forEach((o) => {
        const key = i < o.j ? `${i}-${o.j}` : `${o.j}-${i}`;
        if (!set.has(key)) {
          set.add(key);
          es.push([i, o.j]);
        }
      });
    });
    const ps = es
      .filter((_, i) => i % 2 === 0)
      .map((e, i) => ({ e, dur: 3 + (i % 4) * 0.9, begin: (i * 0.6) % 5 }));
    return { nodes: ns, edges: es, pulses: ps };
  }, []);

  const wave = React.useMemo(wavePoints, []);
  const ticks = Array.from({ length: 72 }, (_, i) => i * 5);
  const flagged = targets.filter((t) => t.flag);

  const cur = quiet ? null : targets[scanOrder[fi % scanOrder.length]] ?? targets[0];
  const cp = cur ? pos(cur.bearing, cur.r) : { x: R, y: R };
  const ccol = cur ? TOKEN[cur.c] : TOKEN.cyan;
  const beamLen = Math.hypot(cp.x - R, cp.y - R);

  const nv = !cur
    ? { col: TOKEN.cyan, k: 0.5, glow: 1.2, bpm: 58, state: "monitoring" }
    : cur.c === "red"
      ? { col: TOKEN.red, k: 1.75, glow: 5, bpm: 132, state: stateFor("red") }
      : cur.c === "amber"
        ? { col: TOKEN.amber, k: 1.3, glow: 3.5, bpm: 104, state: stateFor("amber") }
        : cur.c === "blue"
          ? { col: TOKEN.cyan, k: 0.92, glow: 2, bpm: 80, state: stateFor("blue") }
          : { col: TOKEN.cyan, k: 0.62, glow: 1.5, bpm: 64, state: stateFor("green") };

  const lineFaint = a("var(--k-line)", 0.6);

  // ---- data-driven, adaptive, per-profile, non-repeating beam motion (replaces the clock rotation) ----
  // The beam angle is integrated frame by frame from a per-profile seed, a non-repeating phase function and
  // an adaptive dwell field grounded in the real blip severities; idle wanders, sweep is a directed,
  // priority-ordered traversal. Driven by requestAnimationFrame and applied directly to the DOM (no 60fps
  // React re-render). Respects prefers-reduced-motion with a calm static fallback.
  const blips: RadarBlip[] = React.useMemo(() => targets.map((t) => ({ bearing: t.bearing, severity: SEV_WEIGHT[t.c] })), [targets]);
  const worst = targets.reduce<TargetColor | null>((w, t) => (w == null || SEV_WEIGHT[t.c] > SEV_WEIGHT[w] ? t.c : w), null);
  const seed = React.useMemo(() => radarSeed(seedKey, blips), [seedKey, blips]);
  const order = React.useMemo(() => sweepOrder(blips), [blips]);
  const targetEnergy = radarEnergy({ riskScore: worst ? SCORE_FOR[worst] : null, alertCount: targets.length, bpm: nv.bpm });

  const cometRef = React.useRef<HTMLDivElement>(null);
  const beamRef = React.useRef<HTMLDivElement>(null);
  // The rAF reads the latest motion inputs through this ref, so a mode or energy change never restarts the loop.
  const motion = React.useRef({ seed, blips, order, energy: targetEnergy, target: targetEnergy, mode: (activity.active ? "sweep" : "idle") as RadarMode });
  motion.current.seed = seed;
  motion.current.blips = blips;
  motion.current.order = order;
  motion.current.target = targetEnergy;
  motion.current.mode = activity.active ? "sweep" : "idle";

  React.useEffect(() => {
    const reduce = typeof window !== "undefined" && typeof window.matchMedia === "function" && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    const apply = (deg: number) => {
      if (cometRef.current) cometRef.current.style.transform = `rotate(${deg}deg)`;
      if (beamRef.current) beamRef.current.style.transform = `rotate(${deg}deg)`;
    };
    if (reduce) {
      // Reduced motion: a calm, static beam pointing at the hottest sector (or up when quiet), no animation.
      const m = motion.current;
      apply(m.order.length ? m.blips[m.order[0]].bearing : 0);
      return;
    }
    let state: RadarState = initialRadarState(motion.current.seed);
    let raf = 0;
    let last = 0;
    const loop = (ts: number) => {
      if (!last) last = ts;
      let dt = (ts - last) / 1000;
      last = ts;
      if (dt > 0.1) dt = 0.1; // clamp a long pause (tab hidden) so the beam never jumps
      const m = motion.current;
      // Ease the energy toward its target, so the transition between calm and agitated is smooth, not a flip.
      m.energy += (m.target - m.energy) * Math.min(1, dt * 2.2);
      if (!document.hidden) {
        state = stepBeam(state, dt, { seed: m.seed, blips: m.blips, energy: m.energy, mode: m.mode, order: m.order });
        apply(state.theta);
      }
      raf = requestAnimationFrame(loop);
    };
    raf = requestAnimationFrame(loop);
    return () => cancelAnimationFrame(raf);
  }, []);

  return (
    <div className="flex flex-col items-center" style={{ gap: 12, width: "100%", maxWidth: SIZE + 4 }}>
      <style>{`
        @keyframes k-spin { to { transform: rotate(360deg) } }
        @keyframes k-flare {
          0% { opacity:1; transform:translate(-50%,-50%) scale(1.55); box-shadow:0 0 12px 3px var(--g); }
          9% { opacity:.92; }
          42% { opacity:.34; box-shadow:0 0 0 0 transparent; transform:translate(-50%,-50%) scale(1); }
          100%{ opacity:.2; box-shadow:0 0 0 0 transparent; transform:translate(-50%,-50%) scale(1); }
        }
        @keyframes k-tping { 0%{opacity:.55;transform:translate(-50%,-50%) scale(.5)} 70%{opacity:0;transform:translate(-50%,-50%) scale(2.2)} 100%{opacity:0} }
        @keyframes k-think { 0%,100%{opacity:.3} 50%{opacity:1} }
        @keyframes k-focusping { 0%{opacity:.8;transform:translate(-50%,-50%) scale(.3)} 100%{opacity:0;transform:translate(-50%,-50%) scale(2.4)} }
        @keyframes k-wavescroll { to { transform: translateX(-${SIZE}px) } }
        @keyframes k-load { 0%{width:30%} 50%{width:66%} 100%{width:38%} }
        .k-travel { transition: left 0.7s ease, top 0.7s ease, transform 0.7s ease, height 0.7s ease; }
        @media (prefers-reduced-motion: reduce){
          .k-spin,.k-flare,.k-tping,.k-think,.k-focusping,.k-wav { animation:none !important }
          .k-travel { transition:none !important }
          .k-anim-svg * { animation:none !important }
        }
      `}</style>

      {/* Scope header */}
      <div style={{ display: "flex", alignItems: "center", gap: 10, width: "100%" }}>
        <div style={{ flex: 1 }}>
          <div
            className="font-mono"
            style={{ fontSize: 10, color: "var(--k-faint)", letterSpacing: "0.12em" }}
          >
            cognitive watchfloor
          </div>
        </div>
        <span
          className="font-mono k-think"
          style={{
            fontSize: 10,
            color: "var(--k-cyan)",
            letterSpacing: "0.1em",
            animation: "k-think 2.2s ease-in-out infinite",
          }}
        >
          ● {activity.active ? activity.stage : "listening"}
        </span>
      </div>

      <div
        className="relative"
        style={{
          width: "100%",
          aspectRatio: "1 / 1",
          background: "radial-gradient(circle at 50% 50%, var(--k-panel) 0%, var(--k-ink) 92%)",
          border: "1px solid var(--k-line)",
        }}
      >
        {(["tl", "tr", "bl", "br"] as const).map((k) => {
          const t = k[0] === "t";
          const l = k[1] === "l";
          return (
            <span
              key={k}
              style={{
                position: "absolute",
                width: 11,
                height: 11,
                top: t ? -1 : undefined,
                bottom: t ? undefined : -1,
                left: l ? -1 : undefined,
                right: l ? undefined : -1,
                borderTop: t ? "1px solid var(--k-bracket)" : undefined,
                borderBottom: t ? undefined : "1px solid var(--k-bracket)",
                borderLeft: l ? "1px solid var(--k-bracket)" : undefined,
                borderRight: l ? undefined : "1px solid var(--k-bracket)",
              }}
            />
          );
        })}

        <svg
          viewBox={`0 0 ${SIZE} ${SIZE}`}
          className="k-anim-svg"
          style={{ position: "absolute", inset: 0, width: "100%", height: "100%", pointerEvents: "none" }}
        >
          <defs>
            <radialGradient id="k-vig" cx="50%" cy="50%" r="50%">
              <stop offset="58%" stopColor="transparent" />
              <stop offset="100%" stopColor="var(--k-vignette)" />
            </radialGradient>
            <filter id="k-soft" x="-40%" y="-40%" width="180%" height="180%">
              <feGaussianBlur stdDeviation="1.4" />
            </filter>
          </defs>

          {ringFracs.map((f, i) => (
            <circle
              key={i}
              cx={R}
              cy={R}
              r={usable * f}
              fill="none"
              stroke={i === ringFracs.length - 1 ? "var(--k-line)" : lineFaint}
              strokeWidth="1"
            />
          ))}
          <line x1={R} y1={R - usable * 0.96} x2={R} y2={R + usable * 0.96} stroke={lineFaint} strokeWidth="1" />
          <line x1={R - usable * 0.96} y1={R} x2={R + usable * 0.96} y2={R} stroke={lineFaint} strokeWidth="1" />

          {/* Thought-waves pulsing from the cognition core */}
          {[0, 2, 4].map((d) => (
            <circle key={d} cx={R} cy={R} fill="none" stroke={a("var(--k-cyan)", 0.5)} strokeWidth="1">
              <animate attributeName="r" values={`6;${usable * 0.9}`} dur="6s" begin={`${d}s`} repeatCount="indefinite" />
              <animate attributeName="opacity" values="0.45;0" dur="6s" begin={`${d}s`} repeatCount="indefinite" />
            </circle>
          ))}

          {/* Ingest lanes streaming inward */}
          {ingest.map((s, k) => {
            const rim = pos(s.b, 0.99);
            return (
              <g key={k}>
                <line x1={rim.x} y1={rim.y} x2={R} y2={R} stroke={a("var(--k-cyan)", 0.1)} strokeWidth="1" strokeDasharray="1 5" />
                {[0, 1].map((p) => (
                  <circle key={p} r="1.5" fill="var(--k-cyan)" opacity={M.ingA}>
                    <animateMotion path={`M${rim.x} ${rim.y} L${R} ${R}`} dur="2.6s" begin={`${k * 0.4 + p * 1.3}s`} repeatCount="indefinite" />
                    <animate attributeName="opacity" values={`${M.ingA};${M.ingA};0`} dur="2.6s" begin={`${k * 0.4 + p * 1.3}s`} repeatCount="indefinite" />
                  </circle>
                ))}
              </g>
            );
          })}

          {/* Neural substrate */}
          <g filter="url(#k-soft)">
            {edges.map(([i, j], k) => (
              <line key={k} x1={nodes[i].x} y1={nodes[i].y} x2={nodes[j].x} y2={nodes[j].y} stroke={a("var(--k-blue)", M.synA)} strokeWidth="1" />
            ))}
          </g>
          {pulses.map((p, k) => {
            const n0 = nodes[p.e[0]];
            const n1 = nodes[p.e[1]];
            return (
              <circle key={k} r="1.7" fill="var(--k-cyan)" opacity="0.9">
                <animateMotion path={`M${n0.x} ${n0.y} L${n1.x} ${n1.y}`} dur={`${p.dur}s`} begin={`${p.begin}s`} repeatCount="indefinite" />
              </circle>
            );
          })}
          {nodes.map((n, i) =>
            n.core ? null : (
              <circle key={i} cx={n.x} cy={n.y} r="1.8" fill="var(--k-blue)">
                <animate attributeName="opacity" values={`${M.nodeA * 0.3};${M.nodeA};${M.nodeA * 0.3}`} dur={`${2.4 + (i % 5) * 0.6}s`} begin={`${(i * 0.4) % 3}s`} repeatCount="indefinite" />
              </circle>
            )
          )}

          {/* Counter-rotating processing ring */}
          <g className="k-anim-svg">
            <animateTransform attributeName="transform" type="rotate" from={`360 ${R} ${R}`} to={`0 ${R} ${R}`} dur="30s" repeatCount="indefinite" />
            {[0, 1, 2, 3].map((s) => {
              const a0 = s * 90 + 12;
              const a1 = s * 90 + 58;
              const rr = usable * 0.99;
              const p0 = [R + rr * Math.sin((a0 * Math.PI) / 180), R - rr * Math.cos((a0 * Math.PI) / 180)];
              const p1 = [R + rr * Math.sin((a1 * Math.PI) / 180), R - rr * Math.cos((a1 * Math.PI) / 180)];
              return <path key={s} d={`M${p0[0]} ${p0[1]} A${rr} ${rr} 0 0 1 ${p1[0]} ${p1[1]}`} fill="none" stroke={a("var(--k-blue)", 0.28)} strokeWidth="1.5" />;
            })}
          </g>

          {/* Azimuth bezel ticks and bearings */}
          {ticks.map((t) => {
            const card = t % 90 === 0;
            const major = t % 30 === 0;
            const len = card ? 10 : major ? 7 : 4;
            const ang = (t * Math.PI) / 180;
            const r1 = usable * 0.96;
            const r2 = usable * 0.96 - len;
            return (
              <line
                key={t}
                x1={R + r1 * Math.sin(ang)}
                y1={R - r1 * Math.cos(ang)}
                x2={R + r2 * Math.sin(ang)}
                y2={R - r2 * Math.cos(ang)}
                stroke={card ? "var(--k-sub)" : major ? "var(--k-line)" : lineFaint}
                strokeWidth="1"
              />
            );
          })}
          {([["000", 0], ["090", 90], ["180", 180], ["270", 270]] as [string, number][]).map(([lbl, ang]) => {
            const rad = (ang * Math.PI) / 180;
            const rr = usable * 0.96 - 20;
            return (
              <text key={lbl} className="font-mono" x={R + rr * Math.sin(rad)} y={R - rr * Math.cos(rad) + 3} fill="var(--k-faint)" fontSize="8.5" textAnchor="middle">
                {lbl}
              </text>
            );
          })}
          {ringFracs.slice(0, 3).map((f, i) => (
            <text key={i} className="font-mono" x={R + 4} y={R - usable * f + 3} fill="var(--k-faint)" fontSize="8" opacity="0.65">
              {((i + 1) * 25).toString().padStart(3, "0")}
            </text>
          ))}
          <circle cx={R} cy={R} r={usable} fill="url(#k-vig)" />
        </svg>

        {/* Comet sweep: faint trail with a bright leading edge. Angle is driven by the rAF motion model
            (per-profile, adaptive, non-repeating), applied as a transform; reduced-motion holds it static. */}
        <div
          ref={cometRef}
          data-radar-beam="comet"
          aria-hidden="true"
          style={{
            position: "absolute",
            inset: 0,
            borderRadius: "50%",
            overflow: "hidden",
            pointerEvents: "none",
            transform: "rotate(0deg)",
            willChange: "transform",
            background: `conic-gradient(from 0deg at 50% 50%, transparent 0deg, transparent 268deg, ${a("var(--k-blue)", M.sweepA)} 318deg, ${a("var(--k-blue)", M.sweepB)} 351deg, ${a("var(--k-blue)", M.sweepC)} 360deg)`,
          }}
        />
        <div
          ref={beamRef}
          data-radar-beam="line"
          aria-hidden="true"
          style={{
            position: "absolute",
            left: "50%",
            top: R - usable,
            width: 0,
            height: usable,
            transformOrigin: "bottom center",
            pointerEvents: "none",
            transform: "rotate(0deg)",
            willChange: "transform",
            borderLeft: "1.5px solid var(--k-blue)",
            boxShadow: `0 0 8px ${a("var(--k-blue)", 0.6 * M.glowMul)}`,
          }}
        />

        {/* Attention beam from core to current focus */}
        {cur ? (
          <div
            className="k-travel"
            style={{
              position: "absolute",
              left: R,
              top: R,
              width: 1.5,
              height: beamLen,
              marginLeft: -0.75,
              transformOrigin: "center top",
              transform: `rotate(${cur.bearing - 180}deg)`,
              background: `linear-gradient(to bottom, ${a("var(--k-cyan)", 0.55)}, ${a("var(--k-cyan)", 0)})`,
              pointerEvents: "none",
            }}
          />
        ) : null}

        {/* Phosphor-persistence targets */}
        {targets.map((bl, i) => {
          const { x, y } = pos(bl.bearing, bl.r);
          const col = TOKEN[bl.c];
          const delay = `${-(bl.bearing / 360) * T}s`;
          return (
            <React.Fragment key={i}>
              {bl.flag ? (
                <span
                  className="k-tping"
                  style={{
                    position: "absolute",
                    left: `${(x / SIZE) * 100}%`,
                    top: `${(y / SIZE) * 100}%`,
                    width: 18,
                    height: 18,
                    marginLeft: -9,
                    marginTop: -9,
                    borderRadius: "50%",
                    border: `1px solid ${col}`,
                    transform: "translate(-50%,-50%)",
                    animation: `k-tping ${T}s ease-out infinite`,
                    animationDelay: delay,
                  }}
                />
              ) : null}
              <span
                className="k-flare"
                style={
                  {
                    position: "absolute",
                    left: `${(x / SIZE) * 100}%`,
                    top: `${(y / SIZE) * 100}%`,
                    width: bl.flag ? 7 : 5.5,
                    height: bl.flag ? 7 : 5.5,
                    borderRadius: "50%",
                    background: col,
                    transform: "translate(-50%,-50%)",
                    animation: `k-flare ${T}s linear infinite`,
                    animationDelay: delay,
                    ["--g"]: a(col, 0.85 * M.glowMul),
                  } as React.CSSProperties
                }
              />
            </React.Fragment>
          );
        })}

        {/* Moving focus reticle: reveals only the focused target's label */}
        {cur ? (
          <div
            className="k-travel"
            style={{
              position: "absolute",
              left: `${(cp.x / SIZE) * 100}%`,
              top: `${(cp.y / SIZE) * 100}%`,
              width: 26,
              height: 26,
              marginLeft: -13,
              marginTop: -13,
              pointerEvents: "none",
            }}
          >
            {([["tl", 0, 0], ["tr", 1, 0], ["bl", 0, 1], ["br", 1, 1]] as [string, number, number][]).map(
              ([k, rx, ry]) => (
                <span
                  key={k}
                  style={{
                    position: "absolute",
                    width: 6,
                    height: 6,
                    top: ry ? undefined : 0,
                    bottom: ry ? 0 : undefined,
                    left: rx ? undefined : 0,
                    right: rx ? 0 : undefined,
                    borderTop: !ry ? `1.3px solid ${ccol}` : undefined,
                    borderBottom: ry ? `1.3px solid ${ccol}` : undefined,
                    borderLeft: !rx ? `1.3px solid ${ccol}` : undefined,
                    borderRight: rx ? `1.3px solid ${ccol}` : undefined,
                  }}
                />
              )
            )}
            <span
              key={fi}
              className="k-focusping"
              style={{
                position: "absolute",
                left: "50%",
                top: "50%",
                width: 24,
                height: 24,
                borderRadius: "50%",
                border: `1px solid ${ccol}`,
                transform: "translate(-50%,-50%)",
                animation: "k-focusping 0.7s ease-out",
              }}
            />
            <span
              className="font-mono"
              style={{
                position: "absolute",
                bottom: "100%",
                left: "50%",
                transform: "translateX(-50%)",
                marginBottom: 4,
                fontSize: 8.5,
                color: ccol,
                whiteSpace: "nowrap",
                textShadow: dark ? `0 0 4px var(--k-ink)` : "none",
              }}
            >
              {cur.label}
            </span>
          </div>
        ) : null}

        {/* Core: flagged target pings inward, cyan cognition core */}
        <svg
          viewBox={`0 0 ${SIZE} ${SIZE}`}
          className="k-anim-svg"
          style={{ position: "absolute", inset: 0, width: "100%", height: "100%", pointerEvents: "none" }}
        >
          {flagged.map((bl, i) => {
            const t = pos(bl.bearing, bl.r);
            const col = TOKEN[bl.c];
            return (
              <circle key={i} r="2" fill={col}>
                <animateMotion path={`M${t.x} ${t.y} L${R} ${R}`} dur="1.5s" begin={`${i * 0.7}s`} repeatCount="indefinite" />
                <animate attributeName="opacity" values="1;1;0" dur="1.5s" begin={`${i * 0.7}s`} repeatCount="indefinite" />
              </circle>
            );
          })}
          <circle cx={R} cy={R} r="22" fill="none" stroke="var(--k-line)" strokeWidth="1" />
          <circle cx={R} cy={R} r="13" fill={a("var(--k-blue)", 0.1)} stroke={a("var(--k-blue)", 0.5)} strokeWidth="1.5" />
          {[0, 1, 2, 3, 4, 5].map((k) => {
            const ang = (k * 60 * Math.PI) / 180;
            return <circle key={k} cx={R + 7 * Math.sin(ang)} cy={R - 7 * Math.cos(ang)} r="1.1" fill={a("var(--k-cyan)", 0.9)} />;
          })}
          <line x1={R - 28} y1={R} x2={R - 15} y2={R} stroke="var(--k-sub)" strokeWidth="1" />
          <line x1={R + 15} y1={R} x2={R + 28} y2={R} stroke="var(--k-sub)" strokeWidth="1" />
          <line x1={R} y1={R - 28} x2={R} y2={R - 15} stroke="var(--k-sub)" strokeWidth="1" />
          <line x1={R} y1={R + 15} x2={R} y2={R + 28} stroke="var(--k-sub)" strokeWidth="1" />
          <circle cx={R} cy={R} r="3.2" fill="var(--k-cyan)">
            <animate attributeName="opacity" values="0.5;1;0.5" dur="2.2s" repeatCount="indefinite" />
            <animate attributeName="r" values="2.6;3.6;2.6" dur="2.2s" repeatCount="indefinite" />
          </circle>
        </svg>

        <div className="font-mono" style={{ position: "absolute", top: 10, left: 12, fontSize: 8.5, color: "var(--k-faint)", letterSpacing: "0.08em" }}>
          SCAN {T.toFixed(1)}s
        </div>
        <div className="font-mono" style={{ position: "absolute", top: 10, right: 12, fontSize: 8.5, color: "var(--k-amber)", letterSpacing: "0.08em", textAlign: "right" }}>
          ALERTS {flagged.length.toString().padStart(2, "0")}
        </div>
        <div className="font-mono" style={{ position: "absolute", bottom: 10, left: 12, fontSize: 8.5, color: "var(--k-faint)", letterSpacing: "0.08em" }}>
          AGENTS {agents.toString().padStart(2, "0")}
        </div>
        <div className="font-mono" style={{ position: "absolute", bottom: 10, right: 12, fontSize: 8.5, color: "var(--k-cyan)", letterSpacing: "0.08em", textAlign: "right" }}>
          INSIGHTS {insights.toString().padStart(2, "0")}
        </div>
      </div>

      {/* Reactive neural-activity strip */}
      <div className="relative" style={{ width: "100%", background: "var(--k-panel-hi)", border: "1px solid var(--k-line)", padding: "10px 12px" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 7 }}>
          <span className="font-mono" style={{ fontSize: 9.5, color: "var(--k-faint)", letterSpacing: "0.12em" }}>
            NEURAL ACTIVITY
          </span>
          <span className="font-mono" style={{ fontSize: 10, color: nv.col, transition: "color 0.6s ease" }}>
            ● {nv.state} · {nv.bpm} bpm
          </span>
        </div>
        <svg viewBox={`0 0 ${SIZE} 34`} style={{ width: "100%", height: 34, display: "block" }}>
          <g style={{ transform: `scaleY(${nv.k})`, transformBox: "view-box", transformOrigin: `${SIZE / 2}px 17px`, transition: "transform 0.6s ease" }}>
            <g className="k-wav" style={{ animation: "k-wavescroll 4s linear infinite" }}>
              <polyline
                points={wave}
                fill="none"
                stroke={nv.col}
                strokeWidth="1.2"
                style={{ transition: "stroke 0.6s ease, filter 0.6s ease", filter: `drop-shadow(0 0 ${nv.glow * M.glowMul}px ${a(nv.col, 0.8)})` }}
              />
            </g>
          </g>
          <line x1={SIZE - 2} y1="2" x2={SIZE - 2} y2="32" stroke={a(nv.col, 0.5)} strokeWidth="1" style={{ transition: "stroke 0.6s ease" }} />
        </svg>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: 7, gap: 12 }}>
          <span className="font-mono" style={{ fontSize: 9.5, color: "var(--k-sub)" }}>
            <span style={{ color: "var(--k-faint)" }}>absorbing</span> · clients · sites · tls · events · insights
          </span>
          <span style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
            <span className="font-mono" style={{ fontSize: 9.5, color: "var(--k-faint)" }}>LOAD</span>
            <span style={{ width: 54, height: 4, background: "var(--k-line)", position: "relative", overflow: "hidden" }}>
              <span style={{ position: "absolute", left: 0, top: 0, bottom: 0, background: "var(--k-cyan)", animation: "k-load 3.2s ease-in-out infinite" }} />
            </span>
          </span>
        </div>
      </div>

      {/* Legend */}
      <div className="font-mono" style={{ fontSize: 11, color: "var(--k-faint)", display: "flex", gap: 16, flexWrap: "wrap", justifyContent: "center" }}>
        <span><span style={{ color: "var(--k-green)" }}>●</span> nominal</span>
        <span><span style={{ color: "var(--k-amber)" }}>●</span> watch</span>
        <span><span style={{ color: "var(--k-red)" }}>●</span> risk</span>
        <span><span style={{ color: "var(--k-blue)" }}>●</span> agent</span>
        <span><span style={{ color: "var(--k-cyan)" }}>●</span> cognition</span>
      </div>
    </div>
  );
}
