"use client";

import * as React from "react";

/*
 * The Argus neural web, ported from design/argus-web-reference.jsx. A central
 * watching eye with concentric shells of nodes, a fine mesh, and long roads from
 * the rim into the eye. The eye tracks the cursor; the lines pulse on a slow
 * heartbeat, current flows along the roads inward and outward, and the whole web
 * throbs on the same beat. Cyan is reserved for cognition (the eye and energy);
 * blue is the web. Every color resolves to a token; translucency uses color-mix.
 * All motion respects prefers-reduced-motion.
 *
 * This is presentation. The greeting, telemetry and approvals are bound to real
 * spine data by the page that hosts this web.
 */

const W = 900;
const H = 800;
const CX = 450;
const CY = 380;

const a = (token: string, alpha: number) =>
  `color-mix(in srgb, ${token} ${Math.max(0, Math.min(100, Math.round(alpha * 100)))}%, transparent)`;

type Node = { x: number; y: number; ang: number; s: number; bright?: boolean; far?: boolean };

function build() {
  const shells: [number, number][] = [
    [92, 9],
    [152, 15],
    [216, 22],
    [286, 30],
    [362, 40],
  ];
  const nodes: Node[] = [];
  shells.forEach(([rad, count], s) => {
    for (let i = 0; i < count; i++) {
      const ang = (i / count) * Math.PI * 2 + (Math.random() - 0.5) * 0.45;
      const r = rad + (Math.random() - 0.5) * 32;
      nodes.push({ x: CX + r * Math.cos(ang), y: CY + r * Math.sin(ang), ang, s, bright: Math.random() < 0.34 });
    }
  });
  for (let i = 0; i < 26; i++) {
    const ang = Math.random() * Math.PI * 2;
    const r = 400 + Math.random() * 130;
    nodes.push({ x: CX + r * Math.cos(ang), y: CY + r * Math.sin(ang), ang, s: 9, far: true });
  }
  const edges: [number, number, number, number][] = [];
  nodes.forEach((n) => {
    if (n.far) return;
    if (n.s === 0) {
      edges.push([n.x, n.y, CX, CY]);
      return;
    }
    let best: Node | null = null;
    let bd = 1e9;
    nodes.forEach((m) => {
      if (m.s === n.s - 1) {
        const d = (m.x - n.x) ** 2 + (m.y - n.y) ** 2;
        if (d < bd) {
          bd = d;
          best = m;
        }
      }
    });
    if (best) edges.push([n.x, n.y, (best as Node).x, (best as Node).y]);
  });
  shells.forEach((_, s) => {
    const ring = nodes.filter((n) => n.s === s).sort((x, y) => x.ang - y.ang);
    ring.forEach((n, i) => {
      const m = ring[(i + 1) % ring.length];
      edges.push([n.x, n.y, m.x, m.y]);
    });
  });
  const roads: { x2: number; y2: number }[] = [];
  const RN = 46;
  for (let i = 0; i < RN; i++) {
    const ang = (i / RN) * Math.PI * 2 + 0.05;
    roads.push({ x2: CX + 560 * Math.cos(ang), y2: CY + 560 * Math.sin(ang) });
  }
  return { nodes, edges, roads };
}

export function ArgusWeb() {
  const [mounted, setMounted] = React.useState(false);
  const [dark, setDark] = React.useState(true);
  const [web, setWeb] = React.useState<ReturnType<typeof build> | null>(null);
  const svgRef = React.useRef<SVGSVGElement>(null);
  const irisRef = React.useRef<SVGGElement>(null);
  const pupilRef = React.useRef<SVGGElement>(null);

  React.useEffect(() => {
    setMounted(true);
    setWeb(build());
    const readTheme = () => setDark(document.documentElement.classList.contains("dark"));
    readTheme();
    const obs = new MutationObserver(readTheme);
    obs.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });

    // The eye eases toward the cursor; the pupil leads.
    const cur = { x: 0, y: 0 };
    const tgt = { x: 0, y: 0 };
    const clamp = (v: number) => Math.max(-1, Math.min(1, v));
    const onMove = (e: MouseEvent) => {
      const el = svgRef.current;
      if (!el) return;
      const r = el.getBoundingClientRect();
      tgt.x = clamp((e.clientX - (r.left + r.width / 2)) / (r.width / 2));
      tgt.y = clamp((e.clientY - (r.top + r.height / 2)) / (r.height / 2));
    };
    let raf = 0;
    let running = false;
    const loop = () => {
      cur.x += (tgt.x - cur.x) * 0.1;
      cur.y += (tgt.y - cur.y) * 0.1;
      irisRef.current?.setAttribute("transform", `translate(${(cur.x * 9).toFixed(2)} ${(cur.y * 9).toFixed(2)})`);
      pupilRef.current?.setAttribute("transform", `translate(${(cur.x * 7).toFixed(2)} ${(cur.y * 7).toFixed(2)})`);
      if (running) raf = requestAnimationFrame(loop);
    };

    // Pause the rAF loop, the SMIL animations and the CSS animations when the
    // page is hidden or loses focus; resume on focus. This is a no-op the user
    // never sees but keeps the tab from burning frames in the background.
    const setActive = (active: boolean) => {
      const svg = svgRef.current;
      if (active) {
        svg?.classList.remove("kw-paused");
        svg?.unpauseAnimations?.();
        if (!running) {
          running = true;
          raf = requestAnimationFrame(loop);
        }
      } else {
        running = false;
        cancelAnimationFrame(raf);
        svg?.classList.add("kw-paused");
        svg?.pauseAnimations?.();
      }
    };

    const onVisibility = () => setActive(!document.hidden);
    window.addEventListener("mousemove", onMove);
    document.addEventListener("visibilitychange", onVisibility);
    window.addEventListener("blur", () => setActive(false));
    window.addEventListener("focus", () => setActive(true));
    setActive(!document.hidden);

    return () => {
      obs.disconnect();
      window.removeEventListener("mousemove", onMove);
      document.removeEventListener("visibilitychange", onVisibility);
      running = false;
      cancelAnimationFrame(raf);
    };
  }, []);

  const glowMul = dark ? 1 : 0.4;
  const striations = React.useMemo(() => Array.from({ length: 44 }, (_, i) => i * 8.18), []);

  // Until mounted the parent ink surface shows through; this avoids any
  // hydration mismatch from the randomized web geometry.
  if (!mounted || !web) {
    return <div style={{ position: "absolute", inset: 0, pointerEvents: "none" }} aria-hidden />;
  }

  const inward = web.roads.filter((_, i) => i % 2 === 0).slice(0, 22);
  const outward = web.roads.filter((_, i) => i % 5 === 0).slice(0, 6);

  // The web is a centered, hard-bounded hero element, NOT a cover-scaled fill.
  // It fits inside the content area with a fixed max size (max-width and an
  // aspect ratio from the view box, capped in height too), so it can never run
  // away with the viewport or the container. No vw/vh, no measured dimension.
  // preserveAspectRatio "meet" fits the whole web inside the box; "slice" (the
  // old value) scaled it to cover, which is what blew it up on the full page.
  return (
    <div
      aria-hidden
      style={{
        position: "absolute",
        inset: 0,
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        overflow: "hidden",
        pointerEvents: "none",
      }}
    >
    <svg
      ref={svgRef}
      // The iris sits at (CX, CY) = (450, 380); CY is above the geometric middle
      // of the 800-tall box. Shift the view box up by (H/2 - CY) = 20 so the iris
      // lands at the exact vertical center and the mesh radiates evenly around it.
      viewBox={`0 ${CY - H / 2} ${W} ${H}`}
      preserveAspectRatio="xMidYMid meet"
      aria-hidden
      // Decorative only: never intercept clicks meant for the page or nav.
      style={{ width: "100%", maxWidth: 640, maxHeight: "100%", aspectRatio: `${W} / ${H}`, pointerEvents: "none" }}
    >
      <style>{`
        @keyframes kw-fire { 0%,100%{opacity:.25} 50%{opacity:1} }
        @keyframes kw-spinslow { to { transform: rotate(360deg) } }
        @keyframes kw-spinrev { to { transform: rotate(-360deg) } }
        @keyframes kw-beat { 0%{transform:scale(1)} 12%{transform:scale(1.04)} 38%{transform:scale(1.06)} 55%{transform:scale(1)} 100%{transform:scale(1)} }
        @keyframes kw-emit { 0%{r:36px;opacity:.55} 100%{r:70px;opacity:0} }
        @keyframes kw-pulseEdge { 0%,100%{opacity:.16} 50%{opacity:.6} }
        @keyframes kw-pulseRoad { 0%,100%{opacity:.2} 50%{opacity:.7} }
        @keyframes kw-flowRoad { to { stroke-dashoffset:-34 } }
        @keyframes kw-throb { 0%,100%{transform:scale(1)} 50%{transform:scale(1.035)} }
        .kw-rotate{animation:kw-spinslow 200s linear infinite}
        .kw-throb{animation:kw-throb 3.4s ease-in-out infinite}
        .kw-edge{animation:kw-pulseEdge 3.4s ease-in-out infinite}
        .kw-road{animation:kw-flowRoad 3.4s linear infinite, kw-pulseRoad 3.4s ease-in-out infinite}
        .kw-fire{animation:kw-fire 3s ease-in-out infinite}
        .kw-irisspin{animation:kw-spinrev 80s linear infinite}
        .kw-beat{animation:kw-beat 3.4s ease-in-out infinite}
        .kw-emit{animation:kw-emit 3.6s ease-out infinite}
        .kw-paused .kw-rotate,.kw-paused .kw-throb,.kw-paused .kw-edge,.kw-paused .kw-road,.kw-paused .kw-fire,.kw-paused .kw-irisspin,.kw-paused .kw-beat,.kw-paused .kw-emit{animation-play-state:paused}
        @media (prefers-reduced-motion: reduce){
          .kw-rotate,.kw-throb,.kw-edge,.kw-road,.kw-fire,.kw-irisspin,.kw-beat,.kw-emit{animation:none}
        }
      `}</style>

      <defs>
        <radialGradient id="kw-ctr" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor={a("var(--k-blue)", 0.16 * glowMul)} />
          <stop offset="45%" stopColor={a("var(--k-blue)", 0.05 * glowMul)} />
          <stop offset="100%" stopColor="transparent" />
        </radialGradient>
        <radialGradient id="kw-iris" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor={a("var(--k-cyan)", 0.98)} />
          <stop offset="42%" stopColor={a("var(--k-blue)", 0.92)} />
          <stop offset="100%" stopColor="var(--k-iris-outer)" />
        </radialGradient>
        <radialGradient id="kw-pup" cx="42%" cy="38%" r="62%">
          <stop offset="0%" stopColor="var(--k-pupil-from)" />
          <stop offset="100%" stopColor="var(--k-pupil-to)" />
        </radialGradient>
        <filter id="kw-soft">
          <feGaussianBlur stdDeviation="1.4" />
        </filter>
        <filter id="kw-glow">
          <feGaussianBlur stdDeviation="7" />
        </filter>
      </defs>

      <ellipse cx={CX} cy={CY} rx="520" ry="480" fill="url(#kw-ctr)" />

      <g className="kw-throb" style={{ transformBox: "view-box", transformOrigin: `${CX}px ${CY}px` }}>
        <g className="kw-rotate" style={{ transformBox: "view-box", transformOrigin: `${CX}px ${CY}px` }}>
          {web.roads.map((r, i) => (
            <line
              key={`r${i}`}
              className="kw-road"
              x1={CX}
              y1={CY}
              x2={r.x2}
              y2={r.y2}
              stroke={a("var(--k-cyan)", dark ? 0.42 : 0.36)}
              strokeWidth="1"
              strokeDasharray="2 15"
              style={{ animationDelay: `${(-i * 0.12).toFixed(2)}s` }}
            />
          ))}
          {web.edges.map((e, i) => {
            const d = Math.hypot((e[0] + e[2]) / 2 - CX, (e[1] + e[3]) / 2 - CY);
            // Single direction: the pulse radiates outward, delay by distance.
            const phase = d / 420;
            return (
              <line
                key={`e${i}`}
                className="kw-edge"
                x1={e[0]}
                y1={e[1]}
                x2={e[2]}
                y2={e[3]}
                stroke={a("var(--k-blue)", dark ? 0.52 : 0.46)}
                strokeWidth="0.9"
                style={{ animationDelay: `${(-(phase * 3.4)).toFixed(2)}s` }}
              />
            );
          })}
          {web.nodes.map((n, i) =>
            n.bright ? (
              <circle key={`n${i}`} className="kw-fire" cx={n.x} cy={n.y} r="2" fill="var(--k-cyan)" style={{ animationDelay: `${(i * 0.3) % 4}s` }} />
            ) : (
              <circle key={`n${i}`} cx={n.x} cy={n.y} r={n.far ? 1 : 1.5} fill={a("var(--k-cyan)", n.far ? 0.3 : 0.55)} />
            )
          )}
          {inward.map((r, i) => (
            <circle key={`in${i}`} r="1.9" fill="var(--k-cyan)" opacity="0.9">
              <animateMotion path={`M${r.x2} ${r.y2} L${CX} ${CY}`} dur={`${2.6 + (i % 5) * 0.5}s`} begin={`${(i * 0.5) % 6}s`} repeatCount="indefinite" />
              <animate attributeName="opacity" values="0;0.9;0.9;0" dur={`${2.6 + (i % 5) * 0.5}s`} begin={`${(i * 0.5) % 6}s`} repeatCount="indefinite" />
            </circle>
          ))}
          {outward.map((r, i) => (
            <circle key={`out${i}`} r="1.6" fill="var(--k-blue)" opacity="0.8">
              <animateMotion path={`M${CX} ${CY} L${r.x2} ${r.y2}`} dur="3.4s" begin={`${i * 0.8}s`} repeatCount="indefinite" />
              <animate attributeName="opacity" values="0.8;0.8;0" dur="3.4s" begin={`${i * 0.8}s`} repeatCount="indefinite" />
            </circle>
          ))}
        </g>
      </g>

      <circle cx={CX} cy={CY} r="58" fill="none" stroke={a("var(--k-cyan)", 0.12)} strokeWidth="1" />
      <circle className="kw-emit" cx={CX} cy={CY} r="40" fill="none" stroke={a("var(--k-cyan)", 0.5)} strokeWidth="1" style={{ transformBox: "view-box", transformOrigin: `${CX}px ${CY}px` }} />

      <g className="kw-beat" style={{ transformBox: "view-box", transformOrigin: `${CX}px ${CY}px` }}>
        <circle cx={CX} cy={CY} r="48" fill={dark ? "var(--k-ink)" : "var(--k-panel)"} opacity="0.9" />
        <circle cx={CX} cy={CY} r="44" fill={a("var(--k-cyan)", 0.12 * glowMul)} filter="url(#kw-glow)" />
        <circle cx={CX} cy={CY} r="33" fill={a("var(--k-cyan)", 0.12 * glowMul)} />
        <g ref={irisRef} data-argus-iris="">
          <circle cx={CX} cy={CY} r="33" fill="url(#kw-iris)" />
          <g className="kw-irisspin" style={{ transformBox: "view-box", transformOrigin: `${CX}px ${CY}px` }}>
            {striations.map((deg, i) => {
              const rad = (deg * Math.PI) / 180;
              return (
                <line
                  key={`s${i}`}
                  x1={CX + 14 * Math.cos(rad)}
                  y1={CY + 14 * Math.sin(rad)}
                  x2={CX + 32 * Math.cos(rad)}
                  y2={CY + 32 * Math.sin(rad)}
                  stroke={a("var(--k-cyan)", 0.12 + (i % 3) * 0.09)}
                  strokeWidth="0.9"
                />
              );
            })}
          </g>
          {/* No blur filter on the iris ring: it lives inside the cursor-tracked
              group, and a filtered element re-rasterizes every frame as the eye
              moves, which reads as flicker. A crisp stroke tracks smoothly. */}
          <circle cx={CX} cy={CY} r="33" fill="none" stroke={a("var(--k-cyan)", 0.9)} strokeWidth="1.4" />
          <g ref={pupilRef}>
            <circle cx={CX} cy={CY} r="14" fill="url(#kw-pup)" />
            <circle cx={CX} cy={CY} r="15" fill="none" stroke={a("var(--k-cyan)", 0.65)} strokeWidth="1" />
            {/* Highlight without a blur filter for the same reason: it moves with
                the pupil, so a filter here would re-rasterize each frame. */}
            <circle cx={CX - 6} cy={CY - 6} r="4.2" fill="var(--k-eye-highlight)" opacity="0.8" />
          </g>
        </g>
      </g>
    </svg>
    </div>
  );
}
