"use client";

import * as React from "react";

/*
 * The Argus eye, extracted verbatim from the original argus-web hero so it stays EXACTLY as it
 * was: the same iris gradient, striations, pupil and highlight, the same cursor tracking (the
 * iris eases toward the pointer, the pupil leads), the same slow breathing beat and emit ring,
 * the same theme awareness and background-pause. It now sits in FRONT of the volumetric brain
 * (argus-brain.tsx) at the dead center, fixed at the core. Nothing about the eye changed.
 */

const W = 900;
const H = 800;
const CX = 450;
const CY = 380;

// CONFIG: how large the eye reads at the core. The eye itself (iris, pupil, striations, cursor
// tracking, breathing) is unchanged; this zooms the view box IN around the iris by this factor
// so the same eye fills more of its responsive box and reads larger, while the SVG element keeps
// its base footprint (no runaway decorative element). The iris stays centred and the eye scales
// with the hero area. Bump this one constant to grow or shrink the eye.
const EYE_SCALE = 1.5;
// The zoomed view box, centred on the iris (CX, CY): a smaller span means a larger eye.
const VB_W = W / EYE_SCALE;
const VB_H = H / EYE_SCALE;
const VB_X = CX - VB_W / 2;
const VB_Y = CY - VB_H / 2;

const a = (token: string, alpha: number) =>
  `color-mix(in srgb, ${token} ${Math.max(0, Math.min(100, Math.round(alpha * 100)))}%, transparent)`;

export function ArgusEye() {
  const [mounted, setMounted] = React.useState(false);
  const [dark, setDark] = React.useState(true);
  const svgRef = React.useRef<SVGSVGElement>(null);
  const irisRef = React.useRef<SVGGElement>(null);
  const pupilRef = React.useRef<SVGGElement>(null);

  React.useEffect(() => {
    setMounted(true);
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

  if (!mounted) return <div style={{ position: "absolute", inset: 0, pointerEvents: "none" }} aria-hidden />;

  return (
    <div
      aria-hidden
      style={{ position: "absolute", inset: 0, display: "flex", alignItems: "center", justifyContent: "center", overflow: "hidden", pointerEvents: "none" }}
    >
      <svg
        ref={svgRef}
        viewBox={`${VB_X} ${VB_Y} ${VB_W} ${VB_H}`}
        preserveAspectRatio="xMidYMid meet"
        aria-hidden
        style={{ width: "100%", maxWidth: 640, maxHeight: "100%", aspectRatio: `${W} / ${H}`, pointerEvents: "none" }}
      >
        <style>{`
          @keyframes kw-spinrev { to { transform: rotate(-360deg) } }
          @keyframes kw-beat { 0%{transform:scale(1)} 12%{transform:scale(1.04)} 38%{transform:scale(1.06)} 55%{transform:scale(1)} 100%{transform:scale(1)} }
          @keyframes kw-emit { 0%{r:36px;opacity:.55} 100%{r:70px;opacity:0} }
          .kw-irisspin{animation:kw-spinrev 80s linear infinite}
          .kw-beat{animation:kw-beat 3.4s ease-in-out infinite}
          .kw-emit{animation:kw-emit 3.6s ease-out infinite}
          .kw-paused .kw-irisspin,.kw-paused .kw-beat,.kw-paused .kw-emit{animation-play-state:paused}
          @media (prefers-reduced-motion: reduce){ .kw-irisspin,.kw-beat,.kw-emit{animation:none} }
        `}</style>

        <defs>
          <radialGradient id="ke-iris" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor={a("var(--k-cyan)", 0.98)} />
            <stop offset="42%" stopColor={a("var(--k-blue)", 0.92)} />
            <stop offset="100%" stopColor="var(--k-iris-outer)" />
          </radialGradient>
          <radialGradient id="ke-pup" cx="42%" cy="38%" r="62%">
            <stop offset="0%" stopColor="var(--k-pupil-from)" />
            <stop offset="100%" stopColor="var(--k-pupil-to)" />
          </radialGradient>
          <filter id="ke-glow">
            <feGaussianBlur stdDeviation="7" />
          </filter>
        </defs>

        <circle cx={CX} cy={CY} r="58" fill="none" stroke={a("var(--k-cyan)", 0.12)} strokeWidth="1" />
        <circle className="kw-emit" cx={CX} cy={CY} r="40" fill="none" stroke={a("var(--k-cyan)", 0.5)} strokeWidth="1" style={{ transformBox: "view-box", transformOrigin: `${CX}px ${CY}px` }} />

        <g className="kw-beat" style={{ transformBox: "view-box", transformOrigin: `${CX}px ${CY}px` }}>
          <circle cx={CX} cy={CY} r="48" fill={dark ? "var(--k-ink)" : "var(--k-panel)"} opacity="0.9" />
          <circle cx={CX} cy={CY} r="44" fill={a("var(--k-cyan)", 0.12 * glowMul)} filter="url(#ke-glow)" />
          <circle cx={CX} cy={CY} r="33" fill={a("var(--k-cyan)", 0.12 * glowMul)} />
          <g ref={irisRef} data-argus-iris="">
            <circle cx={CX} cy={CY} r="33" fill="url(#ke-iris)" />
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
            <circle cx={CX} cy={CY} r="33" fill="none" stroke={a("var(--k-cyan)", 0.9)} strokeWidth="1.4" />
            <g ref={pupilRef}>
              <circle cx={CX} cy={CY} r="14" fill="url(#ke-pup)" />
              <circle cx={CX} cy={CY} r="15" fill="none" stroke={a("var(--k-cyan)", 0.65)} strokeWidth="1" />
              <circle cx={CX - 6} cy={CY - 6} r="4.2" fill="var(--k-eye-highlight)" opacity="0.8" />
            </g>
          </g>
        </g>
      </svg>
    </div>
  );
}
