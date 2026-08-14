import React, { useMemo, useState, useEffect } from "react";
import { Eye, Sun, Moon } from "lucide-react";

function palette(dark) {
  return dark
    ? { ink: "#080b12", panel: "#0a0e16", panelHi: "#0c1119", line: "rgba(110,130,170,0.16)", lineFaint: "rgba(110,130,170,0.09)",
        bracket: "rgba(77,139,255,0.45)", text: "#dde4f1", sub: "#8a96ad", faint: "#586074",
        blue: "#4d8bff", cyan: "#5fe3e0", amber: "#f4b740", red: "#f06a72", green: "#3ad29f",
        sweepA: 0.05, sweepB: 0.20, sweepC: 0.40, glowMul: 1, synA: 0.16, nodeA: 0.55, ingA: 0.5 }
    : { ink: "#eef1f6", panel: "#f7f9fc", panelHi: "#fbfcfe", line: "rgba(30,50,90,0.16)", lineFaint: "rgba(30,50,90,0.07)",
        bracket: "rgba(37,99,235,0.5)", text: "#101826", sub: "#56627a", faint: "#9aa3b4",
        blue: "#2563eb", cyan: "#0e9bb5", amber: "#b06f06", red: "#cf3f56", green: "#0c9568",
        sweepA: 0.04, sweepB: 0.12, sweepC: 0.22, glowMul: 0.5, synA: 0.14, nodeA: 0.5, ingA: 0.45 };
}

const T = 6;
const SIZE = 400;
const R = SIZE / 2;
const usable = R * 0.9;
const ringFracs = [0.3, 0.52, 0.74, 0.96];

const blips = [
  { b: 24, r: 0.56, c: "green", label: "brightwell · ok" },
  { b: 70, r: 0.78, c: "blue", label: "cert-watch" },
  { b: 138, r: 0.44, c: "green", label: "vela · ok" },
  { b: 178, r: 0.82, c: "amber", flag: true, label: "headers · 3 sites" },
  { b: 232, r: 0.66, c: "green", label: "northwind · ok" },
  { b: 300, r: 0.8, c: "red", flag: true, label: "tls expiry · 6d" },
  { b: 334, r: 0.6, c: "blue", label: "vuln-scan" },
];
// the order Argus moves its attention through (risk first, then watch, agents, healthy sweep)
const scanOrder = [5, 3, 1, 6, 0, 2, 4];

const transients = [
  { b: 15, r: 0.7, c: "green", delay: 0 },
  { b: 205, r: 0.5, c: "blue", delay: 7 },
];

const ingest = [
  { b: 48 }, { b: 100 }, { b: 205 }, { b: 262 }, { b: 318 },
];

const brainSpec = [
  [20, 0.86], [55, 0.5], [95, 0.8], [130, 0.4], [160, 0.72], [200, 0.9],
  [225, 0.55], [255, 0.82], [290, 0.46], [315, 0.74], [340, 0.56],
  [10, 0.34], [115, 0.62], [245, 0.3],
];

const stateFor = (c) => c === "red" ? "scoring risk" : c === "amber" ? "ranking insight" : c === "blue" ? "correlating signals" : "verifying nominal";

const pos = (b, rf) => {
  const rad = (b * Math.PI) / 180;
  return { x: R + usable * rf * Math.sin(rad), y: R - usable * rf * Math.cos(rad) };
};

function hex(c, a) {
  const h = c.replace("#", "");
  return `rgba(${parseInt(h.slice(0, 2), 16)},${parseInt(h.slice(2, 4), 16)},${parseInt(h.slice(4, 6), 16)},${a})`;
}

function wavePoints() {
  const pts = [];
  const mid = 17, P = 80; // 5 seamless beats across SIZE
  const beat = (t) =>
    -2 * Math.exp(-((t - 12) ** 2) / 8) +   // P
     2 * Math.exp(-((t - 34) ** 2) / 2) +   // Q
   -13 * Math.exp(-((t - 38) ** 2) / 2) +   // R spike
     4 * Math.exp(-((t - 42) ** 2) / 3) +   // S
    -3 * Math.exp(-((t - 58) ** 2) / 30);   // T
  for (let x = 0; x <= SIZE; x += 2) pts.push([x, +(mid + beat(x % P)).toFixed(1)]);
  return pts.concat(pts.map(([x, y]) => [x + SIZE, y])).map((p) => p.join(",")).join(" ");
}

export default function KorrithArgus() {
  const [dark, setDark] = useState(true);
  const [fi, setFi] = useState(0);
  const C = palette(dark);
  const tone = { green: C.green, blue: C.blue, amber: C.amber, red: C.red };

  useEffect(() => {
    const id = setInterval(() => setFi((i) => (i + 1) % scanOrder.length), 2400);
    return () => clearInterval(id);
  }, []);

  const { nodes, edges, pulses } = useMemo(() => {
    const ns = brainSpec.map(([b, rf]) => pos(b, rf));
    ns.push({ x: R, y: R, core: true });
    const set = new Set();
    const es = [];
    ns.forEach((n, i) => {
      const d = ns.map((m, j) => ({ j, dist: Math.hypot(n.x - m.x, n.y - m.y) })).filter((o) => o.j !== i).sort((a, b) => a.dist - b.dist);
      d.slice(0, 2).forEach((o) => {
        const key = i < o.j ? `${i}-${o.j}` : `${o.j}-${i}`;
        if (!set.has(key)) { set.add(key); es.push([i, o.j]); }
      });
    });
    const ps = es.filter((_, i) => i % 2 === 0).map((e, i) => ({ e, dur: 3 + (i % 4) * 0.9, begin: (i * 0.6) % 5 }));
    return { nodes: ns, edges: es, pulses: ps };
  }, []);

  const wave = useMemo(wavePoints, []);
  const ticks = Array.from({ length: 72 }, (_, i) => i * 5);
  const flagged = blips.filter((b) => b.flag);

  const cur = blips[scanOrder[fi]];
  const cp = pos(cur.b, cur.r);
  const ccol = tone[cur.c];
  const beamLen = Math.hypot(cp.x - R, cp.y - R);

  const nv = cur.c === "red" ? { col: C.red, k: 1.75, glow: 5, bpm: 132 }
    : cur.c === "amber" ? { col: C.amber, k: 1.3, glow: 3.5, bpm: 104 }
    : cur.c === "blue" ? { col: C.cyan, k: 0.92, glow: 2, bpm: 80 }
    : { col: C.cyan, k: 0.62, glow: 1.5, bpm: 64 };

  return (
    <div style={{ background: C.ink, padding: 28, color: C.text, fontFamily: "ui-sans-serif, system-ui, sans-serif", minHeight: "100vh", display: "flex", flexDirection: "column", alignItems: "center", gap: 14 }}>
      <style>{`
        @keyframes spin { to { transform: rotate(360deg) } }
        @keyframes flare {
          0% { opacity:1; transform:translate(-50%,-50%) scale(1.55); box-shadow:0 0 12px 3px var(--g); }
          9% { opacity:.92; }
          42% { opacity:.34; box-shadow:0 0 0 0 transparent; transform:translate(-50%,-50%) scale(1); }
          100%{ opacity:.2; box-shadow:0 0 0 0 transparent; transform:translate(-50%,-50%) scale(1); }
        }
        @keyframes tping { 0%{opacity:.55;transform:translate(-50%,-50%) scale(.5)} 70%{opacity:0;transform:translate(-50%,-50%) scale(2.2)} 100%{opacity:0} }
        @keyframes think { 0%,100%{opacity:.3} 50%{opacity:1} }
        @keyframes focusping { 0%{opacity:.8;transform:translate(-50%,-50%) scale(.3)} 100%{opacity:0;transform:translate(-50%,-50%) scale(2.4)} }
        @keyframes transient { 0%{opacity:0;transform:translate(-50%,-50%) scale(.3)} 7%{opacity:1;transform:translate(-50%,-50%) scale(1)} 20%{opacity:1} 33%{opacity:0;transform:translate(-50%,-50%) scale(1.6)} 100%{opacity:0} }
        @keyframes wavescroll { to { transform: translateX(-${SIZE}px) } }
        @keyframes load { 0%{width:30%} 50%{width:66%} 100%{width:38%} }
        @media (prefers-reduced-motion: reduce){ .spin,.flare,.tping,.think,.focusping,.transient,.wav { animation:none !important } }
      `}</style>

      <div style={{ display: "flex", alignItems: "center", gap: 14, width: SIZE + 4 }}>
        <Eye size={16} color={C.blue} />
        <div style={{ flex: 1 }}>
          <div style={{ fontSize: 13, letterSpacing: "0.04em" }}>Argus</div>
          <div className="font-mono" style={{ fontSize: 10, color: C.faint, letterSpacing: "0.12em" }}>COGNITIVE WATCHFLOOR</div>
        </div>
        <span className="font-mono think" style={{ fontSize: 10, color: C.cyan, letterSpacing: "0.1em", animation: "think 2.2s ease-in-out infinite" }}>● thinking</span>
        <button onClick={() => setDark(!dark)} style={{ width: 32, height: 32, border: `1px solid ${C.line}`, background: C.panel, display: "flex", alignItems: "center", justifyContent: "center", cursor: "pointer", marginLeft: 6 }}>
          {dark ? <Sun size={15} color={C.sub} /> : <Moon size={15} color={C.sub} />}
        </button>
      </div>

      <div className="relative" style={{ width: SIZE, height: SIZE, background: `radial-gradient(circle at 50% 50%, ${C.panel} 0%, ${C.ink} 92%)`, border: `1px solid ${C.line}` }}>
        {["tl", "tr", "bl", "br"].map((k) => {
          const t = k[0] === "t", l = k[1] === "l";
          return <span key={k} style={{ position: "absolute", width: 11, height: 11, top: t ? -1 : undefined, bottom: t ? undefined : -1, left: l ? -1 : undefined, right: l ? undefined : -1, borderTop: t ? `1px solid ${C.bracket}` : undefined, borderBottom: t ? undefined : `1px solid ${C.bracket}`, borderLeft: l ? `1px solid ${C.bracket}` : undefined, borderRight: l ? undefined : `1px solid ${C.bracket}` }} />;
        })}

        <svg viewBox={`0 0 ${SIZE} ${SIZE}`} style={{ position: "absolute", inset: 0, width: "100%", height: "100%" }}>
          <defs>
            <radialGradient id="vig" cx="50%" cy="50%" r="50%">
              <stop offset="58%" stopColor="transparent" />
              <stop offset="100%" stopColor={dark ? "rgba(0,0,0,0.38)" : "rgba(30,50,90,0.06)"} />
            </radialGradient>
            <filter id="soft" x="-40%" y="-40%" width="180%" height="180%"><feGaussianBlur stdDeviation="1.4" /></filter>
          </defs>

          {ringFracs.map((f, i) => <circle key={i} cx={R} cy={R} r={usable * f} fill="none" stroke={i === ringFracs.length - 1 ? C.line : C.lineFaint} strokeWidth="1" />)}
          <line x1={R} y1={R - usable * 0.96} x2={R} y2={R + usable * 0.96} stroke={C.lineFaint} strokeWidth="1" />
          <line x1={R - usable * 0.96} y1={R} x2={R + usable * 0.96} y2={R} stroke={C.lineFaint} strokeWidth="1" />

          {[0, 2, 4].map((d) => (
            <circle key={d} cx={R} cy={R} fill="none" stroke={hex(C.cyan, 0.5)} strokeWidth="1">
              <animate attributeName="r" values={`6;${usable * 0.9}`} dur="6s" begin={`${d}s`} repeatCount="indefinite" />
              <animate attributeName="opacity" values="0.45;0" dur="6s" begin={`${d}s`} repeatCount="indefinite" />
            </circle>
          ))}

          {ingest.map((s, k) => {
            const rim = pos(s.b, 0.99);
            return (
              <g key={k}>
                <line x1={rim.x} y1={rim.y} x2={R} y2={R} stroke={hex(C.cyan, 0.1)} strokeWidth="1" strokeDasharray="1 5" />
                {[0, 1].map((p) => (
                  <circle key={p} r="1.5" fill={C.cyan} opacity={C.ingA}>
                    <animateMotion path={`M${rim.x} ${rim.y} L${R} ${R}`} dur="2.6s" begin={`${k * 0.4 + p * 1.3}s`} repeatCount="indefinite" />
                    <animate attributeName="opacity" values={`${C.ingA};${C.ingA};0`} dur="2.6s" begin={`${k * 0.4 + p * 1.3}s`} repeatCount="indefinite" />
                  </circle>
                ))}
              </g>
            );
          })}

          <g filter="url(#soft)">
            {edges.map(([i, j], k) => <line key={k} x1={nodes[i].x} y1={nodes[i].y} x2={nodes[j].x} y2={nodes[j].y} stroke={hex(C.blue, C.synA)} strokeWidth="1" />)}
          </g>
          {pulses.map((p, k) => {
            const a = nodes[p.e[0]], b = nodes[p.e[1]];
            return <circle key={k} r="1.7" fill={C.cyan} opacity="0.9"><animateMotion path={`M${a.x} ${a.y} L${b.x} ${b.y}`} dur={`${p.dur}s`} begin={`${p.begin}s`} repeatCount="indefinite" /></circle>;
          })}
          {nodes.map((n, i) => n.core ? null : (
            <circle key={i} cx={n.x} cy={n.y} r="1.8" fill={C.blue}>
              <animate attributeName="opacity" values={`${C.nodeA * 0.3};${C.nodeA};${C.nodeA * 0.3}`} dur={`${2.4 + (i % 5) * 0.6}s`} begin={`${(i * 0.4) % 3}s`} repeatCount="indefinite" />
            </circle>
          ))}

          <g>
            <animateTransform attributeName="transform" type="rotate" from={`360 ${R} ${R}`} to={`0 ${R} ${R}`} dur="30s" repeatCount="indefinite" />
            {[0, 1, 2, 3].map((s) => {
              const a0 = s * 90 + 12, a1 = s * 90 + 58, rr = usable * 0.99;
              const p0 = [R + rr * Math.sin((a0 * Math.PI) / 180), R - rr * Math.cos((a0 * Math.PI) / 180)];
              const p1 = [R + rr * Math.sin((a1 * Math.PI) / 180), R - rr * Math.cos((a1 * Math.PI) / 180)];
              return <path key={s} d={`M${p0[0]} ${p0[1]} A${rr} ${rr} 0 0 1 ${p1[0]} ${p1[1]}`} fill="none" stroke={hex(C.blue, 0.28)} strokeWidth="1.5" />;
            })}
          </g>

          {ticks.map((t) => {
            const card = t % 90 === 0, major = t % 30 === 0, len = card ? 10 : major ? 7 : 4;
            const a = (t * Math.PI) / 180, r1 = usable * 0.96, r2 = usable * 0.96 - len;
            return <line key={t} x1={R + r1 * Math.sin(a)} y1={R - r1 * Math.cos(a)} x2={R + r2 * Math.sin(a)} y2={R - r2 * Math.cos(a)} stroke={card ? C.sub : major ? C.line : C.lineFaint} strokeWidth="1" />;
          })}
          {[["000", 0], ["090", 90], ["180", 180], ["270", 270]].map(([lbl, ang]) => {
            const a = (ang * Math.PI) / 180, rr = usable * 0.96 - 20;
            return <text key={lbl} x={R + rr * Math.sin(a)} y={R - rr * Math.cos(a) + 3} fill={C.faint} fontSize="8.5" fontFamily="ui-monospace, monospace" textAnchor="middle">{lbl}</text>;
          })}
          {ringFracs.slice(0, 3).map((f, i) => <text key={i} x={R + 4} y={R - usable * f + 3} fill={C.faint} fontSize="8" fontFamily="ui-monospace, monospace" opacity="0.65">{((i + 1) * 25).toString().padStart(3, "0")}</text>)}
          <circle cx={R} cy={R} r={usable} fill="url(#vig)" />
        </svg>

        {/* SWEEP */}
        <div className="spin" style={{ position: "absolute", inset: 0, borderRadius: "50%", overflow: "hidden", animation: `spin ${T}s linear infinite`, background: `conic-gradient(from 0deg at 50% 50%, rgba(0,0,0,0) 0deg, rgba(0,0,0,0) 268deg, ${hex(C.blue, C.sweepA)} 318deg, ${hex(C.blue, C.sweepB)} 351deg, ${hex(C.blue, C.sweepC)} 360deg)` }} />
        <div className="spin" style={{ position: "absolute", left: "50%", top: R - usable, width: 0, height: usable, transformOrigin: "bottom center", animation: `spin ${T}s linear infinite`, borderLeft: `1.5px solid ${C.blue}`, boxShadow: `0 0 8px ${hex(C.blue, 0.6 * C.glowMul)}` }} />

        {/* ATTENTION BEAM: brain points at whatever it is examining, swings as focus moves */}
        <div style={{ position: "absolute", left: R, top: R, width: 1.5, height: beamLen, marginLeft: -0.75, transformOrigin: "center top", transform: `rotate(${cur.b - 180}deg)`, transition: "transform 0.7s ease, height 0.7s ease", background: `linear-gradient(to bottom, ${hex(C.cyan, 0.55)}, ${hex(C.cyan, 0)})`, pointerEvents: "none" }} />

        {/* TARGETS (dots only; identity revealed by the moving focus) */}
        {blips.map((bl, i) => {
          const { x, y } = pos(bl.b, bl.r);
          const col = tone[bl.c];
          const delay = `${-(bl.b / 360) * T}s`;
          return (
            <React.Fragment key={i}>
              {bl.flag && <span className="tping" style={{ position: "absolute", left: x, top: y, width: 18, height: 18, marginLeft: -9, marginTop: -9, borderRadius: "50%", border: `1px solid ${col}`, transform: "translate(-50%,-50%)", animation: `tping ${T}s ease-out infinite`, animationDelay: delay }} />}
              <span className="flare" style={{ position: "absolute", left: x, top: y, width: bl.flag ? 7 : 5.5, height: bl.flag ? 7 : 5.5, borderRadius: "50%", background: col, transform: "translate(-50%,-50%)", animation: `flare ${T}s linear infinite`, animationDelay: delay, ["--g"]: hex(col, 0.85 * C.glowMul) }} />
            </React.Fragment>
          );
        })}

        {/* TRANSIENT CONTACTS: events that surface and resolve, so the field is alive */}
        {transients.map((tr, i) => {
          const { x, y } = pos(tr.b, tr.r);
          const col = tone[tr.c];
          return (
            <React.Fragment key={i}>
              <span className="transient" style={{ position: "absolute", left: x, top: y, width: 14, height: 14, marginLeft: -7, marginTop: -7, borderRadius: "50%", border: `1px solid ${col}`, transform: "translate(-50%,-50%)", animation: `transient 14s ease-out infinite`, animationDelay: `${tr.delay}s` }} />
              <span className="transient" style={{ position: "absolute", left: x, top: y, width: 4, height: 4, borderRadius: "50%", background: col, transform: "translate(-50%,-50%)", animation: `transient 14s ease-out infinite`, animationDelay: `${tr.delay}s` }} />
            </React.Fragment>
          );
        })}

        {/* MOVING FOCUS: travels target to target, reveals identity of what it reads */}
        <div style={{ position: "absolute", left: cp.x, top: cp.y, width: 26, height: 26, marginLeft: -13, marginTop: -13, transition: "left 0.7s ease, top 0.7s ease", pointerEvents: "none" }}>
          {[["tl", 0, 0], ["tr", 1, 0], ["bl", 0, 1], ["br", 1, 1]].map(([k, rx, ry]) => (
            <span key={k} style={{ position: "absolute", width: 6, height: 6, top: ry ? undefined : 0, bottom: ry ? 0 : undefined, left: rx ? undefined : 0, right: rx ? 0 : undefined, borderTop: !ry ? `1.3px solid ${ccol}` : undefined, borderBottom: ry ? `1.3px solid ${ccol}` : undefined, borderLeft: !rx ? `1.3px solid ${ccol}` : undefined, borderRight: rx ? `1.3px solid ${ccol}` : undefined }} />
          ))}
          <span key={fi} className="focusping" style={{ position: "absolute", left: "50%", top: "50%", width: 24, height: 24, borderRadius: "50%", border: `1px solid ${ccol}`, transform: "translate(-50%,-50%)", animation: "focusping 0.7s ease-out" }} />
          <span className="font-mono" style={{ position: "absolute", bottom: "100%", left: "50%", transform: "translateX(-50%)", marginBottom: 4, fontSize: 8.5, color: ccol, whiteSpace: "nowrap", textShadow: dark ? `0 0 4px ${C.ink}` : "none" }}>{cur.label}</span>
        </div>

        {/* CORE */}
        <svg viewBox={`0 0 ${SIZE} ${SIZE}`} style={{ position: "absolute", inset: 0, width: "100%", height: "100%", pointerEvents: "none" }}>
          {flagged.map((bl, i) => {
            const t = pos(bl.b, bl.r), col = tone[bl.c];
            return (
              <circle key={i} r="2" fill={col}>
                <animateMotion path={`M${t.x} ${t.y} L${R} ${R}`} dur="1.5s" begin={`${i * 0.7}s`} repeatCount="indefinite" />
                <animate attributeName="opacity" values="1;1;0" dur="1.5s" begin={`${i * 0.7}s`} repeatCount="indefinite" />
              </circle>
            );
          })}
          <circle cx={R} cy={R} r="22" fill="none" stroke={C.line} strokeWidth="1" />
          <circle cx={R} cy={R} r="13" fill={hex(C.blue, 0.1)} stroke={hex(C.blue, 0.5)} strokeWidth="1.5" />
          {[0, 1, 2, 3, 4, 5].map((k) => { const a = (k * 60 * Math.PI) / 180; return <circle key={k} cx={R + 7 * Math.sin(a)} cy={R - 7 * Math.cos(a)} r="1.1" fill={hex(C.cyan, 0.9)} />; })}
          <line x1={R - 28} y1={R} x2={R - 15} y2={R} stroke={C.sub} strokeWidth="1" />
          <line x1={R + 15} y1={R} x2={R + 28} y2={R} stroke={C.sub} strokeWidth="1" />
          <line x1={R} y1={R - 28} x2={R} y2={R - 15} stroke={C.sub} strokeWidth="1" />
          <line x1={R} y1={R + 15} x2={R} y2={R + 28} stroke={C.sub} strokeWidth="1" />
          <circle cx={R} cy={R} r="3.2" fill={C.cyan}>
            <animate attributeName="opacity" values="0.5;1;0.5" dur="2.2s" repeatCount="indefinite" />
            <animate attributeName="r" values="2.6;3.6;2.6" dur="2.2s" repeatCount="indefinite" />
          </circle>
        </svg>

        <div className="font-mono" style={{ position: "absolute", top: 10, left: 12, fontSize: 8.5, color: C.faint, letterSpacing: "0.08em" }}>SCAN {T}.0s</div>
        <div className="font-mono" style={{ position: "absolute", top: 10, right: 12, fontSize: 8.5, color: C.amber, letterSpacing: "0.08em", textAlign: "right" }}>ALERTS {flagged.length.toString().padStart(2, "0")}</div>
        <div className="font-mono" style={{ position: "absolute", bottom: 10, left: 12, fontSize: 8.5, color: C.faint, letterSpacing: "0.08em" }}>AGENTS 07</div>
        <div className="font-mono" style={{ position: "absolute", bottom: 10, right: 12, fontSize: 8.5, color: C.cyan, letterSpacing: "0.08em", textAlign: "right" }}>INSIGHTS 05</div>
      </div>

      <div className="relative" style={{ width: SIZE, background: C.panelHi, border: `1px solid ${C.line}`, padding: "10px 12px" }}>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 7 }}>
          <span className="font-mono" style={{ fontSize: 9.5, color: C.faint, letterSpacing: "0.12em" }}>NEURAL ACTIVITY</span>
          <span className="font-mono" style={{ fontSize: 10, color: nv.col, transition: "color 0.6s ease" }}>● {stateFor(cur.c)} · {nv.bpm} bpm</span>
        </div>
        <svg viewBox={`0 0 ${SIZE} 34`} style={{ width: "100%", height: 34, display: "block" }}>
          <g style={{ transform: `scaleY(${nv.k})`, transformBox: "view-box", transformOrigin: `${SIZE / 2}px 17px`, transition: "transform 0.6s ease" }}>
            <g className="wav" style={{ animation: `wavescroll 4s linear infinite` }}>
              <polyline points={wave} fill="none" stroke={nv.col} strokeWidth="1.2" style={{ transition: "stroke 0.6s ease, filter 0.6s ease", filter: `drop-shadow(0 0 ${nv.glow * C.glowMul}px ${hex(nv.col, 0.8)})` }} />
            </g>
          </g>
          <line x1={SIZE - 2} y1="2" x2={SIZE - 2} y2="32" stroke={hex(nv.col, 0.5)} strokeWidth="1" style={{ transition: "stroke 0.6s ease" }} />
        </svg>
        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: 7, gap: 12 }}>
          <span className="font-mono" style={{ fontSize: 9.5, color: C.sub }}>
            <span style={{ color: C.faint }}>absorbing</span> · logs · metrics · tls · headers · vulns · uptime
          </span>
          <span style={{ display: "flex", alignItems: "center", gap: 6, flexShrink: 0 }}>
            <span className="font-mono" style={{ fontSize: 9.5, color: C.faint }}>LOAD</span>
            <span style={{ width: 54, height: 4, background: C.line, position: "relative", overflow: "hidden" }}>
              <span style={{ position: "absolute", left: 0, top: 0, bottom: 0, background: C.cyan, animation: "load 3.2s ease-in-out infinite" }} />
            </span>
          </span>
        </div>
      </div>

      <div className="font-mono" style={{ fontSize: 11, color: C.faint, display: "flex", gap: 16, flexWrap: "wrap", justifyContent: "center" }}>
        <span><span style={{ color: C.green }}>●</span> nominal</span>
        <span><span style={{ color: C.amber }}>●</span> watch</span>
        <span><span style={{ color: C.red }}>●</span> risk</span>
        <span><span style={{ color: C.blue }}>●</span> agent</span>
        <span><span style={{ color: C.cyan }}>●</span> cognition</span>
      </div>
    </div>
  );
}
