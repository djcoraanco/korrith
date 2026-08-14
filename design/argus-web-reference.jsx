import React, { useState, useEffect, useMemo, useRef } from "react";
import { Eye as EyeIcon, Sun, Moon, Check, X, ShieldAlert } from "lucide-react";

function palette(dark) {
  return dark
    ? { ink: "#04060c", panel: "#0a0e16", panelHi: "#0c1119", line: "rgba(110,130,170,0.16)", lineFaint: "rgba(110,130,170,0.08)",
        text: "#e7ecf6", sub: "#8a96ad", faint: "#586074",
        blue: "#4d8bff", cyan: "#5fe3e0", amber: "#f4b740", red: "#f06a72", green: "#3ad29f",
        web: 0.1, road: 0.05, glowMul: 1 }
    : { ink: "#e9edf4", panel: "#ffffff", panelHi: "#f6f8fc", line: "rgba(30,50,90,0.14)", lineFaint: "rgba(30,50,90,0.06)",
        text: "#101826", sub: "#56627a", faint: "#9aa3b4",
        blue: "#2563eb", cyan: "#0e9bb5", amber: "#b06f06", red: "#cf3f56", green: "#0c9568",
        web: 0.14, road: 0.07, glowMul: 0.4 };
}
function hex(c, a) {
  const h = c.replace("#", "");
  return `rgba(${parseInt(h.slice(0, 2), 16)},${parseInt(h.slice(2, 4), 16)},${parseInt(h.slice(4, 6), 16)},${a})`;
}

const W = 900, H = 800, CX = 450, CY = 380;

function build() {
  const shells = [[92, 9], [152, 15], [216, 22], [286, 30], [362, 40]];
  const nodes = [];
  shells.forEach(([rad, count], s) => {
    for (let i = 0; i < count; i++) {
      const a = (i / count) * Math.PI * 2 + (Math.random() - 0.5) * 0.45;
      const r = rad + (Math.random() - 0.5) * 32;
      nodes.push({ x: CX + r * Math.cos(a), y: CY + r * Math.sin(a), a, s, bright: Math.random() < 0.34 });
    }
  });
  for (let i = 0; i < 26; i++) { const a = Math.random() * Math.PI * 2, r = 400 + Math.random() * 130; nodes.push({ x: CX + r * Math.cos(a), y: CY + r * Math.sin(a), a, s: 9, far: true }); }
  const edges = [];
  nodes.forEach((n) => {
    if (n.far) return;
    if (n.s === 0) { edges.push([n.x, n.y, CX, CY]); return; }
    let best = null, bd = 1e9;
    nodes.forEach((m) => { if (m.s === n.s - 1) { const d = (m.x - n.x) ** 2 + (m.y - n.y) ** 2; if (d < bd) { bd = d; best = m; } } });
    if (best) edges.push([n.x, n.y, best.x, best.y]);
  });
  shells.forEach((_, s) => {
    const ring = nodes.filter((n) => n.s === s).sort((a, b) => a.a - b.a);
    ring.forEach((n, i) => { const m = ring[(i + 1) % ring.length]; edges.push([n.x, n.y, m.x, m.y]); });
  });
  const roads = [];
  const RN = 46;
  for (let i = 0; i < RN; i++) { const a = (i / RN) * Math.PI * 2 + 0.05; roads.push({ x2: CX + 560 * Math.cos(a), y2: CY + 560 * Math.sin(a) }); }
  return { nodes, edges, roads };
}

function Web({ C, dark }) {
  const { nodes, edges, roads } = useMemo(build, []);
  const striations = useMemo(() => Array.from({ length: 44 }, (_, i) => i * 8.18), []);
  const inward = roads.filter((_, i) => i % 2 === 0).slice(0, 22);
  const outward = roads.filter((_, i) => i % 5 === 0).slice(0, 6);

  const svgRef = useRef(null), irisRef = useRef(null), pupilRef = useRef(null);
  useEffect(() => {
    const cur = { x: 0, y: 0 }, tgt = { x: 0, y: 0 };
    let raf;
    const clamp = (v) => Math.max(-1, Math.min(1, v));
    const onMove = (e) => {
      const el = svgRef.current; if (!el) return;
      const r = el.getBoundingClientRect();
      tgt.x = clamp((e.clientX - (r.left + r.width / 2)) / (r.width / 2));
      tgt.y = clamp((e.clientY - (r.top + r.height / 2)) / (r.height / 2));
    };
    const loop = () => {
      cur.x += (tgt.x - cur.x) * 0.1; cur.y += (tgt.y - cur.y) * 0.1;
      if (irisRef.current) irisRef.current.setAttribute("transform", `translate(${(cur.x * 9).toFixed(2)} ${(cur.y * 9).toFixed(2)})`);
      if (pupilRef.current) pupilRef.current.setAttribute("transform", `translate(${(cur.x * 7).toFixed(2)} ${(cur.y * 7).toFixed(2)})`);
      raf = requestAnimationFrame(loop);
    };
    window.addEventListener("mousemove", onMove);
    raf = requestAnimationFrame(loop);
    return () => { window.removeEventListener("mousemove", onMove); cancelAnimationFrame(raf); };
  }, []);

  return (
    <svg ref={svgRef} viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="xMidYMid slice" style={{ position: "absolute", inset: 0, width: "100%", height: "100%" }}>
      <defs>
        <radialGradient id="ctr" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor={hex(C.blue, 0.16 * C.glowMul)} /><stop offset="45%" stopColor={hex(C.blue, 0.05 * C.glowMul)} /><stop offset="100%" stopColor="rgba(0,0,0,0)" />
        </radialGradient>
        <radialGradient id="iris3" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor={hex(C.cyan, 0.98)} /><stop offset="42%" stopColor={hex(C.blue, 0.92)} /><stop offset="100%" stopColor={dark ? "#091628" : "#1e3a6b"} />
        </radialGradient>
        <radialGradient id="pup3" cx="42%" cy="38%" r="62%">
          <stop offset="0%" stopColor={dark ? "#0e1626" : "#1a2740"} /><stop offset="100%" stopColor={dark ? "#02040a" : "#0a1020"} />
        </radialGradient>
        <filter id="w-soft"><feGaussianBlur stdDeviation="1.4" /></filter>
        <filter id="w-glow"><feGaussianBlur stdDeviation="7" /></filter>
      </defs>

      <ellipse cx={CX} cy={CY} rx="520" ry="480" fill="url(#ctr)" />

      <g className="throb" style={{ transformBox: "view-box", transformOrigin: `${CX}px ${CY}px` }}>
      <g className="rotate" style={{ transformBox: "view-box", transformOrigin: `${CX}px ${CY}px` }}>
        {/* roads */}
        {roads.map((r, i) => <line key={i} className="road" x1={CX} y1={CY} x2={r.x2} y2={r.y2} stroke={hex(C.cyan, dark ? 0.42 : 0.36)} strokeWidth="1" strokeDasharray="2 15" style={{ animationDelay: `${(-i * 0.12).toFixed(2)}s` }} />)}
        {/* web mesh */}
        {edges.map((e, i) => {
          const d = Math.hypot((e[0] + e[2]) / 2 - CX, (e[1] + e[3]) / 2 - CY);
          const phase = i % 2 === 0 ? d / 420 : (420 - d) / 420;
          return <line key={i} className="edge" x1={e[0]} y1={e[1]} x2={e[2]} y2={e[3]} stroke={hex(C.blue, dark ? 0.52 : 0.46)} strokeWidth="0.9" style={{ animationDelay: `${(-(phase * 3)).toFixed(2)}s` }} />;
        })}
        {/* nodes */}
        {nodes.map((n, i) => n.bright
          ? <circle key={i} className="fire" cx={n.x} cy={n.y} r="2" fill={C.cyan} style={{ animationDelay: `${(i * 0.3) % 4}s` }} />
          : <circle key={i} cx={n.x} cy={n.y} r={n.far ? 1 : 1.5} fill={hex(C.cyan, n.far ? 0.3 : 0.55)} />)}
        {/* inward flow to Argus */}
        {inward.map((r, i) => (
          <circle key={i} r="1.9" fill={C.cyan} opacity="0.9">
            <animateMotion path={`M${r.x2} ${r.y2} L${CX} ${CY}`} dur={`${2.6 + (i % 5) * 0.5}s`} begin={`${(i * 0.5) % 6}s`} repeatCount="indefinite" />
            <animate attributeName="opacity" values="0;0.9;0.9;0" dur={`${2.6 + (i % 5) * 0.5}s`} begin={`${(i * 0.5) % 6}s`} repeatCount="indefinite" />
          </circle>
        ))}
        {/* outward directives */}
        {outward.map((r, i) => (
          <circle key={i} r="1.6" fill={C.blue} opacity="0.8">
            <animateMotion path={`M${CX} ${CY} L${r.x2} ${r.y2}`} dur="3.4s" begin={`${i * 0.8}s`} repeatCount="indefinite" />
            <animate attributeName="opacity" values="0.8;0.8;0" dur="3.4s" begin={`${i * 0.8}s`} repeatCount="indefinite" />
          </circle>
        ))}
      </g>
      </g>

      {/* orbital rings */}
      <circle cx={CX} cy={CY} r="58" fill="none" stroke={hex(C.cyan, 0.12)} strokeWidth="1" />
      <circle className="emit" cx={CX} cy={CY} r="40" fill="none" stroke={hex(C.cyan, 0.5)} strokeWidth="1" style={{ transformBox: "view-box", transformOrigin: `${CX}px ${CY}px` }} />

      {/* the eye of Argus */}
      <g className="beat" style={{ transformBox: "view-box", transformOrigin: `${CX}px ${CY}px` }}>
        <circle cx={CX} cy={CY} r="48" fill={dark ? C.ink : C.panel} opacity="0.9" />
        <circle cx={CX} cy={CY} r="44" fill={hex(C.cyan, 0.12 * C.glowMul)} filter="url(#w-glow)" />
        <circle cx={CX} cy={CY} r="33" fill={hex(C.cyan, 0.12 * C.glowMul)} />
        <g ref={irisRef}>
          <circle cx={CX} cy={CY} r="33" fill="url(#iris3)" />
          <g className="irisspin" style={{ transformBox: "view-box", transformOrigin: `${CX}px ${CY}px` }}>
            {striations.map((a, i) => { const rad = (a * Math.PI) / 180; return <line key={i} x1={CX + 14 * Math.cos(rad)} y1={CY + 14 * Math.sin(rad)} x2={CX + 32 * Math.cos(rad)} y2={CY + 32 * Math.sin(rad)} stroke={hex(C.cyan, 0.12 + (i % 3) * 0.09)} strokeWidth="0.9" />; })}
          </g>
          <circle cx={CX} cy={CY} r="33" fill="none" stroke={hex(C.cyan, 0.9)} strokeWidth="1.4" filter="url(#w-soft)" />
          <g ref={pupilRef}>
            <circle cx={CX} cy={CY} r="14" fill="url(#pup3)" />
            <circle cx={CX} cy={CY} r="15" fill="none" stroke={hex(C.cyan, 0.65)} strokeWidth="1" />
            <circle cx={CX - 6} cy={CY - 6} r="4.2" fill="#fff" opacity="0.85" filter="url(#w-soft)" />
          </g>
        </g>
      </g>
    </svg>
  );
}

function ApprovalRow({ C, a, state, onApprove, onDismiss }) {
  const sev = a.sev === "red" ? C.red : a.sev === "amber" ? C.amber : C.blue;
  return (
    <div style={{ borderBottom: `1px solid ${C.line}`, padding: "12px 14px" }}>
      <div style={{ display: "flex", alignItems: "flex-start", gap: 9 }}>
        <ShieldAlert size={14} color={sev} style={{ marginTop: 2, flexShrink: 0 }} />
        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ fontSize: 13, color: C.text, lineHeight: 1.35 }}>{a.title}</div>
          <div className="font-mono" style={{ fontSize: 10, color: C.faint, marginTop: 3 }}>{a.meta}</div>
        </div>
      </div>
      <div style={{ marginTop: 9 }}>
        {state === "pending" && (
          <div style={{ display: "flex", gap: 7 }}>
            <button onClick={() => onApprove(a.id)} style={{ display: "flex", alignItems: "center", gap: 5, background: C.blue, color: "#fff", border: "none", padding: "5px 11px", fontSize: 11.5, fontWeight: 500, cursor: "pointer" }}><Check size={12} /> Approve</button>
            <button onClick={() => onDismiss(a.id)} style={{ display: "flex", alignItems: "center", gap: 5, background: "transparent", color: C.sub, border: `1px solid ${C.line}`, padding: "5px 10px", fontSize: 11.5, cursor: "pointer" }}><X size={12} /> Dismiss</button>
          </div>
        )}
        {state === "executing" && <div className="font-mono blink" style={{ fontSize: 11, color: C.cyan }}>executing and re-testing...</div>}
        {state === "done" && <div style={{ display: "flex", alignItems: "center", gap: 5, fontSize: 11.5, color: C.green }}><Check size={13} /> done and verified</div>}
        {state === "dismissed" && <div className="font-mono" style={{ fontSize: 11, color: C.faint }}>dismissed</div>}
      </div>
    </div>
  );
}

export default function KorrithArgusWeb() {
  const [dark, setDark] = useState(true);
  const C = palette(dark);
  const [st, setSt] = useState({ a1: "pending", a2: "pending", a3: "pending" });
  const greet = (() => { const h = new Date().getHours(); return h < 12 ? "Good morning" : h < 18 ? "Good afternoon" : "Good evening"; })();

  const approvals = [
    { id: "a1", sev: "red", title: "Add rate limiting and lockout to northwind.co login", meta: "auth-hardening · brute-force exposure" },
    { id: "a2", sev: "amber", title: "Apply security headers to 3 sites", meta: "header-scan · northwind, vela, brightwell" },
    { id: "a3", sev: "blue", title: "Schedule TLS renewal for harbor-dental", meta: "cert-watch · expires in 19 days" },
  ];
  const approve = (id) => { setSt((s) => ({ ...s, [id]: "executing" })); setTimeout(() => setSt((s) => ({ ...s, [id]: "done" })), 1700); };
  const dismiss = (id) => setSt((s) => ({ ...s, [id]: "dismissed" }));
  const pending = approvals.filter((a) => st[a.id] === "pending").length;

  return (
    <div style={{ background: C.ink, color: C.text, fontFamily: "ui-sans-serif, system-ui, sans-serif", minHeight: "100vh", display: "flex" }}>
      <style>{`
        @keyframes fire { 0%,100%{opacity:.25} 50%{opacity:1} }
        @keyframes spinslow { to { transform: rotate(360deg) } }
        @keyframes spinrev { to { transform: rotate(-360deg) } }
        @keyframes beat { 0%{transform:scale(1)} 12%{transform:scale(1.04)} 38%{transform:scale(1.06)} 55%{transform:scale(1)} 100%{transform:scale(1)} }
        @keyframes emit { 0%{r:36px;opacity:.55} 100%{r:70px;opacity:0} }
        @keyframes blink { 0%,100%{opacity:.4} 50%{opacity:1} }
        @keyframes pulseEdge { 0%,100%{opacity:.1} 50%{opacity:.72} }
        @keyframes pulseRoad { 0%,100%{opacity:.16} 55%{opacity:.95} }
        @keyframes flowRoad { to { stroke-dashoffset:-34 } }
        @keyframes throb { 0%,100%{transform:scale(1)} 16%{transform:scale(1.022)} 42%{transform:scale(1.046)} 60%{transform:scale(1)} }
        .rotate{animation:spinslow 200s linear infinite}
        .throb{animation:throb 2.8s ease-in-out infinite}
        .edge{animation:pulseEdge 3s ease-in-out infinite}
        .road{animation:flowRoad 3s linear infinite, pulseRoad 3s ease-in-out infinite}
        .fire{animation:fire 3s ease-in-out infinite}
        .irisspin{animation:spinrev 80s linear infinite}
        .beat{animation:beat 2.8s ease-in-out infinite}
        .emit{animation:emit 3.6s ease-out infinite}
        .blink{animation:blink 1.4s ease-in-out infinite}
        @media (prefers-reduced-motion: reduce){.rotate,.throb,.edge,.road,.fire,.irisspin,.beat,.emit,.blink{animation:none}}
      `}</style>

      <div className="relative" style={{ flex: 1, minWidth: 0, overflow: "hidden", display: "flex", flexDirection: "column", padding: 20 }}>
        <Web C={C} dark={dark} />

        <div style={{ display: "flex", alignItems: "center", gap: 12, position: "relative", zIndex: 2 }}>
          <span style={{ display: "flex", alignItems: "center", justifyContent: "center", width: 28, height: 28, background: C.blue }}><EyeIcon size={15} color="#fff" /></span>
          <div style={{ flex: 1 }}>
            <div className="font-mono" style={{ fontSize: 12, letterSpacing: "0.14em" }}>ARGUS</div>
            <div className="font-mono" style={{ fontSize: 9, color: C.faint, letterSpacing: "0.12em" }}>all roads lead to Argus</div>
          </div>
          <span className="font-mono" style={{ fontSize: 10, color: C.green, display: "flex", alignItems: "center", gap: 5 }}><span className="blink" style={{ width: 6, height: 6, borderRadius: 9, background: C.green }} />armed · listening</span>
          <button onClick={() => setDark(!dark)} style={{ width: 30, height: 30, border: `1px solid ${C.line}`, background: C.panel, display: "flex", alignItems: "center", justifyContent: "center", cursor: "pointer" }}>
            {dark ? <Sun size={14} color={C.sub} /> : <Moon size={14} color={C.sub} />}
          </button>
        </div>

        <div style={{ position: "relative", zIndex: 2, textAlign: "center", marginTop: 18 }}>
          <div className="font-mono" style={{ fontSize: 9.5, color: C.faint, letterSpacing: "0.16em" }}>{new Date().toDateString().toUpperCase()}</div>
          <div style={{ fontSize: 30, fontWeight: 300, marginTop: 4, textShadow: dark ? `0 2px 20px ${C.ink}` : "none" }}>{greet}, <span style={{ color: C.cyan }}>Dylan.</span></div>
        </div>

        <div style={{ flex: 1 }} />

        <div style={{ position: "relative", zIndex: 2, textAlign: "center" }}>
          <div className="font-mono" style={{ fontSize: 10, color: C.sub, marginBottom: 10, display: "inline-flex", gap: 5, alignItems: "center" }}>say <span style={{ color: C.cyan, border: `1px solid ${C.line}`, padding: "1px 6px" }}>Argus</span> from anywhere</div>
          <div className="font-mono" style={{ fontSize: 9.5, color: C.faint }}>
            <span style={{ color: C.cyan }}>12</span> clients · <span style={{ color: C.cyan }}>28</span> sites · <span style={{ color: C.cyan }}>142</span> checks · <span style={{ color: C.amber }}>02</span> insights · <span style={{ color: C.cyan }}>07</span> agents
          </div>
        </div>
      </div>

      <div style={{ width: 320, borderLeft: `1px solid ${C.line}`, background: C.panel, display: "flex", flexDirection: "column" }}>
        <div style={{ display: "flex", alignItems: "center", gap: 8, padding: "13px 14px", borderBottom: `1px solid ${C.line}` }}>
          <Check size={14} color={C.cyan} />
          <span style={{ fontSize: 13, flex: 1 }}>Approvals</span>
          <span className="font-mono" style={{ fontSize: 10, color: pending ? C.amber : C.faint }}>{pending} pending</span>
        </div>
        <div style={{ flex: 1, overflowY: "auto" }}>
          {approvals.map((a) => <ApprovalRow key={a.id} C={C} a={a} state={st[a.id]} onApprove={approve} onDismiss={dismiss} />)}
          <div className="font-mono" style={{ fontSize: 10, color: C.faint, padding: 14, textAlign: "center", lineHeight: 1.6 }}>Argus proposes, you approve.<br />nothing runs without your yes.</div>
        </div>
      </div>
    </div>
  );
}
