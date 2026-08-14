import React, { useState } from "react";
import {
  Shield, LayoutDashboard, Users, Globe, ShieldCheck, Atom, Workflow, Eye, History,
  Sun, Moon, ChevronsUpDown, ArrowUpRight, Server, Bot, Search,
  Cpu, MemoryStick, HardDrive, ArrowLeftRight, Bug, Flame, DatabaseBackup, Camera,
} from "lucide-react";

function palette(dark) {
  return dark
    ? {
        ink: "#080b12", panel: "#0b0f18", panelHi: "#0f1420",
        line: "rgba(110,130,170,0.14)", lineHi: "rgba(110,130,170,0.26)",
        bracket: "rgba(77,139,255,0.45)", grid: "rgba(110,130,170,0.10)",
        text: "#dde4f1", sub: "#8a96ad", faint: "#586074",
        blue: "#4d8bff", amber: "#f4b740", red: "#f06a72", green: "#3ad29f", onBlue: "#06121f",
      }
    : {
        ink: "#eceff5", panel: "#ffffff", panelHi: "#f6f8fc",
        line: "rgba(30,50,90,0.13)", lineHi: "rgba(30,50,90,0.24)",
        bracket: "rgba(37,99,235,0.5)", grid: "rgba(30,50,90,0.05)",
        text: "#101826", sub: "#56627a", faint: "#9aa3b4",
        blue: "#2563eb", amber: "#b06f06", red: "#cf3f56", green: "#0c9568", onBlue: "#ffffff",
      };
}

const modules = [
  { name: "Dashboard", icon: LayoutDashboard, active: true },
  { name: "Clients", icon: Users, soon: true },
  { name: "Websites", icon: Globe, soon: true },
  { name: "Cybersecurity", icon: ShieldCheck, soon: true },
  { name: "Quantum Readiness", icon: Atom, soon: true },
  { name: "Automation", icon: Workflow, soon: true },
  { name: "Argus", icon: Eye },
  { name: "Version Log", icon: History },
];

const servicesUp = ["app", "postgres", "redis", "n8n", "coolify", "tailscale"];
const resources = [
  { icon: Cpu, label: "cpu", value: "2%", pct: 2 },
  { icon: MemoryStick, label: "memory", value: "5%", pct: 5 },
  { icon: HardDrive, label: "disk", value: "18 / 400 gb", pct: 5 },
  { icon: ArrowLeftRight, label: "bandwidth", value: "0.003 / 32 tb", pct: 1 },
];

const stream = [
  { c: "red", kind: "risk", title: "TLS certificate for northwind.co expires in 6 days", meta: "cert-watch · northwind.co", time: "14:52" },
  { c: "amber", kind: "warning", title: "Outdated package flagged by vulnerability scan on harbor-dental", meta: "vuln-scan · harbor-dental", time: "13:20" },
  { c: "blue", kind: "action", title: "Three client sites are missing security headers", meta: "header-scan · 3 targets", time: "11:08" },
  { c: "green", kind: "signal", title: "Nightly backup verified and restore-tested", meta: "backup-verify · off-box", time: "03:14" },
];

const cluster = [
  { label: "clients", value: "12", delta: "+3", c: "green" },
  { label: "sites under watch", value: "28", delta: "+5", c: "green" },
  { label: "open insights", value: "05", delta: "2 high", c: "amber" },
  { label: "security posture", value: "92", delta: "hardened", c: "green" },
  { label: "quantum readiness", value: "74%", delta: "migrating", c: "blue" },
  { label: "threats blocked · 24h", value: "17", delta: "+4", c: "blue" },
];

const clients = [
  { n: "Northwind", sites: 9, s: "green" }, { n: "Harbor Dental", sites: 4, s: "amber" },
  { n: "Brightwell", sites: 7, s: "green" }, { n: "Vela Group", sites: 8, s: "green" },
];

const agents = [
  { n: "argus-core", s: "running" }, { n: "cert-watch", s: "running" },
  { n: "header-scan", s: "running" }, { n: "threat-triage", s: "running" },
  { n: "vuln-scan", s: "running" }, { n: "crypto-probe", s: "running" },
  { n: "backup-verify", s: "scheduled" },
];

const changes = [
  { type: "major", c: "blue", title: "Quantum Readiness module launched", meta: "platform · v1.2", time: "2h" },
  { type: "minor", c: "sub", title: "Added two websites for Northwind", meta: "client · Northwind", time: "5h" },
  { type: "patch", c: "faint", title: "Argus insight scoring tuned", meta: "argus", time: "1d" },
];

function Corners({ C }) {
  const s = { position: "absolute", width: 9, height: 9, pointerEvents: "none" };
  return (
    <>
      <span style={{ ...s, top: -1, left: -1, borderTop: `1px solid ${C.bracket}`, borderLeft: `1px solid ${C.bracket}` }} />
      <span style={{ ...s, top: -1, right: -1, borderTop: `1px solid ${C.bracket}`, borderRight: `1px solid ${C.bracket}` }} />
      <span style={{ ...s, bottom: -1, left: -1, borderBottom: `1px solid ${C.bracket}`, borderLeft: `1px solid ${C.bracket}` }} />
      <span style={{ ...s, bottom: -1, right: -1, borderBottom: `1px solid ${C.bracket}`, borderRight: `1px solid ${C.bracket}` }} />
    </>
  );
}

function Panel({ C, title, icon: Icon, right, children, style }) {
  return (
    <div className="relative" style={{ background: C.panel, border: `1px solid ${C.line}`, ...style }}>
      <Corners C={C} />
      {title && (
        <div className="flex items-center justify-between px-4" style={{ height: 40, borderBottom: `1px solid ${C.line}` }}>
          <div className="flex items-center gap-2">{Icon && <Icon size={15} color={C.blue} />}<span style={{ fontSize: 13, fontWeight: 500, color: C.text }}>{title}</span></div>
          {right}
        </div>
      )}
      {children}
    </div>
  );
}

function Bar({ C, p, c }) {
  return (
    <div style={{ height: 4, background: C.line, position: "relative" }}>
      <div style={{ position: "absolute", left: 0, top: 0, bottom: 0, width: `${p}%`, background: c || C.blue }} />
    </div>
  );
}

function Cell({ C, icon: Icon, label, status, sc, l1, l2 }) {
  return (
    <div className="px-4 py-3" style={{ borderLeft: `1px solid ${C.line}` }}>
      <div className="flex items-center gap-2" style={{ marginBottom: 7 }}>
        <Icon size={15} color={sc} />
        <span style={{ fontSize: 13, color: C.text, flex: 1 }}>{label}</span>
        <span className="flex items-center gap-1.5 font-mono" style={{ fontSize: 10, color: sc }}><span style={{ width: 6, height: 6, borderRadius: 9, background: sc }} />{status}</span>
      </div>
      <div className="font-mono" style={{ fontSize: 11, color: C.sub }}>{l1}</div>
      <div className="font-mono" style={{ fontSize: 11, color: C.faint, marginTop: 2 }}>{l2}</div>
    </div>
  );
}

function Radar({ C, tone }) {
  const cx = 130, cy = 130;
  const rings = [40, 72, 104, 124];
  const nodes = [
    { a: 25, r: 60, c: "green" }, { a: 82, r: 98, c: "blue" }, { a: 138, r: 48, c: "green" },
    { a: 176, r: 112, c: "amber", flag: true }, { a: 228, r: 82, c: "green" },
    { a: 300, r: 106, c: "red", flag: true }, { a: 334, r: 64, c: "blue" },
  ];
  const pt = (a, r) => [cx + r * Math.cos((a * Math.PI) / 180), cy + r * Math.sin((a * Math.PI) / 180)];
  const w1 = pt(-22, 124), w2 = pt(22, 124);
  return (
    <svg viewBox="0 0 260 260" style={{ width: "100%", maxWidth: 250, height: "auto" }} aria-label="Argus watchfloor">
      <defs><radialGradient id="sweep" cx="0.5" cy="0.5" r="0.5"><stop offset="0%" stopColor={C.blue} stopOpacity="0.22" /><stop offset="100%" stopColor={C.blue} stopOpacity="0" /></radialGradient></defs>
      <line x1={cx} y1={6} x2={cx} y2={254} stroke={C.line} strokeWidth="1" />
      <line x1={6} y1={cy} x2={254} y2={cy} stroke={C.line} strokeWidth="1" />
      {rings.map((r, i) => <circle key={i} cx={cx} cy={cy} r={r} fill="none" stroke={i === rings.length - 1 ? C.lineHi : C.line} strokeWidth="1" />)}
      {[0, 90, 180, 270].map((a) => { const [x1, y1] = pt(a, 118), [x2, y2] = pt(a, 124); return <line key={a} x1={x1} y1={y1} x2={x2} y2={y2} stroke={C.lineHi} strokeWidth="1.5" />; })}
      <g className="sweep">
        <path d={`M${cx} ${cy} L${w1[0]} ${w1[1]} A124 124 0 0 1 ${w2[0]} ${w2[1]} Z`} fill="url(#sweep)" />
        <line x1={cx} y1={cy} x2={pt(0, 124)[0]} y2={pt(0, 124)[1]} stroke={C.blue} strokeWidth="1" opacity="0.55" />
      </g>
      {nodes.map((n, i) => { const [x, y] = pt(n.a, n.r); return (<g key={i}>{n.flag && <circle cx={x} cy={y} r="7" fill="none" stroke={tone[n.c]} strokeWidth="1" className="ping" />}<circle cx={x} cy={y} r="3" fill={tone[n.c]} /></g>); })}
      <circle cx={cx} cy={cy} r="16" fill={C.blue} opacity="0.12" />
      <circle cx={cx} cy={cy} r="7" fill="none" stroke={C.blue} strokeWidth="1.5" />
      <circle cx={cx} cy={cy} r="2.5" fill={C.blue} className="core" />
    </svg>
  );
}

export default function KorrithCommand() {
  const [dark, setDark] = useState(true);
  const C = palette(dark);
  const tone = { red: C.red, amber: C.amber, blue: C.blue, green: C.green, sub: C.sub, faint: C.faint };

  return (
    <div className="w-full min-h-screen" style={{ background: C.ink, color: C.text, fontFamily: "ui-sans-serif, system-ui, sans-serif", backgroundImage: `linear-gradient(${C.grid} 1px, transparent 1px), linear-gradient(90deg, ${C.grid} 1px, transparent 1px)`, backgroundSize: "34px 34px" }}>
      <style>{`
        .sweep{transform-origin:130px 130px;animation:sw 7s linear infinite}
        .core{animation:cp 2.6s ease-in-out infinite}
        .ping{animation:pg 2.6s ease-out infinite}
        @keyframes sw{to{transform:rotate(360deg)}}
        @keyframes cp{0%,100%{opacity:.45}50%{opacity:1}}
        @keyframes pg{0%{opacity:.6}100%{opacity:0}}
        @media (prefers-reduced-motion: reduce){.sweep,.core,.ping{animation:none}}
      `}</style>

      <div className="flex min-h-screen">

        <aside className="hidden md:flex w-56 shrink-0 flex-col" style={{ borderRight: `1px solid ${C.line}` }}>
          <div className="flex items-center gap-3 px-5" style={{ height: 56, borderBottom: `1px solid ${C.line}` }}>
            <span className="flex items-center justify-center" style={{ width: 30, height: 30, background: C.blue }}><Shield size={16} color={C.onBlue} /></span>
            <div><div style={{ fontSize: 14, letterSpacing: "0.04em" }}>Korrith</div><div className="font-mono" style={{ fontSize: 10, color: C.faint }}>operations</div></div>
          </div>
          <nav className="flex-1 py-2">
            {modules.map((m) => { const Icon = m.icon; return (
              <button key={m.name} className="flex w-full items-center gap-3 px-5 py-2 text-left" style={{ borderLeft: `2px solid ${m.active ? C.blue : "transparent"}`, background: m.active ? C.panelHi : "transparent" }}>
                <Icon size={16} color={m.active ? C.blue : C.faint} />
                <span style={{ fontSize: 13, color: m.active ? C.text : C.sub, flex: 1 }}>{m.name}</span>
                {m.soon ? <span className="font-mono" style={{ fontSize: 10, color: C.faint }}>soon</span> : <span style={{ width: 5, height: 5, borderRadius: 9, background: C.green }} />}
              </button>); })}
          </nav>
          <div className="flex items-center justify-between px-5 py-3 font-mono" style={{ borderTop: `1px solid ${C.line}`, fontSize: 11 }}>
            <span style={{ color: C.faint }}>v1.0.0</span><span style={{ color: C.green }}>● online</span>
          </div>
        </aside>

        <div className="flex-1 min-w-0 flex flex-col">

          <header className="flex items-center gap-3 px-5" style={{ height: 56, borderBottom: `1px solid ${C.line}` }}>
            <button className="flex items-center gap-2 px-2.5 py-1.5" style={{ border: `1px solid ${C.line}`, background: C.panel }}>
              <span style={{ width: 6, height: 6, background: C.blue }} /><span style={{ fontSize: 13 }}>Korrith</span><ChevronsUpDown size={13} color={C.faint} />
            </button>
            <div className="hidden lg:flex items-center font-mono" style={{ marginLeft: 4 }}>
              {[["uptime", "99.98%"], ["region", "boston-2"], ["build", "ee2cebb"]].map((x, i) => (
                <div key={x[0]} className="flex items-center gap-2 px-4" style={{ borderLeft: i === 0 ? "none" : `1px solid ${C.line}` }}>
                  <span style={{ fontSize: 10, color: C.faint }}>{x[0]}</span><span style={{ fontSize: 12 }}>{x[1]}</span>
                </div>))}
            </div>
            <div className="ml-auto flex items-center gap-2">
              <div className="hidden sm:flex items-center gap-2 px-3 py-1.5" style={{ border: `1px solid ${C.line}`, background: C.panel, width: 200 }}>
                <Search size={14} color={C.faint} /><input className="w-full bg-transparent outline-none" style={{ fontSize: 13, color: C.text }} placeholder="search the estate" />
              </div>
              <button onClick={() => setDark(!dark)} className="flex items-center justify-center" style={{ width: 32, height: 32, border: `1px solid ${C.line}`, background: C.panel }} aria-label="Toggle theme">
                {dark ? <Sun size={15} color={C.sub} /> : <Moon size={15} color={C.sub} />}
              </button>
              <span className="flex items-center justify-center" style={{ width: 30, height: 30, background: C.blue, color: C.onBlue, fontSize: 12 }}>M</span>
            </div>
          </header>

          <main className="flex-1 p-5" style={{ display: "flex", flexDirection: "column", gap: 18 }}>

            <Panel C={C} title="Platform health" icon={Server} right={<span className="flex items-center gap-2 font-mono" style={{ fontSize: 12, color: C.green }}><span style={{ width: 6, height: 6, borderRadius: 9, background: C.green }} />all systems nominal</span>}>
              <div className="grid" style={{ gridTemplateColumns: "minmax(0,1.6fr) minmax(0,1fr)" }}>
                <div className="grid p-4" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(110px, 1fr))", gap: 10, borderRight: `1px solid ${C.line}` }}>
                  {servicesUp.map((s) => (
                    <div key={s} className="flex items-center gap-2 px-3 py-2" style={{ border: `1px solid ${C.line}` }}>
                      <span style={{ width: 6, height: 6, borderRadius: 9, background: C.green }} />
                      <span className="font-mono" style={{ fontSize: 12, flex: 1 }}>{s}</span>
                      <span className="font-mono" style={{ fontSize: 11, color: C.faint }}>ok</span>
                    </div>))}
                </div>
                <div className="p-4 flex items-center gap-3">
                  <div className="flex-1 flex items-center gap-2 px-3 py-3" style={{ border: `1px solid ${C.line}` }}>
                    <span className="font-mono" style={{ fontSize: 24, color: C.green }}>0</span><span className="font-mono" style={{ fontSize: 11, color: C.sub }}>errors · 24h</span>
                  </div>
                  <div className="flex-1 flex items-center gap-2 px-3 py-3" style={{ border: `1px solid ${C.line}` }}>
                    <span className="font-mono" style={{ fontSize: 24, color: C.amber }}>2</span><span className="font-mono" style={{ fontSize: 11, color: C.sub }}>warnings · 24h</span>
                  </div>
                </div>
              </div>
            </Panel>

            <Panel C={C} title="Infrastructure & security" icon={Server} right={<span className="font-mono" style={{ fontSize: 11, color: C.faint }}>kvm 8 · 8 vcpu · 32 gb · 400 gb · up 5h</span>}>
              <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))", borderBottom: `1px solid ${C.line}` }}>
                {resources.map((g, i) => (
                  <div key={g.label} className="flex flex-col px-4 py-3" style={{ gap: 8, borderLeft: i === 0 ? "none" : `1px solid ${C.line}` }}>
                    <div className="flex items-center gap-2"><g.icon size={14} color={C.faint} /><span className="font-mono" style={{ fontSize: 11, color: C.sub, flex: 1 }}>{g.label}</span><span className="font-mono" style={{ fontSize: 12 }}>{g.value}</span></div>
                    <Bar C={C} p={g.pct} c={C.blue} />
                  </div>))}
              </div>
              <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))" }}>
                <div style={{ borderLeft: "none" }}><Cell C={C} icon={Bug} label="Malware scanner" status="active" sc={C.green} l1="16 scanned · 0 threats" l2="last scan 1h ago · auto-removal off" /></div>
                <Cell C={C} icon={Flame} label="Firewall" status="active" sc={C.green} l1="deny inbound · 80 / 443 open" l2="ssh via tailscale · 1 layer (ufw)" />
                <Cell C={C} icon={DatabaseBackup} label="Backups" status="weekly" sc={C.amber} l1="schedule · weekly" l2="daily + off-box recommended" />
                <Cell C={C} icon={Camera} label="Snapshots" status="none" sc={C.amber} l1="0 restore points" l2="take a baseline now" />
              </div>
            </Panel>

            <Panel C={C} title="Argus" icon={Eye} style={{ background: C.panelHi }}
              right={<div className="flex items-center gap-3">
                <span className="font-mono" style={{ fontSize: 11, color: C.faint }}>cross-estate patterns · 3</span>
                <button className="flex items-center gap-1.5 px-3 py-1.5" style={{ background: C.blue, color: C.onBlue, fontSize: 12, fontWeight: 500 }}>Run sweep <ArrowUpRight size={13} /></button>
              </div>}>
              <div className="grid" style={{ gridTemplateColumns: "minmax(210px, 270px) 1fr" }}>
                <div className="flex items-center justify-center p-4" style={{ borderRight: `1px solid ${C.line}` }}><Radar C={C} tone={tone} /></div>
                <div className="p-2">
                  {stream.map((s, i) => (
                    <div key={i} className="flex items-start gap-3 px-3 py-3" style={{ borderTop: i > 0 ? `1px solid ${C.line}` : "none" }}>
                      <span style={{ width: 2, alignSelf: "stretch", background: tone[s.c] }} />
                      <div className="min-w-0 flex-1"><div style={{ fontSize: 14, lineHeight: 1.4 }}>{s.title}</div><div className="font-mono" style={{ fontSize: 11, color: C.faint, marginTop: 3 }}>{s.meta}</div></div>
                      <div className="flex flex-col items-end" style={{ gap: 4 }}><span className="font-mono" style={{ fontSize: 10, color: tone[s.c] }}>{s.kind}</span><span className="font-mono" style={{ fontSize: 10, color: C.faint }}>{s.time}</span></div>
                    </div>))}
                </div>
              </div>
            </Panel>

            <Panel C={C}>
              <div className="grid" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(140px, 1fr))" }}>
                {cluster.map((m, i) => (
                  <div key={m.label} className="px-4 py-4" style={{ borderLeft: i === 0 ? "none" : `1px solid ${C.line}` }}>
                    <div className="font-mono" style={{ fontSize: 11, color: C.sub }}>{m.label}</div>
                    <div className="font-mono" style={{ fontSize: 25, fontWeight: 500, marginTop: 6, lineHeight: 1 }}>{m.value}</div>
                    <div className="font-mono" style={{ fontSize: 11, color: tone[m.c], marginTop: 6 }}>{m.delta}</div>
                  </div>))}
              </div>
            </Panel>

            <div className="grid gap-5" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))" }}>
              <Panel C={C} title="Clients & sites under watch" icon={Users} right={<span className="font-mono" style={{ fontSize: 11, color: C.faint }}>28 sites</span>}>
                <div className="px-2 py-1">
                  {clients.map((c, i) => (
                    <div key={c.n} className="flex items-center gap-3 px-3 py-2.5" style={{ borderTop: i > 0 ? `1px solid ${C.line}` : "none" }}>
                      <span style={{ width: 7, height: 7, borderRadius: 9, background: tone[c.s] }} />
                      <span style={{ fontSize: 14, flex: 1 }}>{c.n}</span>
                      <span className="font-mono" style={{ fontSize: 12, color: C.sub }}>{c.sites} sites</span>
                      <span className="font-mono" style={{ fontSize: 11, color: c.s === "amber" ? C.amber : C.faint, width: 42, textAlign: "right" }}>{c.s === "amber" ? "watch" : "ok"}</span>
                    </div>))}
                </div>
              </Panel>

              <Panel C={C} title="Automation · agents & sub-agents" icon={Workflow} right={<span className="font-mono" style={{ fontSize: 11, color: C.faint }}>9 workflows</span>}>
                <div className="grid p-3" style={{ gridTemplateColumns: "repeat(auto-fit, minmax(150px, 1fr))", gap: 9 }}>
                  {agents.map((a) => { const col = a.s === "running" ? C.green : a.s === "idle" ? C.faint : C.amber; return (
                    <div key={a.n} className="flex items-center gap-2 px-3 py-2.5" style={{ border: `1px solid ${C.line}` }}>
                      <Bot size={15} color={col} /><span className="font-mono" style={{ fontSize: 12, flex: 1 }}>{a.n}</span><span style={{ width: 6, height: 6, borderRadius: 9, background: col }} />
                    </div>); })}
                </div>
              </Panel>
            </div>

            <Panel C={C} title="Version Log" icon={History}>
              <div className="px-5 py-4">
                {changes.map((c, i) => (
                  <div key={i} className="flex gap-3">
                    <div className="flex flex-col items-center"><span style={{ width: 8, height: 8, background: tone[c.c], marginTop: 5 }} />{i < changes.length - 1 && <span style={{ flex: 1, width: 1, background: C.line, marginTop: 3 }} />}</div>
                    <div style={{ paddingBottom: i < changes.length - 1 ? 16 : 0 }}>
                      <div className="flex items-center gap-2 flex-wrap"><span style={{ fontSize: 14 }}>{c.title}</span><span className="font-mono" style={{ fontSize: 10, color: tone[c.c], border: `1px solid ${C.line}`, padding: "1px 6px" }}>{c.type}</span></div>
                      <div className="font-mono" style={{ fontSize: 11, color: C.faint, marginTop: 3 }}>{c.meta} · {c.time} ago</div>
                    </div>
                  </div>))}
              </div>
            </Panel>

          </main>
        </div>
      </div>
    </div>
  );
}
