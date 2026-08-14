"use client";

import * as React from "react";
import { useRouter } from "next/navigation";

import { ArgusEye } from "@/components/argus/argus-eye";

/*
 * Argus hero: a premium VOLUMETRIC neural brain. The brain shape emerges entirely from a dense
 * 3D point cloud sampled INSIDE a union of lobe ellipsoids (no drawn outline or silhouette,
 * ever), wired by thin near-neighbor connections. The cloud is projected with perspective and
 * depth-shaded (near wiring brighter and larger, far wiring dim and receding), and rotated
 * slowly for real 3D parallax. Signals travel the wiring and converge on the eye at the core;
 * faint electric sparks fire there as they arrive. Idle is a calm breathing "listening" state.
 *
 * The "Run sweep" control is wired to the REAL sweep (POST /api/argus/run); while it runs the
 * brain energizes (rotation, signal flow, pulsation and sparks intensify) and a progress ring
 * tracks the run; on completion it eases back to listening. The animation reflects the actual
 * sweep state honestly. The eye (argus-eye.tsx) is unchanged and sits in front at the core.
 *
 * EVERY taste lever lives in CONFIG below: density, wiring, rotation, perspective, depth-shade,
 * glow, signals, sparks, and the full palette. Tune the look by editing CONFIG, not logic.
 * Light vs dark is a single flag (CONFIG.theme) with both palettes present.
 */

// ============================ CONFIG (taste levers) ============================
const CONFIG = {
  // Single flag to flip the whole look. Both palettes are present below.
  theme: "dark" as "dark" | "light",

  // Density: how many nodes fill the brain volume, and how big they read by depth.
  node: { count: 340, nearSize: 2.5, farSize: 0.6 },

  // Wiring: how the fine connections form and how they read by depth.
  wire: { connectionDistance: 0.34, maxPerNode: 3, nearWidth: 1.0, farWidth: 0.3, nearAlpha: 0.5, farAlpha: 0.06 },

  // Rotation (radians/sec) for the slow continuous parallax, idle vs energized sweep.
  rotation: { idle: 0.05, sweep: 0.26, tilt: 0.42 },

  // Perspective: larger focal is flatter, smaller is a stronger near/far perspective.
  perspective: { focal: 3.0 },

  // Depth-shade: brightness multiplier for the farthest vs nearest wiring.
  depth: { farBright: 0.16, nearBright: 1.0 },

  // Breathing (idle) and pulsation (sweep): amplitude and period of the volume scale.
  breathe: { idleAmp: 0.02, idlePeriod: 6.0, sweepAmp: 0.05, sweepPeriod: 1.5 },

  // Signals that travel the wiring inward to the eye, idle vs sweep.
  signals: { idleCount: 7, sweepCount: 24, speed: 1.5, sweepSpeed: 3.0, size: 2.4, arriveRadius: 0.2, spawnRadius: 0.62 },

  // Electric sparks fired at the eye as signals arrive (per second), idle vs sweep.
  sparks: { idleRate: 0.6, sweepRate: 5.0, life: 0.5, bolts: 4, reach: 0.16 },

  // Soft glow (additive shadow) on the bright near points and the signals/sparks.
  glow: true,

  // Progress ring around the eye while a sweep runs, and the completion flash.
  ring: { radius: 0.43, width: 3 },

  // The volume that the points fill: a union of lobe ellipsoids per hemisphere, plus the
  // cerebellum and brainstem, with a thin midline fissure so two hemispheres read. Edit these
  // to reshape the brain. {cx,cy,cz, rx,ry,rz} in normalized space (x right, y up, z toward us).
  brain: {
    yOffset: 0.06, // lift the cloud so the eye nests in the cerebrum core
    fissure: 0.035, // half-width of the longitudinal fissure (empty midline)
    lobes: [
      // sx is mirrored to -1 and +1 (left and right hemispheres).
      { cx: 0.34, cy: 0.16, cz: 0.5, rx: 0.4, ry: 0.42, rz: 0.42 }, // frontal
      { cx: 0.37, cy: 0.32, cz: -0.06, rx: 0.44, ry: 0.42, rz: 0.46 }, // parietal
      { cx: 0.54, cy: -0.2, cz: 0.12, rx: 0.33, ry: 0.3, rz: 0.48 }, // temporal
      { cx: 0.3, cy: 0.08, cz: -0.56, rx: 0.38, ry: 0.38, rz: 0.36 }, // occipital
      { cx: 0.22, cy: -0.46, cz: -0.5, rx: 0.27, ry: 0.22, rz: 0.27 }, // cerebellum
    ] as { cx: number; cy: number; cz: number; rx: number; ry: number; rz: number }[],
    // Centered (sx = 0) volumes: the brainstem nub below the core.
    central: [{ cx: 0, cy: -0.55, cz: -0.26, rx: 0.1, ry: 0.3, rz: 0.12 }] as { cx: number; cy: number; cz: number; rx: number; ry: number; rz: number }[],
  },

  palettes: {
    dark: { bg: "#070b14", vignette: "#123163", nodeNear: "#cdeff4", nodeFar: "#2b4d82", wireNear: "#4d8bff", wireFar: "#22386c", signal: "#5fe3e0", spark: "#e6fdff", ring: "#5fe3e0", ringTrack: "#1a2c4d" },
    light: { bg: "#eef2f8", vignette: "#bcd2f6", nodeNear: "#15407c", nodeFar: "#8aabe4", wireNear: "#3a6fd0", wireFar: "#aac2ec", signal: "#0e9bb5", spark: "#0e9bb5", ring: "#0e9bb5", ringTrack: "#cdd9ef" },
  },
};
// ==============================================================================

type P3 = { x: number; y: number; z: number; r: number }; // r = 3D radius from core (for signals)
type Edge = [number, number];
type Signal = { cur: number; next: number; t: number; prev: number };
type Spark = { age: number; bolts: { ang: number; reach: number; kink: number }[] };

const lerp = (a: number, b: number, t: number) => a + (b - a) * t;
const clamp01 = (v: number) => (v < 0 ? 0 : v > 1 ? 1 : v);

function insideUnion(x: number, y: number, z: number): boolean {
  const B = CONFIG.brain;
  if (Math.abs(x) < B.fissure) return false; // the longitudinal fissure
  for (const sx of [-1, 1]) {
    for (const l of B.lobes) {
      const dx = (x - sx * l.cx) / l.rx;
      const dy = (y - l.cy) / l.ry;
      const dz = (z - l.cz) / l.rz;
      if (dx * dx + dy * dy + dz * dz <= 1) return true;
    }
  }
  for (const l of B.central) {
    const dx = (x - l.cx) / l.rx;
    const dy = (y - l.cy) / l.ry;
    const dz = (z - l.cz) / l.rz;
    if (dx * dx + dy * dy + dz * dz <= 1) return true;
  }
  return false;
}

// Build the volumetric point cloud (rejection sampling inside the union) and the fine wiring
// (each node to its few nearest neighbors within the connection distance). Deterministic-ish
// via a seeded RNG so the brain is stable across renders within a mount.
function buildBrain(): { nodes: P3[]; edges: Edge[]; neighbors: number[][] } {
  let seed = 0x9e3779b9;
  const rnd = () => {
    seed ^= seed << 13;
    seed ^= seed >>> 17;
    seed ^= seed << 5;
    return ((seed >>> 0) % 100000) / 100000;
  };
  const nodes: P3[] = [];
  const yOff = CONFIG.brain.yOffset;
  let guard = 0;
  while (nodes.length < CONFIG.node.count && guard < CONFIG.node.count * 60) {
    guard++;
    const x = rnd() * 2 - 1;
    const y = (rnd() * 1.7 - 0.95);
    const z = rnd() * 2 - 1;
    if (!insideUnion(x, y, z)) continue;
    const yy = y + yOff;
    nodes.push({ x, y: yy, z, r: Math.hypot(x, yy, z) });
  }
  // Wiring: nearest neighbors within the connection distance.
  const edges: Edge[] = [];
  const neighbors: number[][] = nodes.map(() => []);
  const cd2 = CONFIG.wire.connectionDistance * CONFIG.wire.connectionDistance;
  const seen = new Set<number>();
  for (let i = 0; i < nodes.length; i++) {
    const a = nodes[i];
    const cand: { j: number; d: number }[] = [];
    for (let j = 0; j < nodes.length; j++) {
      if (j === i) continue;
      const b = nodes[j];
      const d = (a.x - b.x) ** 2 + (a.y - b.y) ** 2 + (a.z - b.z) ** 2;
      if (d <= cd2) cand.push({ j, d });
    }
    cand.sort((p, q) => p.d - q.d);
    for (const c of cand.slice(0, CONFIG.wire.maxPerNode)) {
      neighbors[i].push(c.j);
      const key = i < c.j ? i * 100000 + c.j : c.j * 100000 + i;
      if (!seen.has(key)) {
        seen.add(key);
        edges.push([i, c.j]);
      }
    }
  }
  // Ensure no node is fully isolated (so signals can always traverse).
  for (let i = 0; i < nodes.length; i++) {
    if (neighbors[i].length === 0) {
      let best = -1;
      let bd = Infinity;
      for (let j = 0; j < nodes.length; j++) {
        if (j === i) continue;
        const b = nodes[j];
        const a = nodes[i];
        const d = (a.x - b.x) ** 2 + (a.y - b.y) ** 2 + (a.z - b.z) ** 2;
        if (d < bd) {
          bd = d;
          best = j;
        }
      }
      if (best >= 0) {
        neighbors[i].push(best);
        neighbors[best].push(i);
        edges.push([i, best]);
      }
    }
  }
  return { nodes, edges, neighbors };
}

type Phase = "idle" | "sweeping" | "complete";

export function ArgusBrain() {
  const router = useRouter();
  const canvasRef = React.useRef<HTMLCanvasElement>(null);
  const wrapRef = React.useRef<HTMLDivElement>(null);
  const phaseRef = React.useRef<Phase>("idle");
  const [phase, setPhase] = React.useState<Phase>("idle");
  const [error, setError] = React.useState<string | null>(null);
  const [notice, setNotice] = React.useState<string | null>(null);

  React.useEffect(() => {
    phaseRef.current = phase;
  }, [phase]);

  React.useEffect(() => {
    const canvas = canvasRef.current;
    const wrap = wrapRef.current;
    if (!canvas || !wrap) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    const pal = CONFIG.palettes[CONFIG.theme];
    const reduce = typeof window !== "undefined" && window.matchMedia ? window.matchMedia("(prefers-reduced-motion: reduce)").matches : false;
    const { nodes, edges, neighbors } = buildBrain();

    // Per-node projection scratch, reused each frame.
    const sx = new Float32Array(nodes.length);
    const sy = new Float32Array(nodes.length);
    const sz = new Float32Array(nodes.length);
    const sd = new Float32Array(nodes.length); // depth t in [0,1], near = 1
    const sp = new Float32Array(nodes.length); // perspective factor

    let W = 0;
    let H = 0;
    let dpr = 1;
    const resize = () => {
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      const rect = wrap.getBoundingClientRect();
      W = Math.max(1, Math.round(rect.width));
      H = Math.max(1, Math.round(rect.height));
      canvas.width = Math.round(W * dpr);
      canvas.height = Math.round(H * dpr);
      canvas.style.width = `${W}px`;
      canvas.style.height = `${H}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resize();
    const ro = new ResizeObserver(resize);
    ro.observe(wrap);

    // Animation state.
    let energy = 0; // 0 idle .. 1 sweeping
    let angleY = 0.6;
    let tCloud = 0;
    let completeAt = 0;
    const signals: Signal[] = [];
    const sparks: Spark[] = [];
    let sparkAcc = 0;

    const rimNode = () => {
      // A node out near the cortex, to launch an inbound signal from.
      let tries = 0;
      while (tries++ < 40) {
        const i = (Math.random() * nodes.length) | 0;
        if (nodes[i].r >= CONFIG.signals.spawnRadius) return i;
      }
      return (Math.random() * nodes.length) | 0;
    };
    const spawnSignal = (): Signal => {
      const cur = rimNode();
      const ns = neighbors[cur];
      const next = ns.length ? ns[(Math.random() * ns.length) | 0] : cur;
      return { cur, next, t: 0, prev: cur };
    };
    const spawnSpark = () => {
      const bolts = [];
      for (let i = 0; i < CONFIG.sparks.bolts; i++) {
        bolts.push({ ang: Math.random() * Math.PI * 2, reach: CONFIG.sparks.reach * (0.6 + Math.random() * 0.7), kink: (Math.random() - 0.5) * 0.5 });
      }
      sparks.push({ age: 0, bolts });
    };

    const project = (i: number, cosY: number, sinY: number, cosT: number, sinT: number, focal: number, R: number, cx: number, cy: number, scale: number) => {
      const n = nodes[i];
      // rotate around Y (yaw), then a fixed tilt around X for a three-quarter view.
      let x = n.x * cosY + n.z * sinY;
      let z = -n.x * sinY + n.z * cosY;
      const y0 = n.y;
      const y = y0 * cosT - z * sinT;
      z = y0 * sinT + z * cosT;
      const persp = focal / (focal - z);
      sx[i] = cx + x * R * persp * scale;
      sy[i] = cy - y * R * persp * scale; // screen y grows downward
      sz[i] = z;
      sd[i] = clamp01((z + 1.3) / 2.6);
      sp[i] = persp;
    };

    const hexA = (hex: string, alpha: number) => {
      const v = hex.replace("#", "");
      const r = parseInt(v.slice(0, 2), 16);
      const g = parseInt(v.slice(2, 4), 16);
      const b = parseInt(v.slice(4, 6), 16);
      return `rgba(${r},${g},${b},${alpha})`;
    };

    const draw = (dt: number) => {
      // Ease energy toward the live phase target (honest: it reflects the real sweep state).
      const ph = phaseRef.current;
      const target = ph === "idle" ? 0 : 1;
      energy += (target - energy) * Math.min(1, dt * 3.2);
      if (ph === "complete" && completeAt === 0) completeAt = tCloud;

      const rotSpeed = lerp(CONFIG.rotation.idle, CONFIG.rotation.sweep, energy);
      if (!reduce) angleY += rotSpeed * dt;
      tCloud += dt;

      const breAmp = lerp(CONFIG.breathe.idleAmp, CONFIG.breathe.sweepAmp, energy);
      const brePer = lerp(CONFIG.breathe.idlePeriod, CONFIG.breathe.sweepPeriod, energy);
      const breathe = 1 + (reduce ? 0 : Math.sin((tCloud / brePer) * Math.PI * 2) * breAmp);

      const cx = W / 2;
      const cy = H / 2;
      const R = Math.min(W, H) * 0.46;
      const focal = CONFIG.perspective.focal;
      const cosY = Math.cos(angleY);
      const sinY = Math.sin(angleY);
      const cosT = Math.cos(CONFIG.rotation.tilt);
      const sinT = Math.sin(CONFIG.rotation.tilt);

      for (let i = 0; i < nodes.length; i++) project(i, cosY, sinY, cosT, sinT, focal, R, cx, cy, breathe);

      // Background: the brain's own dark (or light) field, so the hero reads as a dark panel
      // embedded in the page. A soft central vignette gives the eye a glow to nest in.
      ctx.clearRect(0, 0, W, H);
      ctx.fillStyle = pal.bg;
      ctx.fillRect(0, 0, W, H);
      const vg = ctx.createRadialGradient(cx, cy, 0, cx, cy, R * 1.25);
      vg.addColorStop(0, hexA(pal.vignette, CONFIG.theme === "dark" ? 0.5 : 0.4));
      vg.addColorStop(0.55, hexA(pal.vignette, 0.08));
      vg.addColorStop(1, hexA(pal.vignette, 0));
      ctx.fillStyle = vg;
      ctx.fillRect(0, 0, W, H);

      // Wiring, depth sorted far to near so it layers correctly.
      const eorder = edges.map((_, i) => i).sort((p, q) => (sz[edges[p][0]] + sz[edges[p][1]]) - (sz[edges[q][0]] + sz[edges[q][1]]));
      ctx.lineCap = "round";
      for (const ei of eorder) {
        const [ai, bi] = edges[ei];
        const t = (sd[ai] + sd[bi]) * 0.5;
        const alpha = lerp(CONFIG.wire.farAlpha, CONFIG.wire.nearAlpha, t) * (0.7 + 0.3 * energy);
        if (alpha < 0.012) continue;
        ctx.strokeStyle = hexA(t > 0.5 ? pal.wireNear : pal.wireFar, alpha);
        ctx.lineWidth = lerp(CONFIG.wire.farWidth, CONFIG.wire.nearWidth, t);
        ctx.beginPath();
        ctx.moveTo(sx[ai], sy[ai]);
        ctx.lineTo(sx[bi], sy[bi]);
        ctx.stroke();
      }

      // Nodes, depth sorted, depth-shaded in size and brightness; glow on the near points.
      const norder = nodes.map((_, i) => i).sort((p, q) => sz[p] - sz[q]);
      for (const i of norder) {
        const t = sd[i];
        const bright = lerp(CONFIG.depth.farBright, CONFIG.depth.nearBright, t);
        const size = lerp(CONFIG.node.farSize, CONFIG.node.nearSize, t) * sp[i];
        const near = t > 0.55;
        const col = near ? pal.nodeNear : pal.nodeFar;
        if (CONFIG.glow && near) {
          ctx.shadowBlur = 8 * bright;
          ctx.shadowColor = hexA(pal.nodeNear, 0.7);
        } else {
          ctx.shadowBlur = 0;
        }
        ctx.fillStyle = hexA(col, bright);
        ctx.beginPath();
        ctx.arc(sx[i], sy[i], Math.max(0.3, size), 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.shadowBlur = 0;

      // Signals: maintain the population for the current energy, walk them inward, fire a spark
      // at the eye on arrival. They ride the real wiring, never an invented path.
      if (!reduce) {
        const want = Math.round(lerp(CONFIG.signals.idleCount, CONFIG.signals.sweepCount, energy));
        while (signals.length < want) signals.push(spawnSignal());
        while (signals.length > want) signals.pop();
        const speed = lerp(CONFIG.signals.speed, CONFIG.signals.sweepSpeed, energy);
        for (const s of signals) {
          s.t += speed * dt;
          while (s.t >= 1) {
            s.t -= 1;
            s.prev = s.cur;
            s.cur = s.next;
            if (nodes[s.cur].r <= CONFIG.signals.arriveRadius) {
              spawnSpark();
              const start = spawnSignal();
              s.cur = start.cur;
              s.next = start.next;
              s.prev = start.prev;
              s.t = 0;
              break;
            }
            // pick the neighbor that moves closest to the core (avoid immediate backtrack).
            const ns = neighbors[s.cur];
            let best = ns[0] ?? s.cur;
            let br = Infinity;
            for (const j of ns) {
              if (j === s.prev && ns.length > 1) continue;
              if (nodes[j].r < br) {
                br = nodes[j].r;
                best = j;
              }
            }
            s.next = best;
          }
          const A = nodes[s.cur];
          const B = nodes[s.next];
          const px = lerp(A.x, B.x, s.t);
          const py = lerp(A.y, B.y, s.t);
          const pz = lerp(A.z, B.z, s.t);
          // project the moving point with the same transform.
          let x = px * cosY + pz * sinY;
          let z = -px * sinY + pz * cosY;
          const yy = py * cosT - z * sinT;
          z = py * sinT + z * cosT;
          const persp = focal / (focal - z);
          const scrX = cx + x * R * persp * breathe;
          const scrY = cy - yy * R * persp * breathe;
          const t = clamp01((z + 1.3) / 2.6);
          ctx.shadowBlur = CONFIG.glow ? 10 : 0;
          ctx.shadowColor = pal.signal;
          ctx.fillStyle = hexA(pal.signal, 0.55 + 0.45 * t);
          ctx.beginPath();
          ctx.arc(scrX, scrY, CONFIG.signals.size * (0.6 + 0.6 * t), 0, Math.PI * 2);
          ctx.fill();
        }
        ctx.shadowBlur = 0;

        // Sparks fired at the eye as signals arrive; rate intensifies on a sweep.
        sparkAcc += lerp(CONFIG.sparks.idleRate, CONFIG.sparks.sweepRate, energy) * dt;
        while (sparkAcc >= 1) {
          sparkAcc -= 1;
          spawnSpark();
        }
      }

      // Render and age sparks: short jagged electric bolts radiating from the core.
      for (let i = sparks.length - 1; i >= 0; i--) {
        const s = sparks[i];
        s.age += dt;
        const k = s.age / CONFIG.sparks.life;
        if (k >= 1) {
          sparks.splice(i, 1);
          continue;
        }
        const alpha = (1 - k) * (0.8 + 0.2 * energy);
        ctx.strokeStyle = hexA(pal.spark, alpha);
        ctx.lineWidth = 1.1;
        ctx.shadowBlur = CONFIG.glow ? 8 : 0;
        ctx.shadowColor = pal.spark;
        for (const b of s.bolts) {
          const reach = b.reach * R * (0.4 + 0.6 * k);
          const mx = cx + Math.cos(b.ang + b.kink) * reach * 0.55;
          const my = cy + Math.sin(b.ang + b.kink) * reach * 0.55;
          const ex = cx + Math.cos(b.ang) * reach;
          const ey = cy + Math.sin(b.ang) * reach;
          ctx.beginPath();
          ctx.moveTo(cx, cy);
          ctx.lineTo(mx, my);
          ctx.lineTo(ex, ey);
          ctx.stroke();
        }
      }
      ctx.shadowBlur = 0;

      // Progress ring around the eye: a rotating arc while sweeping (the run is active but its
      // duration is unknown, so the ring is honestly indeterminate), a bright full ring that
      // fades on completion, and nothing in the calm idle state.
      const ringR = R * CONFIG.ring.radius;
      if (ph === "sweeping" || (ph === "complete") || energy > 0.02) {
        ctx.lineWidth = CONFIG.ring.width;
        ctx.strokeStyle = hexA(pal.ringTrack, 0.5 * energy + (ph === "complete" ? 0.4 : 0));
        ctx.beginPath();
        ctx.arc(cx, cy, ringR, 0, Math.PI * 2);
        ctx.stroke();
        ctx.strokeStyle = hexA(pal.ring, 0.9);
        ctx.shadowBlur = CONFIG.glow ? 10 : 0;
        ctx.shadowColor = pal.ring;
        if (ph === "complete") {
          const fade = clamp01(1 - (tCloud - completeAt) / 1.0);
          ctx.strokeStyle = hexA(pal.ring, 0.9 * fade);
          ctx.beginPath();
          ctx.arc(cx, cy, ringR, 0, Math.PI * 2);
          ctx.stroke();
        } else if (ph === "sweeping") {
          const a0 = (tCloud * 2.4) % (Math.PI * 2);
          ctx.beginPath();
          ctx.arc(cx, cy, ringR, a0, a0 + Math.PI * 0.6);
          ctx.stroke();
        }
        ctx.shadowBlur = 0;
      }
    };

    let raf = 0;
    let last = performance.now();
    let alive = true;
    const frame = (now: number) => {
      if (!alive) return;
      const dt = Math.min(0.05, (now - last) / 1000);
      last = now;
      draw(dt);
      if (!reduce) raf = requestAnimationFrame(frame);
    };

    if (reduce) {
      // One honest static frame: the volumetric brain, no motion.
      draw(0);
    } else {
      // Pause the loop when the tab is hidden to spare frames; resume on focus.
      const onVis = () => {
        if (document.hidden) {
          alive = false;
          cancelAnimationFrame(raf);
        } else if (!alive) {
          alive = true;
          last = performance.now();
          raf = requestAnimationFrame(frame);
        }
      };
      document.addEventListener("visibilitychange", onVis);
      raf = requestAnimationFrame(frame);
      return () => {
        alive = false;
        cancelAnimationFrame(raf);
        ro.disconnect();
        document.removeEventListener("visibilitychange", onVis);
      };
    }
    return () => {
      alive = false;
      cancelAnimationFrame(raf);
      ro.disconnect();
    };
  }, []);

  async function runSweep() {
    if (phaseRef.current === "sweeping") return;
    setError(null);
    setNotice(null);
    setPhase("sweeping");
    try {
      // The sweep runs in the background (the route returns immediately); poll the real sweep state for
      // completion so the run survives a navigation rather than depending on a held-open request.
      const res = await fetch("/api/argus/run", { method: "POST" });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.error || "Sweep failed");
      }
      // Say honestly what happened: attaching to an in-progress sweep, or a genuine start. Never a silent
      // jump and never a false "started".
      const trig = (await res.json().catch(() => ({}))) as { started?: boolean; alreadyRunning?: boolean };
      setNotice(trig.alreadyRunning ? "A sweep is already in progress. Showing the current run." : "Sweep started.");
      let sawRunning = false;
      const finishSweep = () => {
        setPhase("complete");
        setNotice(null);
        router.refresh();
        window.setTimeout(() => setPhase("idle"), 1100);
      };
      const poll = async () => {
        if (phaseRef.current !== "sweeping") return;
        try {
          const r = await fetch("/api/argus/sweep-state", { cache: "no-store" });
          if (r.ok) {
            const s = (await r.json()) as { running?: boolean };
            if (s.running) sawRunning = true;
            else if (sawRunning) { finishSweep(); return; }
          }
        } catch {
          // transient; keep polling
        }
        window.setTimeout(poll, 2000);
      };
      window.setTimeout(poll, 600);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Sweep failed");
      setNotice(null);
      setPhase("idle");
    }
  }

  const stateLabel = phase === "sweeping" ? "sweeping" : phase === "complete" ? "complete" : "listening";
  const stateColor = phase === "sweeping" ? "var(--k-cyan)" : phase === "complete" ? "var(--k-green)" : "var(--k-green)";

  return (
    <div ref={wrapRef} style={{ position: "absolute", inset: 0, overflow: "hidden" }}>
      <canvas ref={canvasRef} aria-hidden style={{ position: "absolute", inset: 0, display: "block" }} />
      <ArgusEye />
      {/* Run sweep control, wired to the real sweep. Sits on the hero, above the brain. */}
      <div style={{ position: "absolute", left: 0, right: 0, bottom: 14, display: "flex", justifyContent: "center", zIndex: 4 }}>
        <div style={{ display: "inline-flex", alignItems: "center", gap: 12 }}>
          <span className="font-mono" style={{ fontSize: 10, color: stateColor, display: "inline-flex", alignItems: "center", gap: 6 }}>
            <span style={{ width: 6, height: 6, borderRadius: 9, background: stateColor, boxShadow: phase === "sweeping" ? "0 0 6px var(--k-cyan)" : "none" }} />
            {stateLabel}
          </span>
          <button
            onClick={runSweep}
            disabled={phase === "sweeping"}
            data-run-sweep=""
            className="font-mono"
            style={{
              display: "inline-flex",
              alignItems: "center",
              gap: 7,
              padding: "6px 14px",
              fontSize: 12,
              letterSpacing: "0.04em",
              color: "var(--k-on-blue)",
              background: "var(--k-blue)",
              border: "none",
              cursor: phase === "sweeping" ? "default" : "pointer",
              opacity: phase === "sweeping" ? 0.85 : 1,
            }}
          >
            <span style={{ width: 7, height: 7, borderRadius: 9, background: "var(--k-on-blue)", opacity: phase === "sweeping" ? 1 : 0.85, animation: phase === "sweeping" ? "argus-pulse 1s ease-in-out infinite" : "none" }} />
            {phase === "sweeping" ? "Sweeping" : "Run sweep"}
          </button>
          {error ? <span className="font-mono" style={{ fontSize: 10, color: "var(--k-red)" }}>{error}</span> : notice ? <span className="font-mono" style={{ fontSize: 10, color: "var(--k-sub)" }}>{notice}</span> : null}
        </div>
      </div>
      <style>{`@keyframes argus-pulse{0%,100%{transform:scale(1);opacity:.7}50%{transform:scale(1.5);opacity:1}}`}</style>
    </div>
  );
}
