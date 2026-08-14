/*
 * Argus radar motion model. Pure and deterministic so it is testable: the beam angle is a function of a
 * per-profile SEED, time, the real blips and a derived energy, integrated frame by frame. It replaces the
 * old fixed-period clock rotation. Three inputs drive it:
 *   1. a per-profile SEED = hash(profile key + a signature of the current dataset), so the estate and each
 *      client move differently and a profile's motion shifts as its data changes;
 *   2. a NON-REPEATING phase function: layered sines at incommensurate (irrational-ratio) frequencies,
 *      offset by the seed, so the path has no visible period within a session;
 *   3. an ADAPTIVE DWELL FIELD from the real blips: each blip is a severity-weighted bump at its bearing,
 *      and the beam's angular velocity is inversely related to the field, so it SLOWS and LINGERS over
 *      high-severity sectors and moves quickly across empty ones.
 * An ENERGY scalar from the real profile state (risk score, alert count, bpm) scales the noise amplitude
 * and urgency: a calm or honest-empty profile drifts slowly and serenely; a high-risk profile is faster
 * and more agitated. IDLE and SWEEP are two qualitatively different motion characters, not one speed
 * multiplied (idle wanders and revisits, sweep commits to a priority-ordered traversal that dwells on hot
 * nodes). All of it is deterministic given (seed, time, data), so it is testable, yet never visibly loops.
 */

export type RadarMode = "idle" | "sweep";
// A blip: its angular bearing (deg) and a severity weight in [0,1] (red highest, green lowest).
export type RadarBlip = { bearing: number; severity: number };
export type RadarState = { theta: number; t: number; sweepIndex: number; sweepTarget: number | null };
export type RadarStepCtx = { seed: number; blips: RadarBlip[]; energy: number; mode: RadarMode; order: number[] };

export function initialRadarState(seed: number): RadarState {
  return { theta: (seed * 360) % 360, t: 0, sweepIndex: 0, sweepTarget: null };
}

// A stable 32-bit FNV-1a hash of the profile key plus a coarse signature of the dataset, normalized to
// [0,1). Distinct profiles (and a profile whose data changed) get distinct seeds.
export function radarSeed(profileKey: string, blips: RadarBlip[]): number {
  const sig = `${profileKey}|${blips.map((b) => `${Math.round(b.bearing)}:${b.severity.toFixed(2)}`).sort().join(",")}`;
  let h = 2166136261 >>> 0;
  for (let i = 0; i < sig.length; i++) {
    h ^= sig.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  return (h >>> 0) / 4294967296;
}

// The energy scalar in [0,1] from the real profile state. Honest-empty (no alerts, no/high score) is calm
// and low; a low posture score (high risk), more alerts and a faster heartbeat all raise it.
export function radarEnergy(input: { riskScore: number | null; alertCount: number; bpm: number }): number {
  const risk = input.riskScore == null ? 0 : Math.max(0, Math.min(1, (100 - input.riskScore) / 100));
  const alerts = Math.max(0, Math.min(1, input.alertCount / 8));
  const hr = Math.max(0, Math.min(1, (input.bpm - 58) / (132 - 58)));
  return Math.max(0, Math.min(1, 0.12 + 0.5 * risk + 0.26 * alerts + 0.16 * hr));
}

// Shortest signed angular delta from a to b in (-180, 180].
function signedDelta(a: number, b: number): number {
  return ((b - a + 540) % 360) - 180;
}
function wrap(deg: number): number {
  return ((deg % 360) + 360) % 360;
}

// The adaptive dwell field at an angle: the sum of severity-weighted Gaussian bumps centred on each blip
// bearing (sigma ~18 deg, wrapped). Higher where high-severity blips cluster, so the beam lingers there.
export function dwellAt(blips: RadarBlip[], angleDeg: number): number {
  let f = 0;
  for (const b of blips) {
    const dist = Math.abs(signedDelta(angleDeg, b.bearing)); // 0 at the blip, up to 180 opposite
    f += b.severity * Math.exp(-(dist * dist) / (2 * 18 * 18));
  }
  return f;
}

// Priority order for the sweep: hottest (highest severity) sectors first, then by bearing. Indices into blips.
export function sweepOrder(blips: RadarBlip[]): number[] {
  return blips.map((_, i) => i).sort((i, j) => blips[j].severity - blips[i].severity || blips[i].bearing - blips[j].bearing);
}

// Layered incommensurate sines, seeded and energy-scaled, in deg/s. The irrational frequency ratios mean
// the sum has no period; in idle this dominates so the beam wanders (and can reverse), revisiting blips.
function phaseNoise(seed: number, t: number, energy: number): number {
  const s = seed * 6.2831853;
  const n =
    Math.sin(t * 0.6 + s) +
    0.62 * Math.sin(t * 0.97 * 1.6180339887 + s * 1.7) +
    0.38 * Math.sin(t * 1.6 * 1.4142135624 + s * 2.3) +
    0.22 * Math.sin(t * 2.6 * 1.7320508076 + s * 3.1);
  return n * (5 + 26 * energy);
}

// The instantaneous angular velocity (deg/s) for the current state, by mode. Pure helper, also used by the
// tests to compare the two motion characters.
export function angularVelocity(state: RadarState, ctx: RadarStepCtx): number {
  const field = dwellAt(ctx.blips, state.theta);
  if (ctx.mode === "idle") {
    // Low-energy wandering: a gentle forward drift plus a sign-changing noise that dominates, so the beam
    // explores and revisits rather than completing uniform rotations. The whole velocity is slowed by the
    // dwell field, so the beam lingers over high-severity sectors (the adaptive, grounded mechanic).
    const drift = 0.5 * (6 + 16 * ctx.energy);
    return (drift + phaseNoise(ctx.seed, state.t, ctx.energy)) / (1 + 4 * field);
  }
  // Sweep: a directed, purposeful traversal toward the current priority target. Fast across empty space,
  // strongly slowed (dwell) as it nears a hot target, then it advances to the next. Directed, not wandering.
  const target = state.sweepTarget;
  if (target == null) return (22 + 30 * ctx.energy) / (1 + 1.0 * field);
  const diff = signedDelta(state.theta, target);
  const speed = (48 + 84 * ctx.energy) / (1 + 3 * field);
  return Math.sign(diff) * Math.min(Math.abs(diff) / Math.max(dtFloor, 0.001), speed);
}

const dtFloor = 1 / 60; // a nominal frame, so "snap to target" never overshoots within one step

// Advance the beam one frame. Deterministic in (state, dt, ctx): no Date.now, no randomness. The sweep
// commits to a priority-ordered traversal and advances target on arrival; idle wanders under the noise.
export function stepBeam(state: RadarState, dt: number, ctx: RadarStepCtx): RadarState {
  const t = state.t + dt;
  let sweepIndex = state.sweepIndex;
  let sweepTarget = state.sweepTarget;

  if (ctx.mode === "sweep") {
    if (sweepTarget == null && ctx.order.length) {
      sweepIndex = 0;
      sweepTarget = ctx.blips[ctx.order[0]]?.bearing ?? null;
    }
  } else {
    // Leaving sweep: drop the committed target so idle does not inherit a directed pull.
    sweepTarget = null;
    sweepIndex = 0;
  }

  const v = angularVelocity({ ...state, sweepTarget, sweepIndex }, ctx);
  const theta = wrap(state.theta + v * dt);

  if (ctx.mode === "sweep" && sweepTarget != null && Math.abs(signedDelta(theta, sweepTarget)) < 1.5 && ctx.order.length) {
    // Arrived at (and dwelled on) the hot node: advance to the next priority sector, wrapping the cycle.
    sweepIndex = (sweepIndex + 1) % ctx.order.length;
    sweepTarget = ctx.blips[ctx.order[sweepIndex]]?.bearing ?? null;
  }

  return { theta, t, sweepIndex, sweepTarget };
}

// Run the model for N steps and return the theta and per-step angular-velocity series. Pure: the tests use
// it to compare seeds, modes and dwell, and to check the path does not repeat.
export function simulate(seed: number, blips: RadarBlip[], energy: number, mode: RadarMode, steps: number, dt = 1 / 60): { theta: number[]; vel: number[] } {
  const order = sweepOrder(blips);
  let s = initialRadarState(seed);
  const theta: number[] = [];
  const vel: number[] = [];
  for (let i = 0; i < steps; i++) {
    const ctx: RadarStepCtx = { seed, blips, energy, mode, order };
    const v = angularVelocity(s, ctx);
    vel.push(v);
    s = stepBeam(s, dt, ctx);
    theta.push(s.theta);
  }
  return { theta, vel };
}
