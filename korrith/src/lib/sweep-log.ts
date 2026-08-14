/*
 * Structured sweep logging. The sweep previously emitted NOTHING while running, so a 20-minute run looked
 * like silence in `docker logs` and the time-split was unmeasurable. This emits one structured, single-line
 * key=value record per event (sweep start, each scope start/finish with duration, each per-scope reasoning
 * call start/finish with duration, sweep finish) so the run is observable in the container log and the
 * time-split is measurable from the log alone.
 *
 * Honest by construction: every line is a real event with a real measured duration; nothing is fabricated.
 * The sink is injectable so a test can capture the lines; the default writes to stdout.
 */

type Sink = (line: string) => void;
let sink: Sink = (line) => console.log(line);

// Swap the log sink (tests capture; restore with setSweepLogSink(null) to return to stdout).
export function setSweepLogSink(s: Sink | null): void {
  sink = s ?? ((line) => console.log(line));
}

function emit(event: string, fields: Record<string, string | number | undefined>): void {
  const parts = [`[sweep]`, event];
  for (const [k, v] of Object.entries(fields)) {
    if (v === undefined) continue;
    parts.push(`${k}=${typeof v === "string" && /\s/.test(v) ? JSON.stringify(v) : v}`);
  }
  try {
    sink(parts.join(" "));
  } catch {
    // logging must never affect the sweep
  }
}

const shortOrg = (orgId: string) => orgId.slice(0, 8);

export function logSweepStart(orgId: string, scopesTotal: number, scopeConcurrency: number, capConcurrency: number): void {
  emit("start", { org: shortOrg(orgId), scopes: scopesTotal, scopeConcurrency, capConcurrency });
}

export function logScopeStart(orgId: string, scope: string, index: number, total: number): void {
  emit("scope.start", { org: shortOrg(orgId), scope, n: `${index}/${total}` });
}

export function logScopeDone(orgId: string, scope: string, ms: number, outcome: string): void {
  emit("scope.done", { org: shortOrg(orgId), scope, ms, outcome });
}

export function logCapability(orgId: string, scope: string, cap: string, ms: number): void {
  emit("cap", { org: shortOrg(orgId), scope, cap, ms });
}

export function logReasoningStart(orgId: string, scope: string): void {
  emit("reasoning.start", { org: shortOrg(orgId), scope });
}

export function logReasoningDone(orgId: string, scope: string, ms: number, outcome: string): void {
  emit("reasoning.done", { org: shortOrg(orgId), scope, ms, outcome });
}

export function logSweepDone(orgId: string, ms: number, scopesDone: number, scopesTotal: number): void {
  emit("done", { org: shortOrg(orgId), ms, scopesDone: `${scopesDone}/${scopesTotal}` });
}
