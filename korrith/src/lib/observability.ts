/*
 * Platform-health observability: the last-24h application error and warning counts read
 * from the observability stack already in place (Loki for application and container logs).
 * This is KORRITH'S OWN platform health, operator-only: it is never a security capability,
 * never a finding, never moves the posture score, and never renders on a client view.
 *
 * Honest states: a real count from a real read (0 is a real 0), or "unavailable" with the
 * reason when the source cannot be read, never a fabricated 0. The Loki fetcher is
 * injectable so the gate uses a fixture and needs no live observability stack.
 */

export type PlatformLogCounts =
  | { ok: true; errors: number; warnings: number; source: string; grafanaUrl: string | null }
  | { ok: false; reason: string };

const DAY_MS = 24 * 60 * 60 * 1000;

// Default Loki reader: a LogQL count_over_time range query over the last 24h. Returns the
// summed count, or null when Loki is unreachable / not configured.
async function lokiCountDefault(query: string, sinceMs: number, nowMs: number): Promise<number | null> {
  const base = process.env.LOKI_URL;
  if (!base) return null;
  try {
    const url = new URL(`${base.replace(/\/$/, "")}/loki/api/v1/query_range`);
    url.searchParams.set("query", query);
    url.searchParams.set("start", String(sinceMs * 1_000_000)); // Loki wants nanoseconds
    url.searchParams.set("end", String(nowMs * 1_000_000));
    url.searchParams.set("step", "3600");
    const res = await fetch(url.toString(), { headers: { accept: "application/json" }, signal: AbortSignal.timeout(8000), cache: "no-store" });
    if (!res.ok) return null;
    const body = (await res.json()) as { data?: { result?: { values?: [string, string][] }[] } };
    let total = 0;
    for (const series of body.data?.result ?? []) {
      for (const [, v] of series.values ?? []) total += Number(v) || 0;
    }
    return total;
  } catch {
    return null;
  }
}

export type ObservabilityDeps = {
  now?: Date;
  // Injected Loki reader (count for a query over [sinceMs, nowMs]); null on failure.
  fetchCount?: (query: string, sinceMs: number, nowMs: number) => Promise<number | null>;
};

// The platform error and warning counts for the last 24h. Operator-only; honest states.
export async function platformLogCounts(deps: ObservabilityDeps = {}): Promise<PlatformLogCounts> {
  const configured = Boolean(process.env.LOKI_URL) || Boolean(deps.fetchCount);
  if (!configured) return { ok: false, reason: "observability source not configured (LOKI_URL unset)" };
  const now = (deps.now ?? new Date()).getTime();
  const since = now - DAY_MS;
  const fetchCount = deps.fetchCount ?? lokiCountDefault;
  const errorQuery = process.env.LOKI_QUERY_ERROR || `sum(count_over_time({job=~".+"} |~ \`(?i)level=error|"level":"error"|\\bERROR\\b\` [1h]))`;
  const warnQuery = process.env.LOKI_QUERY_WARN || `sum(count_over_time({job=~".+"} |~ \`(?i)level=warn|"level":"warn"|\\bWARN(ING)?\\b\` [1h]))`;
  try {
    const [errors, warnings] = await Promise.all([fetchCount(errorQuery, since, now), fetchCount(warnQuery, since, now)]);
    if (errors == null || warnings == null) return { ok: false, reason: "the observability source (Loki) could not be read this load" };
    const grafanaUrl = process.env.GRAFANA_URL ? `${process.env.GRAFANA_URL.replace(/\/$/, "")}/explore` : null;
    return { ok: true, errors, warnings, source: "Loki", grafanaUrl };
  } catch (e) {
    return { ok: false, reason: `observability read failed: ${e instanceof Error ? e.message.slice(0, 80) : "error"}` };
  }
}
