"use client";

import * as React from "react";
import { useRouter } from "next/navigation";

/*
 * Shared "Run sweep" runner for the manual full-portfolio sweep. The sweep runs DECOUPLED from the trigger
 * request (POST /api/argus/run returns immediately), so completion is read from the real sweep state
 * (GET /api/argus/sweep-state) by polling, never from a held-open request. This means the run survives a
 * navigation: the background sweep keeps going, and any view that mounts this hook reflects the honest
 * running-then-complete state from the flag.
 *
 * On mount it reads the current state so a sweep already running (started elsewhere or before a navigation)
 * shows as running and refreshes the page when it completes. A second trigger while one is running reflects
 * the running sweep (the route returns alreadyRunning) rather than starting a concurrent duplicate.
 */
type SweepProgress = { scopesTotal: number; scopesDone: number; running: string[] };
type SweepStateResponse = { running?: boolean; progress?: SweepProgress | null; momentarilyUnavailable?: boolean };
type SweepTriggerResponse = { started?: boolean; alreadyRunning?: boolean };

// The honest message the click should show, matching what actually happened: attaching to a sweep already in
// progress (the DB lock was held), or genuinely starting one. Never "started" when it only attached.
export function sweepTriggerNotice(r: SweepTriggerResponse): string | null {
  if (r.alreadyRunning) return "A sweep is already in progress. Showing the current run.";
  if (r.started) return "Sweep started.";
  return null;
}

// An honest progress label. Scopes finish OUT OF ORDER under concurrency, so a bare "N of M" can look stuck
// (5 of 6 while scope 6 is the slow laggard). Read it as a completed count plus the in-flight scopes:
// "4 of 6 complete, finishing: Skinny Spiritz". Null when there is no progress yet.
export function sweepProgressLabel(p: SweepProgress | null): string | null {
  if (!p || p.scopesTotal <= 0) return null;
  const base = `${p.scopesDone} of ${p.scopesTotal} complete`;
  const running = Array.isArray(p.running) ? p.running.filter(Boolean) : [];
  if (running.length === 0) return base;
  const shown = running.slice(0, 2).join(", ");
  const more = running.length > 2 ? ` +${running.length - 2}` : "";
  return `${base}, finishing: ${shown}${more}`;
}

export function useSweepRunner(): {
  running: boolean;
  error: string | null;
  notice: string | null;
  progress: SweepProgress | null;
  run: () => Promise<void>;
} {
  const router = useRouter();
  const [running, setRunning] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [notice, setNotice] = React.useState<string | null>(null);
  const [progress, setProgress] = React.useState<SweepProgress | null>(null);
  const polling = React.useRef(false);
  const sawRunning = React.useRef(false);

  const poll = React.useCallback(async () => {
    if (polling.current) return;
    polling.current = true;
    sawRunning.current = false;
    const tick = async () => {
      try {
        const r = await fetch("/api/argus/sweep-state", { cache: "no-store" });
        if (r.ok) {
          const s = (await r.json()) as SweepStateResponse;
          // A momentarily-unavailable read (peak-load contention) is CONTINUITY, not a finish: keep the
          // last-known progress and running state and retry on the next tick, never a break in the view.
          if (!s.momentarilyUnavailable) {
            setProgress(s.progress ?? null);
            if (s.running) {
              sawRunning.current = true;
              setRunning(true);
            } else if (sawRunning.current) {
              // Was running, now idle (a real read): the background sweep finished. Reflect the real result.
              setRunning(false);
              setNotice(null);
              polling.current = false;
              router.refresh();
              return;
            }
          }
        }
        // A non-ok response keeps the last-known state and retries (a transient failure is never a break).
      } catch {
        // transient; keep the last-known state and keep polling
      }
      setTimeout(tick, 2000);
    };
    void tick();
  }, [router]);

  // On mount, reflect a sweep that is already running (for example after a navigation back to this view).
  React.useEffect(() => {
    let alive = true;
    (async () => {
      try {
        const r = await fetch("/api/argus/sweep-state", { cache: "no-store" });
        if (alive && r.ok) {
          const s = (await r.json()) as SweepStateResponse;
          if (s.running) {
            setRunning(true);
            setProgress(s.progress ?? null);
            void poll();
          }
        }
      } catch {
        // ignore; the button still works
      }
    })();
    return () => {
      alive = false;
    };
  }, [poll]);

  const run = React.useCallback(async () => {
    setError(null);
    setNotice(null);
    setRunning(true);
    try {
      const res = await fetch("/api/argus/run", { method: "POST" });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.error || "Sweep failed");
      }
      // Read what actually happened and say so honestly: attaching to an in-progress sweep, or a genuine
      // start. The message always matches the result; it is never a silent jump or a false "started".
      const data = (await res.json().catch(() => ({}))) as SweepTriggerResponse;
      const msg = sweepTriggerNotice(data);
      setNotice(msg);
      // A genuine start is a brief confirmation; the running label then carries it. The already-in-progress
      // message persists for the run so the operator understands why they are on the live view.
      if (data.started && !data.alreadyRunning && msg) {
        window.setTimeout(() => setNotice((cur) => (cur === msg ? null : cur)), 3500);
      }
      // The sweep is now running in the background; poll the real state for completion.
      void poll();
    } catch (e) {
      setRunning(false);
      setNotice(null);
      setError(e instanceof Error ? e.message : "Sweep failed");
    }
  }, [poll]);

  return { running, error, notice, progress, run };
}
