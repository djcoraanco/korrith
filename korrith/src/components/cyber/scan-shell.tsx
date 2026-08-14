"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { ScanLine, Loader2, Check, X, Minus, Circle } from "lucide-react";

/*
 * Client-facing sweep state for the Cybersecurity view. When the operator runs a
 * sweep the section visibly enters a scanning state: the button disables with a
 * spinner and "sweep in progress", and the priority queue and Layer 1 cards dim
 * under a skeleton that reads "Argus is scanning now". The sweep is server side
 * and can take minutes, so we POST it and also poll the real activity endpoint for
 * the live stage and to detect completion, then refresh the route. Honest progress
 * only: elapsed time and the real stage, never a fabricated percentage.
 */

type CheckStatus = "pending" | "running" | "done" | "failed" | "skipped";
type SweepCheck = { key: string; label: string; status: CheckStatus; reason?: string };

type ScanCtx = { scanning: boolean; startedAt: number | null; stage: string; checks: SweepCheck[]; begin: () => void };
const Ctx = React.createContext<ScanCtx | null>(null);
export const useScan = () => React.useContext(Ctx);

export function CyberScanProvider({
  sweepUrl,
  body = {},
  children,
}: {
  sweepUrl: string;
  body?: Record<string, unknown>;
  children: React.ReactNode;
}) {
  const router = useRouter();
  const [scanning, setScanning] = React.useState(false);
  const [startedAt, setStartedAt] = React.useState<number | null>(null);
  const [stage, setStage] = React.useState("starting");
  const [checks, setChecks] = React.useState<SweepCheck[]>([]);
  const running = React.useRef(false);

  const begin = React.useCallback(() => {
    if (running.current) return;
    running.current = true;
    setScanning(true);
    setStartedAt(Date.now());
    setStage("starting");
    setChecks([]);

    let alive = true;
    let sawActive = false;
    let idle = 0;
    const finish = () => {
      if (!alive) return;
      alive = false;
      running.current = false;
      router.refresh();
      setScanning(false);
      setStartedAt(null);
    };

    // Poll the real activity: drives the live stage label and the action
    // checklist, and (debounced over two idle reads, since the estate sweep goes
    // briefly idle between phases) ends the scanning state if the POST connection
    // drops. The POST resolving is the primary completion signal.
    const poll = async () => {
      try {
        const r = await fetch("/api/argus/active", { cache: "no-store" });
        if (r.ok) {
          const a = (await r.json()) as { active?: boolean; stage?: string; checks?: SweepCheck[] };
          if (Array.isArray(a.checks) && a.checks.length) setChecks(a.checks);
          if (a.active) {
            sawActive = true;
            idle = 0;
            if (a.stage) setStage(String(a.stage));
          } else if (sawActive) {
            idle += 1;
            if (idle >= 2) {
              finish();
              return;
            }
          }
        }
      } catch {
        // transient; keep polling
      }
      if (alive) setTimeout(poll, 1500);
    };
    setTimeout(poll, 600);

    // Fire the real sweep. A BACKGROUND sweep (the estate full sweep) returns immediately and runs decoupled
    // from this request, so its response is NOT the completion signal: the activity poll ends the scanning
    // state when the real sweep goes idle, which means the run survives a navigation. A synchronous route
    // (the per-client sweep) still completes on its response.
    fetch(sweepUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    })
      .then(async (r) => {
        const data = (await r.json().catch(() => ({}))) as { background?: boolean };
        if (!data?.background) finish();
      })
      .catch(() => finish());

    // Safety: never stay stuck on.
    setTimeout(() => finish(), 6 * 60 * 1000);
  }, [sweepUrl, body, router]);

  return <Ctx.Provider value={{ scanning, startedAt, stage, checks, begin }}>{children}</Ctx.Provider>;
}

export function ScanRunButton() {
  const ctx = useScan();
  if (!ctx) return null;
  return (
    <button
      onClick={ctx.begin}
      disabled={ctx.scanning}
      className="flex items-center gap-1.5 px-3 py-1.5 font-mono"
      style={{
        background: "var(--k-blue)",
        color: "var(--k-on-blue)",
        fontSize: 12,
        fontWeight: 500,
        opacity: ctx.scanning ? 0.75 : 1,
        cursor: ctx.scanning ? "default" : "pointer",
      }}
    >
      {ctx.scanning ? <Loader2 size={13} className="animate-spin" /> : <ScanLine size={13} />}
      {ctx.scanning ? "sweep in progress" : "Run sweep"}
    </button>
  );
}

function Elapsed({ startedAt }: { startedAt: number | null }) {
  const [, force] = React.useReducer((n) => n + 1, 0);
  React.useEffect(() => {
    const id = setInterval(force, 1000);
    return () => clearInterval(id);
  }, []);
  if (!startedAt) return null;
  const s = Math.max(0, Math.round((Date.now() - startedAt) / 1000));
  return <>started {s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`} ago</>;
}

// One row of the live action checklist with its real status.
function CheckRow({ c }: { c: SweepCheck }) {
  const map = {
    pending: { color: "var(--k-faint)", icon: <Circle size={11} /> },
    running: { color: "var(--k-cyan)", icon: <Loader2 size={11} className="animate-spin" /> },
    done: { color: "var(--k-green)", icon: <Check size={11} /> },
    failed: { color: "var(--k-red)", icon: <X size={11} /> },
    skipped: { color: "var(--k-amber)", icon: <Minus size={11} /> },
  }[c.status];
  return (
    <div className="flex items-center gap-2 font-mono" style={{ fontSize: 10.5, lineHeight: 1.7 }}>
      <span style={{ width: 12, display: "inline-flex", justifyContent: "center", color: map.color }}>{map.icon}</span>
      <span style={{ color: c.status === "pending" ? "var(--k-faint)" : "var(--k-sub)" }}>{c.label}</span>
      {c.reason && (c.status === "failed" || c.status === "skipped" || (c.status === "done" && c.key === "subdomains")) ? (
        <span style={{ color: "var(--k-faint)" }}>· {c.reason}</span>
      ) : null}
    </div>
  );
}

// Wrap a section that dims into a skeleton while a sweep runs, with the live
// action checklist (pending -> running -> done/failed) driven by the real sweep.
export function ScanRegion({ children }: { children: React.ReactNode }) {
  const ctx = useScan();
  const scanning = Boolean(ctx?.scanning);
  return (
    // During a sweep the card grows to a min height that fits the full named
    // checklist (12 checks), so the overlay never clips it on a short card; if a
    // zoomed viewport still needs more room the checklist scrolls inside the card.
    <div style={{ position: "relative", minHeight: scanning ? 340 : undefined }}>
      <div style={{ opacity: scanning ? 0.25 : 1, transition: "opacity 150ms ease", pointerEvents: scanning ? "none" : "auto" }} aria-hidden={scanning}>
        {children}
      </div>
      {scanning ? (
        <div
          data-scan-overlay=""
          style={{
            position: "absolute",
            inset: 0,
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            justifyContent: "center",
            gap: 10,
            padding: 16,
            overflow: "hidden",
            background: "color-mix(in srgb, var(--k-panel) 72%, transparent)",
          }}
        >
          <span className="flex items-center gap-2 font-mono" style={{ fontSize: 12, color: "var(--k-cyan)", flexShrink: 0 }}>
            <Loader2 size={14} className="animate-spin" /> Argus is scanning now
          </span>
          <span className="font-mono" style={{ fontSize: 10.5, color: "var(--k-faint)", flexShrink: 0 }}>
            {ctx?.stage ?? "scanning"} · <Elapsed startedAt={ctx?.startedAt ?? null} />
          </span>
          {ctx && ctx.checks.length ? (
            <div
              data-scan-checklist=""
              style={{ minHeight: 0, flexShrink: 1, overflowY: "auto", minWidth: 260, maxWidth: 340, width: "100%", display: "flex", flexDirection: "column", gap: 1, marginTop: 4 }}
            >
              {ctx.checks.map((c) => (
                <CheckRow key={c.key} c={c} />
              ))}
            </div>
          ) : null}
        </div>
      ) : null}
    </div>
  );
}
