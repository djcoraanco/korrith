"use client";

import * as React from "react";
import { ArrowUpRight, Loader2 } from "lucide-react";

import { useSweepRunner, sweepProgressLabel } from "@/components/argus/use-sweep-runner";

// Triggers a server side Argus sweep that runs in the BACKGROUND (decoupled from this request), then
// reflects running-then-complete (with honest per-scope progress) from the real sweep state so the run
// survives a navigation. The model call happens on the /api/argus/run server route, never in the browser.
// Instrument styled, every color resolves to a token.
export function RunSweepButton() {
  const { running: pending, error, notice, progress, run } = useSweepRunner();
  const pct = sweepProgressLabel(progress);

  return (
    <div className="flex items-center gap-2">
      {error ? (
        <span className="font-mono" style={{ fontSize: 10, color: "var(--k-red)" }}>
          {error}
        </span>
      ) : notice ? (
        <span className="font-mono" style={{ fontSize: 10, color: "var(--k-sub)" }}>
          {notice}
        </span>
      ) : null}
      <button
        onClick={run}
        disabled={pending}
        className="flex items-center gap-1.5 px-3 py-1.5"
        style={{
          background: "var(--k-blue)",
          color: "var(--k-on-blue)",
          fontSize: 12,
          fontWeight: 500,
          opacity: pending ? 0.7 : 1,
        }}
      >
        {pending ? <Loader2 size={13} className="animate-spin" /> : null}
        {pending ? (pct ? `Running ${pct}` : "Running") : "Run sweep"}
        {!pending ? <ArrowUpRight size={13} /> : null}
      </button>
    </div>
  );
}
