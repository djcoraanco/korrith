"use client";

import * as React from "react";
import { Sparkles, Loader2 } from "lucide-react";

import { Button } from "@/components/ui/button";
import { useSweepRunner, sweepProgressLabel } from "@/components/argus/use-sweep-runner";

// Triggers a server side Argus sweep that runs in the BACKGROUND (decoupled from this request) and reflects
// running-then-complete (with honest per-scope progress) from the real sweep state, so the run survives a
// navigation. The model call itself happens on the server route, never here.
export function RunArgusButton() {
  const { running: pending, error, notice, progress, run } = useSweepRunner();
  const pct = sweepProgressLabel(progress);

  return (
    <div className="flex flex-col items-end gap-1">
      <Button onClick={run} disabled={pending}>
        {pending ? (
          <Loader2 className="h-4 w-4 animate-spin" />
        ) : (
          <Sparkles className="h-4 w-4" />
        )}
        {pending ? (pct ? `Running Argus ${pct}` : "Running Argus") : "Run Argus"}
      </Button>
      {error ? <span className="text-xs text-destructive">{error}</span> : notice ? <span className="text-xs text-muted-foreground">{notice}</span> : null}
    </div>
  );
}
