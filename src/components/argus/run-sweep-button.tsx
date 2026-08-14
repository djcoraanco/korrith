"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { ArrowUpRight, Loader2 } from "lucide-react";

// Triggers a server side Argus insight run, then refreshes to show new insights.
// The model call happens on the /api/argus/run server route, never in the
// browser. Instrument styled, every color resolves to a token.
export function RunSweepButton() {
  const router = useRouter();
  const [pending, setPending] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  async function run() {
    setPending(true);
    setError(null);
    try {
      const res = await fetch("/api/argus/run", { method: "POST" });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.error || "Sweep failed");
      }
      router.refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Sweep failed");
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="flex items-center gap-2">
      {error ? (
        <span className="font-mono" style={{ fontSize: 10, color: "var(--k-red)" }}>
          {error}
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
        {pending ? "Running" : "Run sweep"}
        {!pending ? <ArrowUpRight size={13} /> : null}
      </button>
    </div>
  );
}
