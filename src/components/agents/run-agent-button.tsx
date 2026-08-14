"use client";

import * as React from "react";
import { useRouter } from "next/navigation";
import { Play, Loader2 } from "lucide-react";

/*
 * Run-now control for an internal agent. Posts to the authenticated
 * /api/agents/run route, which runs the agent for the caller's org right now
 * (manual runs ignore the enabled flag), then refreshes to show the new
 * last-run time. The agent logic runs server side, never in the browser.
 */
export function RunAgentButton({ agentId, accent }: { agentId: string; accent: string }) {
  const router = useRouter();
  const [pending, setPending] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);

  async function run() {
    setPending(true);
    setError(null);
    try {
      const res = await fetch("/api/agents/run", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ agent: agentId }),
      });
      if (!res.ok) {
        const data = await res.json().catch(() => ({}));
        throw new Error(data.error || "Run failed");
      }
      router.refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Run failed");
    } finally {
      setPending(false);
    }
  }

  return (
    <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
      {error ? (
        <span className="font-mono" style={{ fontSize: 10, color: "var(--k-red)" }}>
          {error}
        </span>
      ) : null}
      <button
        onClick={run}
        disabled={pending}
        className="font-mono"
        style={{
          display: "flex",
          alignItems: "center",
          gap: 5,
          background: "transparent",
          color: accent,
          border: "1px solid var(--k-line)",
          padding: "4px 9px",
          fontSize: 11,
          cursor: pending ? "default" : "pointer",
          opacity: pending ? 0.6 : 1,
        }}
      >
        {pending ? <Loader2 size={12} className="animate-spin" /> : <Play size={12} />}
        {pending ? "running" : "run now"}
      </button>
    </div>
  );
}
